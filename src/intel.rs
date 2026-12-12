//! Vulnerability intelligence feeds: NVD, OSV, CISA KEV.
//! All network access goes through here with timeouts + bounded retries on
//! 429/5xx. Parsers are pure (JSON value -> records) and unit-tested; fetch
//! functions are tested against a local mock HTTP server, never the internet.
use crate::vuln::{Cpe, CveRecord};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum IntelError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("unexpected response: {0}")]
    Parse(String),
    #[error("feed unavailable after retries: {0}")]
    Unavailable(String),
}

pub type IntelResult<T> = Result<T, IntelError>;

/// Hard cap on any single feed response body (KEV catalogue is a few MB;
/// anything larger is treated as hostile/broken, not loaded into memory).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Read a response body with a hard size cap instead of `resp.json()`,
/// which buffers unbounded input.
async fn json_capped(resp: reqwest::Response) -> IntelResult<Value> {
    let mut buf: Vec<u8> = Vec::new();
    let mut resp = resp;
    while let Some(chunk) = resp.chunk().await? {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(IntelError::Parse(format!(
                "response exceeds {} byte cap",
                MAX_RESPONSE_BYTES
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| IntelError::Parse(format!("invalid JSON: {e}")))
}

fn valid_cve_id(id: &str) -> bool {
    // CVE-YYYY-NNNN+ : digits only around the dashes, nothing to inject
    // into the request URL.
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Clone)]
pub struct FeedClient {
    http: reqwest::Client,
    nvd_base: String,
    osv_base: String,
    kev_url: String,
}

pub const NVD_DEFAULT: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const OSV_DEFAULT: &str = "https://api.osv.dev/v1";
pub const KEV_DEFAULT: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

impl Default for FeedClient {
    fn default() -> Self {
        Self::new()
    }
}

impl FeedClient {
    pub fn new() -> Self {
        // Redirects: at most 3, and never downgrade https -> http (which
        // could leak the NVD apiKey header or query data in cleartext).
        let redirect = reqwest::redirect::Policy::custom(|attempt| {
            let downgrade = attempt.previous().iter().any(|u| u.scheme() == "https")
                && attempt.url().scheme() != "https";
            if downgrade || attempt.previous().len() >= 3 {
                attempt.stop()
            } else {
                attempt.follow()
            }
        });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(redirect)
            .user_agent(concat!("VulnCore/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            nvd_base: NVD_DEFAULT.to_string(),
            osv_base: OSV_DEFAULT.to_string(),
            kev_url: KEV_DEFAULT.to_string(),
        }
    }
    pub fn with_endpoints(mut self, nvd: &str, osv: &str, kev: &str) -> Self {
        self.nvd_base = nvd.to_string();
        self.osv_base = osv.to_string();
        self.kev_url = kev.to_string();
        self
    }

    async fn get_json_retry(&self, url: &str, api_key: Option<&str>) -> IntelResult<Value> {
        let mut last = String::new();
        for attempt in 0..3 {
            let mut req = self.http.get(url);
            // Never send credentials over cleartext (tests use a local
            // http mock without a key).
            if let Some(k) = api_key.filter(|_| url.starts_with("https://")) {
                req = req.header("apiKey", k);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return json_capped(resp).await;
                    }
                    last = format!("status {status}");
                    if !(status.as_u16() == 429 || status.is_server_error()) {
                        return Err(IntelError::Parse(format!("{url}: {last}")));
                    }
                }
                Err(e) => last = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(500 * 2u64.pow(attempt))).await;
        }
        Err(IntelError::Unavailable(format!("{url}: {last}")))
    }

    /// Fetch one CVE from NVD by id (e.g. CVE-2024-1234). Key from NVD_API_KEY.
    pub async fn fetch_nvd_cve(&self, cve_id: &str) -> IntelResult<Vec<CveRecord>> {
        if !valid_cve_id(cve_id) {
            return Err(IntelError::Parse(format!("invalid CVE id: {cve_id:?}")));
        }
        let key = std::env::var("NVD_API_KEY").ok().filter(|s| !s.is_empty());
        let url = format!("{}?cveId={}&resultsPerPage=10", self.nvd_base, cve_id);
        let v = self.get_json_retry(&url, key.as_deref()).await?;
        Ok(parse_nvd_response(&v))
    }

    /// Query OSV for one package version. Ecosystem: crates.io|PyPI|npm|Maven|NuGet|Go...
    pub async fn query_osv(
        &self,
        name: &str,
        ecosystem: &str,
        version: &str,
    ) -> IntelResult<Vec<CveRecord>> {
        let url = format!("{}/query", self.osv_base.trim_end_matches('/'));
        let mut last = String::new();
        for attempt in 0..3 {
            let resp = self
                .http
                .post(&url)
                .json(&serde_json::json!({
                    "package": {"name": name, "ecosystem": ecosystem},
                    "version": version,
                }))
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => {
                    let v = json_capped(r).await?;
                    return Ok(parse_osv_response(&v));
                }
                Ok(r) => {
                    last = format!("status {}", r.status());
                    if !(r.status().as_u16() == 429 || r.status().is_server_error()) {
                        return Err(IntelError::Parse(format!("{url}: {last}")));
                    }
                }
                Err(e) => last = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(500 * 2u64.pow(attempt))).await;
        }
        Err(IntelError::Unavailable(format!("{url}: {last}")))
    }

    /// Download the whole CISA KEV catalogue.
    pub async fn fetch_kev(&self) -> IntelResult<Vec<CveRecord>> {
        let v = self.get_json_retry(&self.kev_url, None).await?;
        parse_kev_catalogue(&v)
    }
}

fn cvss_of(cve: &Value) -> Option<f64> {
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        if let Some(score) = cve
            .get("metrics")
            .and_then(|m| m.get(key))
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .and_then(|m| m.get("cvssData"))
            .and_then(|d| d.get("baseScore"))
            .and_then(|s| s.as_f64())
        {
            return Some(score);
        }
    }
    None
}

fn nvd_ranges(match_obj: &Value) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let inc = |k: &str| match_obj.get(k).and_then(|v| v.as_str());
    if let Some(v) = inc("versionStartIncluding") {
        parts.push(format!(">={v}"));
    } else if let Some(v) = inc("versionStartExcluding") {
        parts.push(format!(">{v}"));
    }
    if let Some(v) = inc("versionEndIncluding") {
        parts.push(format!("<={v}"));
    } else if let Some(v) = inc("versionEndExcluding") {
        parts.push(format!("<{v}"));
    }
    if parts.is_empty() {
        if let Some(v) = match_obj.get("version").and_then(|x| x.as_str()) {
            if v != "*" && v != "-" {
                parts.push(format!("={v}"));
            }
        }
    }
    if parts.is_empty() {
        parts
    } else {
        vec![parts.join(",")]
    }
}

/// Parse an NVD 2.0 response body into records: one record per distinct
/// CPE product in the configuration (multi-product CVEs are common, e.g.
/// CVE-2021-44228 lists Log4j plus many downstream products). Records
/// share the CVE id and differ by vendor/product.
pub fn parse_nvd_response(v: &Value) -> Vec<CveRecord> {
    let mut out = Vec::new();
    let Some(items) = v.get("vulnerabilities").and_then(|x| x.as_array()) else {
        return out;
    };
    for item in items {
        let Some(cve) = item.get("cve") else { continue };
        let id = cve
            .get("id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        // NVD nests cpeMatch under configurations[].nodes[] (depth varies):
        // walk the whole configurations tree collecting cpeMatch objects.
        fn collect_matches(v: &Value, out: &mut Vec<Value>) {
            match v {
                Value::Object(map) => {
                    for (k, val) in map {
                        if k == "cpeMatch" {
                            if let Some(arr) = val.as_array() {
                                out.extend(arr.iter().cloned());
                            }
                        } else {
                            collect_matches(val, out);
                        }
                    }
                }
                Value::Array(arr) => arr.iter().for_each(|x| collect_matches(x, out)),
                _ => {}
            }
        }
        let mut cpe_matches = Vec::new();
        if let Some(cfg) = cve.get("configurations") {
            collect_matches(cfg, &mut cpe_matches);
        }
        // (vendor, product, cpe, affected) per distinct criteria string.
        let mut variants: Vec<(String, String, Option<String>, Vec<String>)> = Vec::new();
        let mut seen_criteria: Vec<String> = Vec::new();
        for m in &cpe_matches {
            let Some(crit) = m.get("criteria").and_then(|x| x.as_str()) else {
                continue;
            };
            if seen_criteria.iter().any(|c| c == crit) {
                continue;
            }
            seen_criteria.push(crit.to_string());
            if let Ok(parsed) = Cpe::parse(crit) {
                variants.push((
                    parsed.vendor.clone(),
                    parsed.product.clone(),
                    Some(crit.to_string()),
                    nvd_ranges(m),
                ));
            }
        }
        if variants.is_empty() {
            variants.push((String::new(), String::new(), None, Vec::new()));
        }
        let references: Vec<String> = cve
            .get("references")
            .and_then(|r| r.get("url"))
            .and_then(|u| u.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.get("url").and_then(|u| u.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        for (vendor, product, cpe, affected) in variants {
            out.push(CveRecord {
                id: id.clone(),
                vendor,
                product,
                affected,
                cpe,
                cvss: cvss_of(cve),
                kev: false,
                fixed_version: None,
                references: references.clone(),
                source: "NVD".to_string(),
            });
        }
    }
    out
}

/// Parse an OSV /query response into records with introduced/fixed ranges.
pub fn parse_osv_response(v: &Value) -> Vec<CveRecord> {
    let mut out = Vec::new();
    let Some(vulns) = v.get("vulns").and_then(|x| x.as_array()) else {
        return out;
    };
    for vuln in vulns {
        let raw_id = vuln
            .get("id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if raw_id.is_empty() {
            continue;
        }
        let id = vuln
            .get("aliases")
            .and_then(|a| a.as_array())
            .and_then(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .find(|s| s.starts_with("CVE-"))
            })
            .unwrap_or(&raw_id)
            .to_string();
        let mut product = String::new();
        let mut affected: Vec<String> = Vec::new();
        let mut fixed_version: Option<String> = None;
        if let Some(affs) = vuln.get("affected").and_then(|a| a.as_array()) {
            for aff in affs {
                if let Some(pkg) = aff.get("package") {
                    product = pkg
                        .get("name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                }
                if let Some(ranges) = aff.get("ranges").and_then(|r| r.as_array()) {
                    for range in ranges {
                        if range.get("type").and_then(|x| x.as_str()) != Some("SEMVER")
                            && range.get("type").and_then(|x| x.as_str()) != Some("ECOSYSTEM")
                        {
                            continue;
                        }
                        let events = range
                            .get("events")
                            .and_then(|e| e.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let introduced = events
                            .iter()
                            .find_map(|e| e.get("introduced").and_then(|x| x.as_str()));
                        let fixed = events
                            .iter()
                            .find_map(|e| e.get("fixed").and_then(|x| x.as_str()));
                        if fixed_version.is_none() {
                            fixed_version = fixed.map(String::from);
                        }
                        match (introduced, fixed) {
                            (Some(i), Some(f)) => affected.push(format!(">={i},<{f}")),
                            (Some(i), None) => affected.push(format!(">={i}")),
                            _ => {}
                        }
                    }
                }
                if !product.is_empty() {
                    break;
                }
            }
        }
        let references = vuln
            .get("references")
            .and_then(|r| r.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.get("url").and_then(|u| u.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        out.push(CveRecord {
            id,
            vendor: String::new(),
            product,
            affected,
            cpe: None,
            cvss: None,
            kev: false,
            fixed_version,
            references,
            source: "OSV".to_string(),
        });
    }
    out
}

/// Parse the CISA KEV catalogue JSON. Records carry `kev=true` and no version
/// ranges (KEV has none): correlation therefore yields NEEDS_VERIFICATION,
/// which is the honest result — KEV proves exploitation, not applicability.
pub fn parse_kev_catalogue(v: &Value) -> IntelResult<Vec<CveRecord>> {
    let Some(items) = v.get("vulnerabilities").and_then(|x| x.as_array()) else {
        return Err(IntelError::Parse(
            "KEV catalogue: missing 'vulnerabilities' array".into(),
        ));
    };
    let mut out = Vec::new();
    for item in items {
        let id = item
            .get("cveID")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        out.push(CveRecord {
            id,
            vendor: item
                .get("vendorProject")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            product: item
                .get("product")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            affected: Vec::new(),
            cpe: None,
            cvss: None,
            kev: true,
            fixed_version: None,
            references: vec![
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog".to_string(),
            ],
            source: "CISA_KEV".to_string(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};

    #[test]
    fn parses_nvd() {
        let v = json!({"vulnerabilities":[{"cve":{
            "id":"CVE-2024-1111",
            "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]},
            "configurations":[{"nodes":[{"cpeMatch":[
                {"criteria":"cpe:2.3:a:example:app:*:*:*:*:*:*:*","versionStartIncluding":"1.0","versionEndExcluding":"2.0"}
            ]}]}],
            "references":{"url":[{"url":"https://example.com/a"}]}
        }}]});
        let r = parse_nvd_response(&v);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].id, "CVE-2024-1111");
        assert_eq!(r[0].cvss, Some(9.8));
        assert_eq!(r[0].affected, vec![">=1.0,<2.0".to_string()]);
        assert_eq!(r[0].vendor, "example");
    }

    #[test]
    fn parses_osv_and_kev() {
        let v = json!({"vulns":[{"id":"GHSA-x","aliases":["CVE-2025-2222"],
            "affected":[{"package":{"name":"serde","ecosystem":"crates.io"},
                "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.0.210"}]}]}],
            "references":[{"url":"https://osv.dev/x"}]}]});
        let r = parse_osv_response(&v);
        assert_eq!(r[0].id, "CVE-2025-2222");
        assert_eq!(r[0].affected, vec![">=1.0.0,<1.0.210".to_string()]);
        assert_eq!(r[0].fixed_version.as_deref(), Some("1.0.210"));

        let kev: Value = serde_json::from_str(
            r#"{"vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j"}]}"#,
        )
        .unwrap();
        let r = parse_kev_catalogue(&kev).unwrap();
        assert!(r[0].kev);
        assert_eq!(r[0].product, "Log4j");
        assert!(parse_kev_catalogue(&json!({"nope":1})).is_err());
    }

    #[test]
    fn nvd_multi_product_cve_yields_per_product_records() {
        let v = json!({"vulnerabilities":[{"cve":{
            "id":"CVE-2021-44228",
            "configurations":[{"nodes":[{"cpeMatch":[
                {"criteria":"cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"},
                {"criteria":"cpe:2.3:h:siemens:router:*:*:*:*:*:*:*","versionEndExcluding":"1.0"},
                {"criteria":"cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}
            ]}]}],
            "references":{"url":[]}
        }}]});
        let r = parse_nvd_response(&v);
        // Distinct products kept (duplicated criteria deduped), Log4j present.
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(r
            .iter()
            .any(|x| x.product == "log4j" && x.vendor == "apache"));
        assert!(r.iter().all(|x| x.id == "CVE-2021-44228"));
    }

    #[test]
    fn cve_id_validation_blocks_url_injection() {
        assert!(valid_cve_id("CVE-2021-44228"));
        assert!(!valid_cve_id("CVE-2021-44228&resultsPerPage=9999"));
        assert!(!valid_cve_id("x"));
        assert!(!valid_cve_id("CVE-21-1"));
        assert!(!valid_cve_id("CVE-2021-"));
    }

    /// Real HTTP round-trip against a one-shot local mock server.
    #[tokio::test]
    async fn fetch_kev_over_mock_http() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = r#"{"vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j"}]}"#;
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(), body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let client = FeedClient::new().with_endpoints(
            "http://unused",
            "http://unused",
            &format!("http://{addr}/catalog.json"),
        );
        let records = client.fetch_kev().await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, "CVE-2021-44228");
    }
}
