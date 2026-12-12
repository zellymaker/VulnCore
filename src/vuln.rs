use crate::inventory::SoftwareEntry;
use crate::risk::{assess, RiskAssessment};
use crate::version::{Version, VersionRange};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MatchStatus {
    ConfirmedMatch,
    PotentialMatch,
    NeedsVerification,
    NotAffected,
    Unknown,
}

impl std::fmt::Display for MatchStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::ConfirmedMatch => "CONFIRMED MATCH",
            Self::PotentialMatch => "POTENTIAL MATCH",
            Self::NeedsVerification => "NEEDS VERIFICATION",
            Self::NotAffected => "NOT AFFECTED",
            Self::Unknown => "UNKNOWN",
        };
        write!(f, "{s}")
    }
}

/// Minimal CPE 2.3 (`cpe:2.3:part:vendor:product:version:...`). Wildcards `*`
/// and NA `-` in version mean "use affected ranges instead".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpe {
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
}

impl Cpe {
    pub fn parse(s: &str) -> Result<Self, String> {
        let fields: Vec<&str> = s.split(':').collect();
        if fields.len() < 6 || fields[0] != "cpe" || fields[1] != "2.3" {
            return Err(format!("not a CPE 2.3 URI: {s:?}"));
        }
        Ok(Self {
            part: fields[2].to_string(),
            vendor: fields[3].to_string(),
            product: fields[4].to_string(),
            version: fields[5].to_string(),
        })
    }
}

/// Local intelligence record. This is the on-disk cache format loaded by
/// `--cve-db`; NVD/OSV/CISA sync populates it (roadmap phase 2). Fields map
/// 1:1 to NVD 2.0 / OSV / KEV records where applicable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveRecord {
    pub id: String, // CVE-YYYY-NNNN or OSV id
    #[serde(default)]
    pub vendor: String,
    pub product: String,
    /// Version-range specs, e.g. `[">=1.0,<2.0"]`. Any match = affected.
    #[serde(default)]
    pub affected: Vec<String>,
    #[serde(default)]
    pub cpe: Option<String>,
    #[serde(default)]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub kev: bool,
    #[serde(default)]
    pub fixed_version: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    /// `NVD` | `OSV` | `CISA_KEV` | `LOCAL`
    #[serde(default = "local_source")]
    pub source: String,
}

fn local_source() -> String {
    "LOCAL".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub cve_id: String,
    pub software: String,
    pub installed_version: String,
    pub status: MatchStatus,
    pub risk: RiskAssessment,
    pub fixed_version: Option<String>,
    pub patch_available: bool,
    pub source: String,
    pub explanation: String,
    pub recommendation: String,
}

impl CveRecord {
    fn version_affected(&self, installed: &Version) -> Option<bool> {
        // CPE exact version wins when it is concrete.
        if let Some(cpe_raw) = &self.cpe {
            if let Ok(cpe) = Cpe::parse(cpe_raw) {
                if cpe.version != "*" && cpe.version != "-" {
                    return Version::parse(&cpe.version)
                        .ok()
                        .map(|v| installed.compare(&v) == Ordering::Equal);
                }
            }
        }
        if self.affected.is_empty() {
            return None;
        }
        let mut any_parseable = false;
        for spec in &self.affected {
            if let Ok(r) = VersionRange::parse(spec) {
                any_parseable = true;
                if r.contains(installed) {
                    return Some(true);
                }
            }
        }
        if any_parseable {
            Some(false)
        } else {
            None
        }
    }
}

/// Correlate one software entry against one CVE record.
/// Product-name-only equality with a *different* vendor is never CONFIRMED.
pub fn correlate(entry: &SoftwareEntry, cve: &CveRecord) -> Finding {
    let patch = cve.fixed_version.is_some();
    let vendor_match = cve.vendor.is_empty()
        || cve.vendor == "*"
        || cve.vendor.eq_ignore_ascii_case(&entry.publisher)
        || cpe_vendor_matches(cve, &entry.publisher);
    let product_match =
        cve.product.eq_ignore_ascii_case(&entry.name) || cpe_product_matches(cve, &entry.name);

    let (status, why) = if !product_match {
        (
            MatchStatus::Unknown,
            "product identity does not match".to_string(),
        )
    } else if !vendor_match {
        (
            MatchStatus::NeedsVerification,
            format!(
                "product matches but vendor {:?} != publisher {:?}",
                cve.vendor, entry.publisher
            ),
        )
    } else {
        match Version::parse(&entry.version) {
            Err(e) => (
                MatchStatus::NeedsVerification,
                format!("installed version {:?} unparseable: {e}", entry.version),
            ),
            Ok(v) => match cve.version_affected(&v) {
                Some(true) => (
                    MatchStatus::ConfirmedMatch,
                    format!(
                        "vendor+product match, {} in affected range {:?}",
                        entry.version, cve.affected
                    ),
                ),
                Some(false) => (
                    MatchStatus::NotAffected,
                    format!(
                        "vendor+product match, {} outside affected range {:?}",
                        entry.version, cve.affected
                    ),
                ),
                None => (
                    MatchStatus::NeedsVerification,
                    "no usable CPE version or affected range".to_string(),
                ),
            },
        }
    };
    let risk = assess(cve.cvss, cve.kev, entry.detection_confidence, patch);
    let recommendation =
        match (&status, &cve.fixed_version) {
            (MatchStatus::ConfirmedMatch, Some(fixed)) => {
                format!(
                    "Upgrade {} from {} to {} (vendor fixed version); verify after update",
                    entry.name, entry.version, fixed
                )
            }
            (MatchStatus::ConfirmedMatch, None) => format!(
            "No fixed version published for {}; check vendor advisory{} and isolate the component",
            cve.id,
            cve.references.first().map(|r| format!(": {r}")).unwrap_or_default()
        ),
            (MatchStatus::NeedsVerification, _) => {
                "Verify vendor/product/version manually before treating as vulnerable".to_string()
            }
            (MatchStatus::PotentialMatch, _) => {
                "Verify vendor/product/version manually before treating as vulnerable".to_string()
            }
            _ => "No action required for this record".to_string(),
        };
    Finding {
        cve_id: cve.id.clone(),
        software: entry.name.clone(),
        installed_version: entry.version.clone(),
        status,
        risk,
        fixed_version: cve.fixed_version.clone(),
        patch_available: patch,
        source: cve.source.clone(),
        explanation: why,
        recommendation,
    }
}

fn cpe_product_matches(cve: &CveRecord, product: &str) -> bool {
    cve.cpe
        .as_deref()
        .and_then(|c| Cpe::parse(c).ok())
        .is_some_and(|c| c.product.eq_ignore_ascii_case(product))
}
fn cpe_vendor_matches(cve: &CveRecord, vendor: &str) -> bool {
    cve.cpe
        .as_deref()
        .and_then(|c| Cpe::parse(c).ok())
        .is_some_and(|c| c.vendor == "*" || c.vendor.eq_ignore_ascii_case(vendor))
}

/// All non-UNKNOWN findings. NOT AFFECTED rows are kept: an explicit
/// "checked, not vulnerable" is useful audit evidence. Unknown has no signal.
pub fn correlate_all(entries: &[SoftwareEntry], cves: &[CveRecord]) -> Vec<Finding> {
    let mut out = Vec::new();
    for e in entries {
        for c in cves {
            let f = correlate(e, c);
            if f.status != MatchStatus::Unknown {
                out.push(f);
            }
        }
    }
    out.sort_by(|a, b| {
        b.risk
            .level
            .cmp(&a.risk.level)
            .then(a.cve_id.cmp(&b.cve_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, publisher: &str, version: &str) -> SoftwareEntry {
        let mut e = SoftwareEntry::new(name, version, "test");
        e.publisher = publisher.to_string();
        e
    }
    fn cve() -> CveRecord {
        CveRecord {
            id: "CVE-2026-0001".into(),
            vendor: "example".into(),
            product: "app".into(),
            affected: vec![">=1.0,<2.0".into()],
            cpe: None,
            cvss: Some(9.8),
            kev: true,
            fixed_version: Some("2.0.1".into()),
            references: vec![],
            source: "NVD".into(),
        }
    }

    #[test]
    fn confirmed_and_scored() {
        let f = correlate(&entry("App", "Example", "1.5"), &cve());
        assert_eq!(f.status, MatchStatus::ConfirmedMatch);
        assert_eq!(f.risk.level, crate::risk::RiskLevel::Critical); // 9.8 + KEV, capped
    }

    #[test]
    fn outside_range_not_affected() {
        let f = correlate(&entry("App", "Example", "2.0"), &cve());
        assert_eq!(f.status, MatchStatus::NotAffected);
    }

    #[test]
    fn vendor_mismatch_never_confirmed() {
        let f = correlate(&entry("App", "Someone Else", "1.5"), &cve());
        assert_eq!(f.status, MatchStatus::NeedsVerification);
    }

    #[test]
    fn unrelated_is_unknown() {
        let f = correlate(&entry("Other", "Example", "1.5"), &cve());
        assert_eq!(f.status, MatchStatus::Unknown);
    }

    #[test]
    fn cpe_parsing_and_wildcard_version() {
        let cpe = Cpe::parse("cpe:2.3:a:example:app:*:*:*:*:*:*:*").unwrap();
        assert_eq!(cpe.product, "app");
        assert!(Cpe::parse("cpe:2.2:a:x:y:1").is_err());
        let mut c = cve();
        c.cpe = Some("cpe:2.3:a:example:app:*:*:*:*:*:*:*".into());
        c.affected = vec!["=1.5".into()];
        assert_eq!(
            correlate(&entry("App", "Example", "1.5"), &c).status,
            MatchStatus::ConfirmedMatch
        );
    }
}
