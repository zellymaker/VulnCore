use crate::inventory::SoftwareEntry;
use crate::vuln::Finding;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanReport {
    pub generated_by: String,
    pub intelligence_source: String,
    pub inventory_count: usize,
    pub finding_count: usize,
    pub inventory: Vec<SoftwareEntry>,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn new(
        intelligence_source: &str,
        inventory: Vec<SoftwareEntry>,
        findings: Vec<Finding>,
    ) -> Self {
        Self {
            generated_by: "VulnCore 0.1.0".to_string(),
            intelligence_source: intelligence_source.to_string(),
            inventory_count: inventory.len(),
            finding_count: findings.len(),
            inventory,
            findings,
        }
    }
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }
    pub fn to_csv(&self) -> String {
        let mut s = String::from("cve_id,software,installed_version,status,risk_level,risk_score,fixed_version,patch_available,source,explanation\n");
        for f in &self.findings {
            let row = [
                f.cve_id.clone(),
                f.software.clone(),
                f.installed_version.clone(),
                f.status.to_string(),
                f.risk.level.to_string(),
                f.risk.score.to_string(),
                f.fixed_version.clone().unwrap_or_default(),
                f.patch_available.to_string(),
                f.source.clone(),
                f.risk.explanation.clone(),
            ];
            s.push_str(
                &row.iter()
                    .map(|c| csv_escape(c))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            s.push('\n');
        }
        s
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::RiskLevel;
    use crate::vuln::MatchStatus;

    #[test]
    fn csv_escapes_quotes_and_commas() {
        let f = Finding {
            cve_id: "CVE-1".into(),
            software: "App, \"Pro\"".into(),
            installed_version: "1.0".into(),
            status: MatchStatus::ConfirmedMatch,
            risk: crate::risk::RiskAssessment {
                level: RiskLevel::High,
                score: 7.5,
                explanation: "x".into(),
            },
            fixed_version: None,
            patch_available: false,
            source: "NVD".into(),
            explanation: "y".into(),
        };
        let r = ScanReport::new("test", vec![], vec![f]);
        let csv = r.to_csv();
        assert!(csv.contains("\"App, \"\"Pro\"\"\""), "{csv}");
        assert!(r.to_json().unwrap().contains("\"finding_count\": 1"));
    }
}
