use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Informational => "INFORMATIONAL",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub level: RiskLevel,
    pub score: f64, // 0..=10, see formula
    pub explanation: String,
}

/// How reachable the vulnerable component is. Multiplier applied after the
/// base formula (see `assess_ex`): InternetFacing x1.15, others x1.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Exposure {
    Internal,
    InternetFacing,
    Unknown,
}

/// Documented formula (no arbitrary inflation):
///   base  = CVSS if known, else 0.0
///   score = clamp(base + (KEV ? 2.0 : 0.0), 0, 10), then `* confidence` when
///           confidence < 1 only if CVSS is known (unknown data stays unknown),
///           then `* exposure` (InternetFacing 1.15 / else 1.0), capped at 10.
/// Unknown CVSS + not KEV -> INFORMATIONAL score 0: insufficient data, not "safe".
/// Patch availability is reported, never used to silently lower the score.
pub fn assess(
    cvss: Option<f64>,
    kev: bool,
    confidence: f64,
    patch_available: bool,
) -> RiskAssessment {
    assess_ex(cvss, kev, confidence, patch_available, Exposure::Unknown)
}

pub fn assess_ex(
    cvss: Option<f64>,
    kev: bool,
    confidence: f64,
    patch_available: bool,
    exposure: Exposure,
) -> RiskAssessment {
    let conf = confidence.clamp(0.0, 1.0);
    if cvss.is_none() && !kev {
        return RiskAssessment {
            level: RiskLevel::Informational, score: 0.0,
            explanation: format!("no CVSS score and not in CISA KEV; insufficient data to rate (patch_available={patch_available})"),
        };
    }
    let base = cvss.unwrap_or(0.0);
    let mut score = (base + if kev { 2.0 } else { 0.0 }).clamp(0.0, 10.0);
    if cvss.is_some() {
        score *= conf;
    }
    let exposure_factor = match exposure {
        Exposure::InternetFacing => 1.15,
        _ => 1.0,
    };
    score = (score * exposure_factor).clamp(0.0, 10.0);
    let level = if score >= 9.0 {
        RiskLevel::Critical
    } else if score >= 7.0 {
        RiskLevel::High
    } else if score >= 4.0 {
        RiskLevel::Medium
    } else if score > 0.0 {
        RiskLevel::Low
    } else {
        RiskLevel::Informational
    };
    RiskAssessment {
        level,
        score: (score * 100.0).round() / 100.0,
        explanation: format!(
            "cvss={} kev_bonus={} confidence={conf:.2} exposure={exposure:?} factor={exposure_factor} patch_available={patch_available}",
            cvss.map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".into()),
            if kev { "+2.0 (CISA KEV)" } else { "0" }
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kev_lifts_and_caps() {
        let r = assess(Some(9.5), true, 1.0, true);
        assert_eq!(r.level, RiskLevel::Critical);
        assert_eq!(r.score, 10.0);
    }

    #[test]
    fn unknown_stays_unknown() {
        let r = assess(None, false, 1.0, false);
        assert_eq!(r.level, RiskLevel::Informational);
        assert_eq!(r.score, 0.0);
        assert!(r.explanation.contains("insufficient data"));
    }

    #[test]
    fn exposure_lifts_but_caps() {
        let r = assess_ex(Some(9.0), false, 1.0, false, Exposure::InternetFacing);
        assert_eq!(r.score, 10.0); // 9.0 * 1.15 = 10.35 -> capped
        let internal = assess_ex(Some(9.0), false, 1.0, false, Exposure::Internal);
        assert_eq!(internal.score, 9.0);
        assert!(r.explanation.contains("InternetFacing"));
    }

    #[test]
    fn confidence_scales_known_cvss() {
        let r = assess(Some(8.0), false, 0.5, false);
        assert_eq!(r.score, 4.0);
        assert_eq!(r.level, RiskLevel::Medium);
    }
}
