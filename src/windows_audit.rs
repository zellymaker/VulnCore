use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Warning,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub check: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// Observed posture. `None` = could not be read (no privilege / API absent):
/// absence of data is UNKNOWN, never evidence of a problem (per spec §7).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemPosture {
    #[serde(default)]
    pub defender_enabled: Option<bool>,
    #[serde(default)]
    pub defender_realtime: Option<bool>,
    #[serde(default)]
    pub firewall_domain: Option<bool>,
    #[serde(default)]
    pub firewall_private: Option<bool>,
    #[serde(default)]
    pub firewall_public: Option<bool>,
    #[serde(default)]
    pub uac_enabled: Option<bool>,
    #[serde(default)]
    pub secure_boot: Option<bool>,
    #[serde(default)]
    pub tpm_present: Option<bool>,
    #[serde(default)]
    pub bitlocker_enabled: Option<bool>,
    #[serde(default)]
    pub remote_desktop_enabled: Option<bool>,
    #[serde(default)]
    pub smb1_enabled: Option<bool>,
    #[serde(default)]
    pub windows_updated_recently: Option<bool>,
}

fn good(
    name: &str,
    v: Option<bool>,
    want_true: bool,
    detail_true: &str,
    detail_false: &str,
) -> AuditFinding {
    match v {
        None => AuditFinding {
            check: name.into(),
            status: CheckStatus::Unknown,
            detail: format!("{name}: could not be determined on this host"),
        },
        Some(x) if x == want_true => AuditFinding {
            check: name.into(),
            status: CheckStatus::Pass,
            detail: detail_true.into(),
        },
        _ => AuditFinding {
            check: name.into(),
            status: CheckStatus::Fail,
            detail: detail_false.into(),
        },
    }
}

/// Pure evaluation of an observed posture. Read-only: nothing here changes
/// system settings, disables protections, or runs PowerShell.
pub fn evaluate(p: &SystemPosture) -> Vec<AuditFinding> {
    vec![
        good(
            "defender_enabled",
            p.defender_enabled,
            true,
            "Defender enabled",
            "Defender is disabled",
        ),
        good(
            "defender_realtime",
            p.defender_realtime,
            true,
            "Real-time protection on",
            "Real-time protection off",
        ),
        good(
            "firewall_domain",
            p.firewall_domain,
            true,
            "Domain firewall on",
            "Domain firewall off",
        ),
        good(
            "firewall_private",
            p.firewall_private,
            true,
            "Private firewall on",
            "Private firewall off",
        ),
        good(
            "firewall_public",
            p.firewall_public,
            true,
            "Public firewall on",
            "Public firewall off",
        ),
        good(
            "uac_enabled",
            p.uac_enabled,
            true,
            "UAC enabled",
            "UAC disabled",
        ),
        good(
            "secure_boot",
            p.secure_boot,
            true,
            "Secure Boot on",
            "Secure Boot off (unsupported firmware may report this)",
        ),
        good(
            "tpm_present",
            p.tpm_present,
            true,
            "TPM present",
            "No TPM detected",
        ),
        good(
            "bitlocker_enabled",
            p.bitlocker_enabled,
            true,
            "BitLocker on (at least one volume)",
            "BitLocker not enabled on any checked volume",
        ),
        // Inverted checks: enabled = exposure.
        good(
            "remote_desktop",
            p.remote_desktop_enabled,
            false,
            "Remote Desktop disabled",
            "Remote Desktop is enabled: ensure NLA + strong auth",
        ),
        good(
            "smb1",
            p.smb1_enabled,
            false,
            "SMBv1 disabled",
            "SMBv1 enabled: deprecated, disable it",
        ),
        good(
            "windows_update",
            p.windows_updated_recently,
            true,
            "Recent updates installed",
            "No recent security update found",
        ),
    ]
}

/// Probe the host. Windows-native probing via windows-rs is roadmap phase 3;
/// on any other host every field stays `None` (UNKNOWN), which is honest.
pub fn probe() -> SystemPosture {
    #[cfg(windows)]
    {
        // TODO(phase-3): Defender quiries via WMI/registry, firewall via
        // INetFwPolicy2 COM, Secure Boot via firmware variable, TPM via TBS.
        SystemPosture::default()
    }
    #[cfg(not(windows))]
    {
        SystemPosture::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_data_is_unknown_not_fail() {
        for f in evaluate(&SystemPosture::default()) {
            assert_eq!(f.status, CheckStatus::Unknown, "{}", f.check);
        }
    }

    #[test]
    fn disabled_defender_fails_and_smb1_enabled_fails() {
        let p = SystemPosture {
            defender_enabled: Some(false),
            smb1_enabled: Some(true),
            ..Default::default()
        };
        let v = evaluate(&p);
        assert_eq!(
            v.iter()
                .find(|f| f.check == "defender_enabled")
                .unwrap()
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            v.iter().find(|f| f.check == "smb1").unwrap().status,
            CheckStatus::Fail
        );
    }
}
