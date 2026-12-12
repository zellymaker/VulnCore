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
    #[serde(default)]
    pub recommendation: String,
}

fn recommendation_for(check: &str, status: CheckStatus) -> String {
    match status {
        CheckStatus::Pass => "No action required.".into(),
        CheckStatus::Unknown => {
            "Re-run on Windows with read access to the relevant registry keys/APIs, or supply an observed posture JSON.".into()
        }
        _ => match check {
            "defender_enabled" | "defender_realtime" => {
                "Open Windows Security > Virus & threat protection and re-enable protection (admin required).".into()
            }
            "firewall_domain" | "firewall_private" | "firewall_public" => {
                "Enable the Windows Firewall profile in Windows Defender Firewall settings (admin required).".into()
            }
            "uac_enabled" => "Re-enable UAC in Control Panel > User Accounts (admin required).".into(),
            "secure_boot" => "Enable Secure Boot in UEFI firmware setup; check OEM documentation.".into(),
            "tpm_present" => "Enable TPM in firmware (PCH/Firmware TPM) if the hardware supports it.".into(),
            "bitlocker_enabled" => "Enable BitLocker on the OS drive via Settings > Privacy & security > Device encryption.".into(),
            "remote_desktop" => "Disable Remote Desktop if unused, or require NLA and strong authentication.".into(),
            "smb1" => "Disable SMBv1 (Windows Features / LanmanServer SMB1=0) and use SMB 2/3.".into(),
            "windows_update" => "Run Windows Update and install pending security updates.".into(),
            _ => "Review the setting in Windows Security / Group Policy.".into(),
        },
    }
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
            recommendation: recommendation_for(name, CheckStatus::Unknown),
        },
        Some(x) if x == want_true => AuditFinding {
            check: name.into(),
            status: CheckStatus::Pass,
            detail: detail_true.into(),
            recommendation: recommendation_for(name, CheckStatus::Pass),
        },
        _ => AuditFinding {
            check: name.into(),
            status: CheckStatus::Fail,
            detail: detail_false.into(),
            recommendation: recommendation_for(name, CheckStatus::Fail),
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

/// Host facts via sysinfo (works on any OS; used for report headers).
pub fn system_info() -> serde_json::Value {
    let mut sys = sysinfo::System::new();
    sys.refresh_all();
    serde_json::json!({
        "os_name": sysinfo::System::name(),
        "os_version": sysinfo::System::os_version(),
        "kernel_version": sysinfo::System::kernel_version(),
        "cpu_count": sys.cpus().len(),
        "total_memory_bytes": sys.total_memory(),
    })
}

/// Probe the host via the Windows registry (windows-rs, read-only).
/// Fields that need firmware/TBS/COM (Secure Boot, TPM, BitLocker volume
/// state, Windows Update agent) stay `None` => UNKNOWN rather than guessed;
/// see docs/WINDOWS.md. On non-Windows hosts everything is UNKNOWN.
pub fn probe() -> SystemPosture {
    #[cfg(windows)]
    {
        use crate::platform::reg_dword_at as dword;
        let fw = |profile: &str| {
            dword(
                &format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\{profile}"),
                "EnableFirewall",
            )
            .map(|v| v != 0)
        };
        SystemPosture {
            defender_enabled: dword(
                "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                "DisableAntiSpyware",
            )
            .map(|v| v == 0),
            defender_realtime: dword(
                "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
                "DisableRealtimeMonitoring",
            )
            .map(|v| v == 0),
            firewall_domain: fw("DomainProfile"),
            firewall_private: fw("PrivateProfile"),
            firewall_public: fw("PublicProfile"),
            uac_enabled: dword(
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                "EnableLUA",
            )
            .map(|v| v != 0),
            remote_desktop_enabled: dword(
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
                "fDenyTSConnections",
            )
            .map(|v| v == 0),
            smb1_enabled: dword(
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                "SMB1",
            )
            .map(|v| v != 0),
            ..Default::default()
        }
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
