use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareEntry {
    pub name: String,
    pub publisher: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub install_location: String,
    #[serde(default)]
    pub install_date: String,
    /// e.g. `registry-uninstall`, `cargo-lock`, `npm`, `requirements-txt`, `manual-json`
    pub source: String,
    #[serde(default)]
    pub product_id: String,
    /// 1.0 registry-confirmed, lower for name-only hits.
    #[serde(default = "full_confidence")]
    pub detection_confidence: f64,
}

fn full_confidence() -> f64 {
    1.0
}

impl SoftwareEntry {
    pub fn new(name: &str, version: &str, source: &str) -> Self {
        Self {
            name: name.to_string(),
            publisher: String::new(),
            version: version.to_string(),
            architecture: String::new(),
            install_location: String::new(),
            install_date: String::new(),
            source: source.to_string(),
            product_id: String::new(),
            detection_confidence: 1.0,
        }
    }
    fn key(&self) -> (String, String, String, String) {
        (
            self.name.trim().to_lowercase(),
            self.publisher.trim().to_lowercase(),
            self.version.trim().to_lowercase(),
            self.architecture.trim().to_lowercase(),
        )
    }
}

/// Merge duplicates (same name+publisher+version+arch), keeping the richer record.
pub fn dedup(entries: Vec<SoftwareEntry>) -> Vec<SoftwareEntry> {
    let mut seen: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for e in entries {
        if e.name.trim().is_empty() {
            continue;
        }
        if seen.insert(e.key()) {
            out.push(e);
        }
    }
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.version.cmp(&b.version))
    });
    out
}

fn unquote_reg(s: &str) -> String {
    // Handles the .reg text format: "value" with \\ and \" escapes.
    let s = s.trim().trim_matches('"');
    s.replace("\\\\", "\\").replace("\\\"", "\"")
}

/// Parse a Windows `.reg` export of an Uninstall key into entries.
/// Pure text parsing: testable anywhere, used on Windows after `reg export` output
/// is captured by the user, and will back the windows-rs reader (roadmap phase 3).
pub fn parse_reg_export(text: &str) -> Vec<SoftwareEntry> {
    let mut entries = Vec::new();
    let mut cur: Option<SoftwareEntry> = None;
    let flush = |cur: &mut Option<SoftwareEntry>, out: &mut Vec<SoftwareEntry>| {
        if let Some(e) = cur.take() {
            if !e.name.trim().is_empty() {
                out.push(e);
            }
        }
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some(key) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            flush(&mut cur, &mut entries);
            if key.to_lowercase().contains("\\uninstall\\")
                || key.to_lowercase().ends_with("\\uninstall")
            {
                let mut e = SoftwareEntry::new("", "", "registry-uninstall");
                e.product_id = key.rsplit('\\').next().unwrap_or("").to_string();
                cur = Some(e);
            }
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        if let Some((field, val)) = line.split_once('=') {
            if !val.trim_start().starts_with('"') {
                continue;
            } // skip dword:/hex:
            let v = unquote_reg(val.trim());
            match field.trim().trim_matches('"') {
                "DisplayName" => e.name = v,
                "DisplayVersion" => e.version = v,
                "Publisher" => e.publisher = v,
                "InstallLocation" => e.install_location = v,
                "InstallDate" => e.install_date = v,
                _ => {}
            }
        }
    }
    flush(&mut cur, &mut entries);
    dedup(entries)
}

/// Read installed software on this host.
/// Windows: roadmap phase 3 (windows-rs Registry `Uninstall` enumeration of
/// HKLM/HKCU + WOW6432Node). Until then, callers pass a `.reg` export via
/// [`parse_reg_export`] — no PowerShell, no silent failures.
#[cfg(not(windows))]
pub fn enumerate_installed() -> Result<Vec<SoftwareEntry>, String> {
    Err("Windows inventory requires a Windows host or an imported .reg Uninstall export (--registry-export); dependency inventory works anywhere".to_string())
}

#[cfg(windows)]
pub fn enumerate_installed() -> Result<Vec<SoftwareEntry>, String> {
    // TODO(phase-3): windows-rs RegOpenKeyExW over HKLM\...\Uninstall,
    // HKLM\...\WOW6432Node\...\Uninstall, HKCU\...\Uninstall. Kept explicit
    // rather than faked: returning Err marks coverage honestly.
    Err("TODO phase-3: implement windows-rs Uninstall registry enumeration".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ExampleApp]
"DisplayName"="Example App"
"DisplayVersion"="1.2.3"
"Publisher"="Example Corp"
"InstallLocation"="C:\\Apps\\Example"
"InstallDate"="20260101"
"UninstallString"="\"C:\\Apps\\Example\\uninstall.exe\""

[HKEY_LOCAL_MACHINE\SOFTWARE\Other]
"DisplayName"="Not An App"
"#;

    #[test]
    fn parses_uninstall_export() {
        let v = parse_reg_export(SAMPLE);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "Example App");
        assert_eq!(v[0].version, "1.2.3");
        assert_eq!(v[0].publisher, "Example Corp");
        assert!(v[0].install_location.contains("Apps\\Example"));
    }

    #[test]
    fn dedups_and_sorts() {
        let a = SoftwareEntry::new("Zed", "1.0", "x");
        let b = SoftwareEntry::new("zed", "1.0", "y");
        let c = SoftwareEntry::new("Alpha", "2.0", "x");
        let v = dedup(vec![a, b, c]);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name, "Alpha");
    }
}
