use crate::inventory::SoftwareEntry;
use std::path::Path;

/// Parse `Cargo.lock` (`[[package]]` blocks). Versionless/workspace entries
/// (no version line) are skipped rather than guessed.
pub fn parse_cargo_lock(text: &str) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    let (mut name, mut version) = (String::new(), String::new());
    let flush = |name: &mut String, version: &mut String, out: &mut Vec<SoftwareEntry>| {
        if !name.is_empty() && !version.is_empty() {
            out.push(SoftwareEntry::new(name, version, "cargo-lock"));
        }
        name.clear();
        version.clear();
    };
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            flush(&mut name, &mut version, &mut out);
        } else if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "name" => name = v.trim().trim_matches('"').to_string(),
                "version" => version = v.trim().trim_matches('"').to_string(),
                _ => {}
            }
        }
    }
    flush(&mut name, &mut version, &mut out);
    out
}

/// Parse `requirements.txt`: `name==1.2.3`, `name>=1,<3`, extras and comments handled.
/// Version recorded is the spec text; correlation only confirms on exact pins.
pub fn parse_requirements(text: &str) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let end = line
            .find(['=', '<', '>', '!', '~', ';', '[', ' '])
            .unwrap_or(line.len());
        let (name, spec) = (
            line[..end].trim(),
            line[end..].trim().trim_start_matches(';').trim(),
        );
        if !name.is_empty() {
            let version = spec.strip_prefix("==").map(str::trim).unwrap_or(spec);
            out.push(SoftwareEntry::new(name, version, "requirements-txt"));
        }
    }
    out
}

/// Parse `package.json` dependencies + devDependencies (spec kept verbatim).
pub fn parse_package_json(text: &str) -> Result<Vec<SoftwareEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("package.json: {e}"))?;
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(map) = v.get(section).and_then(|s| s.as_object()) {
            for (name, ver) in map {
                let spec = ver.as_str().unwrap_or("");
                let version = exact_version_in_spec(spec);
                out.push(SoftwareEntry::new(name, &version, "npm"));
            }
        }
    }
    Ok(out)
}

/// `^1.2.3` -> `1.2.3`, `~2.0` -> `2.0`, `>=1,<2` -> `` (range, cannot confirm).
pub fn exact_version_in_spec(spec: &str) -> String {
    let s = spec.trim().trim_start_matches(['=', '^', '~', 'v']);
    let first = s.split([',', ' ', '|']).next().unwrap_or("");
    if first.chars().next().is_some_and(|c| c.is_ascii_digit()) && !s.contains(['<', '>']) {
        first.to_string()
    } else {
        String::new()
    }
}

/// Inventory every supported lock/manifest found directly in `dir` (non-recursive,
/// read-only). Missing files are simply absent, never an error.
pub fn inventory_dir(dir: &Path) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
    if let Some(t) = read("Cargo.lock") {
        out.extend(parse_cargo_lock(&t));
    }
    if let Some(t) = read("requirements.txt") {
        out.extend(parse_requirements(&t));
    }
    if let Some(t) = read("package.json") {
        match parse_package_json(&t) {
            Ok(mut v) => out.append(&mut v),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    crate::inventory::dedup(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_lock_blocks() {
        let v = parse_cargo_lock("[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+\"\n\n[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].version, "1.0.219");
    }

    #[test]
    fn requirements_pins_and_ranges() {
        let v = parse_requirements(
            "# comment\nrequests==2.32.0\nflask>=2,<4\n-e git+https://x\nnumpy\n",
        );
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].version, "2.32.0");
        assert_eq!(v[1].version, ">=2,<4");
    }

    #[test]
    fn package_json_specs() {
        let v = parse_package_json(
            r#"{"dependencies":{"react":"^18.2.0"},"devDependencies":{"vite":">=5"}}"#,
        )
        .unwrap();
        assert_eq!(v[0].version, "18.2.0");
        assert_eq!(v[1].version, ""); // range only: correlation cannot confirm
    }
}
