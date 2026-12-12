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

fn toml_packages(text: &str, source: &str) -> Vec<SoftwareEntry> {
    // Shared shape: Cargo.lock and poetry.lock both use [[package]] name/version.
    let mut out = Vec::new();
    let (mut name, mut version) = (String::new(), String::new());
    let flush = |name: &mut String, version: &mut String, out: &mut Vec<SoftwareEntry>| {
        if !name.is_empty() && !version.is_empty() {
            out.push(SoftwareEntry::new(name, version, source));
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

/// poetry.lock [[package]] blocks.
pub fn parse_poetry_lock(text: &str) -> Vec<SoftwareEntry> {
    toml_packages(text, "poetry-lock")
}

/// npm package-lock.json v2/v3 `packages` map (node_modules/... -> version).
pub fn parse_package_lock(text: &str) -> Result<Vec<SoftwareEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("package-lock.json: {e}"))?;
    let mut out = Vec::new();
    if let Some(pkgs) = v.get("packages").and_then(|p| p.as_object()) {
        for (path, meta) in pkgs {
            if path.is_empty() {
                continue;
            }
            let name = path.rsplit("node_modules/").next().unwrap_or(path);
            if let Some(ver) = meta.get("version").and_then(|x| x.as_str()) {
                out.push(SoftwareEntry::new(name, ver, "npm-lock"));
            }
        }
    }
    Ok(out)
}

fn yarn_name(header: &str) -> String {
    let h = header.trim().trim_end_matches(':').trim_matches('"');
    // react@^18, @scope/pkg@^1 -> strip the @range suffix.
    let search_from = if let Some(rest) = h.strip_prefix('@') {
        rest.find('@').map(|i| i + 1)
    } else {
        h.find('@')
    };
    match search_from {
        Some(i) => h[..i].to_string(),
        None => h.to_string(),
    }
}

/// yarn.lock (v1) stanzas: header line then `  version "x.y.z"`.
pub fn parse_yarn_lock(text: &str) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    let mut name = String::new();
    for line in text.lines() {
        if !line.starts_with(' ') && line.ends_with(':') && !line.starts_with('#') {
            name = yarn_name(line);
        } else if let Some(rest) = line.trim().strip_prefix("version") {
            let ver = rest.trim().trim_matches([' ', '"']);
            if !name.is_empty() && !ver.is_empty() {
                out.push(SoftwareEntry::new(&name, ver, "yarn-lock"));
            }
        }
    }
    out
}

/// pnpm-lock.yaml package keys: `  /name/version:` or `  name@version:`.
pub fn parse_pnpm_lock(text: &str) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim().trim_end_matches(':');
        let (name, version) = if let Some(rest) = t.strip_prefix('/') {
            // /@scope/name/version or /name/version
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() >= 2 {
                if parts[0].starts_with('@') && parts.len() >= 3 {
                    (
                        format!("{}/{}", parts[0], parts[1]),
                        parts[2].split('@').next().unwrap_or("").to_string(),
                    )
                } else {
                    (
                        parts[0].to_string(),
                        parts[1].split('@').next().unwrap_or("").to_string(),
                    )
                }
            } else {
                continue;
            }
        } else if line.starts_with("  ")
            && !line.starts_with("    ")
            && t.contains('@')
            && !t.contains(' ')
        {
            let body = t.trim_start_matches('/');
            let at = if let Some(rest) = body.strip_prefix('@') {
                rest.find('@').map(|i| i + 1).unwrap_or(body.len())
            } else {
                body.find('@').unwrap_or(body.len())
            };
            (
                body[..at].to_string(),
                body[at + 1..].split('@').next().unwrap_or("").to_string(),
            )
        } else {
            continue;
        };
        if !name.is_empty() && crate::version::Version::parse(&version).is_ok() {
            out.push(SoftwareEntry::new(&name, &version, "pnpm-lock"));
        }
    }
    out
}

/// Pipenv.lock: {"default": {name: {"version": "==1.2.3"}}, "develop": {...}}
pub fn parse_pipenv_lock(text: &str) -> Result<Vec<SoftwareEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("Pipfile.lock: {e}"))?;
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(map) = v.get(section).and_then(|s| s.as_object()) {
            for (name, meta) in map {
                let spec = meta.get("version").and_then(|x| x.as_str()).unwrap_or("");
                let version = spec.strip_prefix("==").unwrap_or(spec).trim();
                out.push(SoftwareEntry::new(name, version, "pipenv-lock"));
            }
        }
    }
    Ok(out)
}

/// NuGet packages.lock.json: targets -> "Library/Version" keys.
pub fn parse_nuget_lock(text: &str) -> Result<Vec<SoftwareEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("packages.lock.json: {e}"))?;
    let mut out = Vec::new();
    if let Some(targets) = v.get("targets").and_then(|t| t.as_object()) {
        for (_, libs) in targets {
            if let Some(libs) = libs.as_object() {
                for key in libs.keys() {
                    if let Some((name, ver)) = key.rsplit_once('/') {
                        out.push(SoftwareEntry::new(name, ver, "nuget-lock"));
                    }
                }
            }
        }
    }
    Ok(out)
}

fn xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    Some(&tag[start..end])
}

/// .csproj PackageReference items (Include + Version attributes).
pub fn parse_csproj(text: &str) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("PackageReference") {
        let tag_end = rest[i..].find('>').map(|e| i + e).unwrap_or(rest.len());
        let tag = &rest[i..tag_end];
        if let Some(name) = xml_attr(tag, "Include").or_else(|| xml_attr(tag, "Update")) {
            let ver = xml_attr(tag, "Version").unwrap_or("");
            out.push(SoftwareEntry::new(name, ver, "nuget-csproj"));
        }
        rest = &rest[tag_end..];
    }
    out
}

/// Formats `inventory_dir` does NOT parse (reported to the user, never faked).
pub const UNSUPPORTED_HINTS: &[&str] = &[
    "pnpm-lock.yaml v9 (importers/packages with snapshot resolution) is parsed best-effort by key shape",
];

/// Inventory every supported lock/manifest found directly in `dir` (non-recursive,
/// read-only). Missing files are simply absent, never an error.
/// Read a text file capped at 64 MiB: a hostile/corrupt multi-GB lockfile
/// must not be loaded into memory whole (CWE-400).
pub fn read_capped(path: &Path) -> Option<String> {
    const MAX: u64 = 64 * 1024 * 1024;
    match std::fs::metadata(path) {
        Ok(m) if m.len() > MAX => {
            eprintln!("warning: {} exceeds 64 MiB cap, skipped", path.display());
            None
        }
        _ => std::fs::read_to_string(path).ok(),
    }
}

pub fn inventory_dir(dir: &Path) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    let read = |name: &str| read_capped(&dir.join(name));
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
    if let Some(t) = read("package-lock.json") {
        match parse_package_lock(&t) {
            Ok(mut v) => out.append(&mut v),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    if let Some(t) = read("yarn.lock") {
        out.extend(parse_yarn_lock(&t));
    }
    if let Some(t) = read("pnpm-lock.yaml") {
        out.extend(parse_pnpm_lock(&t));
    }
    if let Some(t) = read("poetry.lock") {
        out.extend(parse_poetry_lock(&t));
    }
    if let Some(t) = read("Pipfile.lock") {
        match parse_pipenv_lock(&t) {
            Ok(mut v) => out.append(&mut v),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    if let Some(t) = read("packages.lock.json") {
        match parse_nuget_lock(&t) {
            Ok(mut v) => out.append(&mut v),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "csproj") {
                if let Some(t) = read_capped(&p) {
                    out.extend(parse_csproj(&t));
                }
            }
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

    #[test]
    fn all_lockfile_formats() {
        let v = parse_package_lock(r#"{"packages":{"":{"name":"root"},"node_modules/react":{"version":"18.2.0"},"node_modules/@scope/pkg":{"version":"1.0.0"}}}"#).unwrap();
        assert_eq!(v.len(), 2);
        assert!(v.iter().any(|e| e.name == "@scope/pkg"), "{v:?}");

        let v = parse_yarn_lock("\"react@^18.2.0\":\n  version \"18.2.0\"\n");
        assert_eq!(
            (v[0].name.as_str(), v[0].version.as_str()),
            ("react", "18.2.0")
        );

        let v = parse_pnpm_lock(
            "packages:\n  /react/18.2.0:\n    resolution: {}\n  /@scope/pkg/1.0.0:\n",
        );
        assert_eq!(v.len(), 2);
        assert!(v.iter().any(|e| e.name == "@scope/pkg"), "{v:?}");

        let v = parse_poetry_lock("[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].source, "poetry-lock");

        let v = parse_pipenv_lock(r#"{"default":{"requests":{"version":"==2.32.0"}}}"#).unwrap();
        assert_eq!(v[0].version, "2.32.0");

        let v = parse_nuget_lock(
            r#"{"targets":{".NETCoreApp,Version=v8.0":{"Newtonsoft.Json/13.0.3":{}}}}"#,
        )
        .unwrap();
        assert_eq!(
            (v[0].name.as_str(), v[0].version.as_str()),
            ("Newtonsoft.Json", "13.0.3")
        );

        let v = parse_csproj(r#"<PackageReference Include="Serilog" Version="3.1.0" />"#);
        assert_eq!(
            (v[0].name.as_str(), v[0].version.as_str()),
            ("Serilog", "3.1.0")
        );
    }
}
