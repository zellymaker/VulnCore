use std::path::Path;
use std::process::ExitCode;
use vulncore::deps;
use vulncore::integrity;
use vulncore::inventory;
use vulncore::report::ScanReport;
use vulncore::vuln::{correlate_all, CveRecord};

const USAGE: &str = "VulnCore - local vulnerability intelligence (MVP core, roadmap in docs/ROADMAP.md)

USAGE:
  vulncore scan <project-dir> [--cve-db <file.json>] [--registry-export <file.reg>] [--out <file>] [--format json|csv]
  vulncore hash <file>
  vulncore baseline <dir> --out <baseline.json>
  vulncore check-baseline <dir> --baseline <baseline.json>
  vulncore audit [--posture <posture.json>] [--format json|csv]

scan: inventories Cargo.lock / requirements.txt / package.json in <project-dir>
      (plus an optional Windows .reg Uninstall export), correlates against the
      local CVE cache file (--cve-db, JSON array) and writes a report.
      No --cve-db = inventory only; findings stay empty, nothing is invented.
";

fn arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = &args[1.min(args.len())..];
    let result: Result<String, String> = match cmd {
        "scan" => cmd_scan(rest),
        "hash" => cmd_hash(rest),
        "baseline" => cmd_baseline(rest),
        "check-baseline" => cmd_check_baseline(rest),
        "audit" => cmd_audit(rest),
        _ => {
            print!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_scan(args: &[String]) -> Result<String, String> {
    let dir = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .ok_or_else(|| format!("scan needs a project directory\n{USAGE}"))?;
    let mut entries = deps::inventory_dir(Path::new(dir));
    if let Some(reg) = arg(args, "--registry-export") {
        let text = std::fs::read_to_string(reg).map_err(|e| format!("{reg}: {e}"))?;
        entries.extend(inventory::parse_reg_export(&text));
        entries = inventory::dedup(entries);
    }
    let (cves, source): (Vec<CveRecord>, String) = match arg(args, "--cve-db") {
        Some(f) => {
            let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
            let v: Vec<CveRecord> = serde_json::from_str(&text).map_err(|e| format!("{f}: {e}"))?;
            let src = format!("local-cache:{f} ({} records)", v.len());
            (v, src)
        }
        None => (Vec::new(), "none loaded (inventory only)".to_string()),
    };
    let findings = correlate_all(&entries, &cves);
    let report = ScanReport::new(&source, entries, findings);
    let body = if arg(args, "--format") == Some("csv") {
        report.to_csv()
    } else {
        format!("{}\n", report.to_json()?)
    };
    if let Some(out) = arg(args, "--out") {
        std::fs::write(out, &body).map_err(|e| format!("{out}: {e}"))?;
        return Ok(format!(
            "inventory={} findings={} -> {out}\n",
            report.inventory_count, report.finding_count
        ));
    }
    Ok(body)
}

fn cmd_hash(args: &[String]) -> Result<String, String> {
    let f = args.first().ok_or("hash needs a file path")?;
    Ok(format!(
        "{}  {}\n",
        integrity::sha256_file(Path::new(f))?,
        f
    ))
}

fn cmd_baseline(args: &[String]) -> Result<String, String> {
    let dir: &str = args.first().ok_or("baseline needs a directory")?;
    let out = arg(args, "--out").ok_or("baseline needs --out <file.json>")?;
    let base = integrity::create_baseline(Path::new(dir))?;
    let text = serde_json::to_string_pretty(&base).map_err(|e| e.to_string())?;
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))?;
    Ok(format!("baseline: {} files -> {out}\n", base.len()))
}

fn cmd_check_baseline(args: &[String]) -> Result<String, String> {
    let dir: &str = args.first().ok_or("check-baseline needs a directory")?;
    let f = arg(args, "--baseline").ok_or("check-baseline needs --baseline <file.json>")?;
    let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
    let base: integrity::Baseline = serde_json::from_str(&text).map_err(|e| format!("{f}: {e}"))?;
    let changes = integrity::compare_baseline(Path::new(dir), &base)?;
    if changes.is_empty() {
        return Ok("no changes against baseline\n".to_string());
    }
    let mut s = String::new();
    for c in &changes {
        s.push_str(&format!("{:?} {}\n", c.kind, c.path));
    }
    Ok(s)
}

fn cmd_audit(args: &[String]) -> Result<String, String> {
    let posture = match arg(args, "--posture") {
        Some(f) => {
            let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
            serde_json::from_str(&text).map_err(|e| format!("{f}: {e}"))?
        }
        None => vulncore::windows_audit::probe(),
    };
    let findings = vulncore::windows_audit::evaluate(&posture);
    if arg(args, "--format") == Some("csv") {
        let mut s = String::from("check,status,detail\n");
        for f in &findings {
            s.push_str(&format!("{},{:?},{}\n", f.check, f.status, f.detail));
        }
        return Ok(s);
    }
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&findings).map_err(|e| e.to_string())?
    ))
}
