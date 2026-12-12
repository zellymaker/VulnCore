use anyhow::{Context, Result};
use std::path::Path;
use std::process::ExitCode;
use vulncore::deps;
use vulncore::integrity;
use vulncore::intel::FeedClient;
use vulncore::inventory;
use vulncore::report::ScanReport;
use vulncore::store::Store;
use vulncore::vuln::{correlate_all, CveRecord};

const USAGE: &str = "VulnCore - local vulnerability intelligence

USAGE:
  vulncore scan <dir> [--cve-db f.json] [--db vulncore.db] [--registry-export f.reg]
                   [--out report] [--format json|csv|html] [--exclude target,logs]
  vulncore sync kev [--db vulncore.db] [--out cache.json]
  vulncore sync nvd <CVE-ID>... [--db vulncore.db] [--out cache.json]
  vulncore sync osv <dir> [--db vulncore.db] [--out cache.json]
  vulncore history [--db vulncore.db]
  vulncore findings [--db vulncore.db]
  vulncore audit [--posture posture.json] [--format json|csv|html] [--db vulncore.db]
  vulncore baseline <dir> --out baseline.json [--exclude target,logs]
  vulncore check-baseline <dir> --baseline baseline.json [--exclude target,logs]
  vulncore hash <file>
  vulncore info

scan inventories lockfiles in <dir> (Cargo/npm/yarn/pnpm/Python/NuGet), optionally
a Windows .reg Uninstall export, correlates against --cve-db or a --db populated
by `sync`, and reports. sync talks to NVD/OSV/CISA KEV (network); everything else
is fully local/offline. Nothing here modifies the system.
";

fn arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn excludes(args: &[String]) -> Vec<String> {
    arg(args, "--exclude")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Read a user-supplied file with a hard cap (256 MiB): cache/posture/
/// baseline files are operator-provided, but a corrupt or hostile file
/// must not be slurped whole into memory.
fn read_capped(path: &str) -> Result<String> {
    const MAX: u64 = 256 * 1024 * 1024;
    let meta = std::fs::metadata(path).with_context(|| format!("reading {path}"))?;
    anyhow::ensure!(
        meta.len() <= MAX,
        "{path}: file exceeds {} MiB cap, refusing to load",
        MAX / 1024 / 1024
    );
    std::fs::read_to_string(path).with_context(|| format!("reading {path}"))
}

fn first_positional(args: &[String]) -> Option<&str> {
    args.iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt::try_init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest: &[String] = if args.len() > 1 { &args[1..] } else { &[] };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to start async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let result: Result<String> = match cmd {
        "scan" => rt.block_on(cmd_scan(rest)),
        "sync" => rt.block_on(cmd_sync(rest)),
        "history" => rt.block_on(cmd_history(rest)),
        "findings" => rt.block_on(cmd_findings(rest)),
        "audit" => rt.block_on(cmd_audit(rest)),
        "baseline" => cmd_baseline(rest),
        "check-baseline" => cmd_check_baseline(rest),
        "hash" => cmd_hash(rest),
        "info" => Ok(format!("{}\n", vulncore::windows_audit::system_info())),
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
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

async fn load_db_cves(db_path: &str) -> Result<Vec<CveRecord>> {
    let store = Store::open(db_path).await.context("opening database")?;
    Ok(store.load_cves().await?)
}

async fn cmd_scan(args: &[String]) -> Result<String> {
    let dir = first_positional(args).context(format!("scan needs a project directory\n{USAGE}"))?;
    let mut entries = deps::inventory_dir(Path::new(dir));
    if let Ok(installed) = inventory::enumerate_installed() {
        entries.extend(installed);
    }
    if let Some(reg) = arg(args, "--registry-export") {
        let text = read_capped(reg)?;
        entries.extend(inventory::parse_reg_export(&text));
    }
    entries = inventory::dedup(entries);
    let (cves, source): (Vec<CveRecord>, String) = if let Some(f) = arg(args, "--cve-db") {
        let text = read_capped(f)?;
        let v: Vec<CveRecord> =
            serde_json::from_str(&text).with_context(|| format!("parsing {f}"))?;
        (v.clone(), format!("local-cache:{f} ({} records)", v.len()))
    } else if let Some(db) = arg(args, "--db") {
        let v = load_db_cves(db).await?;
        (v.clone(), format!("sqlite:{db} ({} records)", v.len()))
    } else {
        (Vec::new(), "none loaded (inventory only)".to_string())
    };
    let findings = correlate_all(&entries, &cves);
    let report = ScanReport::new(&source, entries, findings);
    if let Some(db) = arg(args, "--db") {
        let store = Store::open(db).await?;
        let id = store.save_scan(&report).await?;
        if let Err(e) = store.prune_old_scans(100).await {
            tracing::warn!(error = %e, "scan retention prune failed");
        }
        tracing::info!(scan_id = id, "scan saved to database");
    }
    let body = match arg(args, "--format") {
        Some("csv") => report.to_csv(),
        Some("html") => report.to_html(),
        _ => format!("{}\n", report.to_json().map_err(|e| anyhow::anyhow!(e))?),
    };
    if let Some(out) = arg(args, "--out") {
        std::fs::write(out, &body).with_context(|| format!("writing {out}"))?;
        return Ok(format!(
            "inventory={} findings={} -> {out}\n",
            report.inventory_count, report.finding_count
        ));
    }
    Ok(body)
}

async fn cmd_sync(args: &[String]) -> Result<String> {
    let sub = first_positional(args).context("sync needs a source: kev|nvd|osv")?;
    let client = FeedClient::new();
    let mut records: Vec<CveRecord> = Vec::new();
    match sub {
        "kev" => {
            records = client.fetch_kev().await?;
        }
        "nvd" => {
            for id in args.iter().filter(|a| a.starts_with("CVE-")) {
                records.extend(client.fetch_nvd_cve(id).await?);
            }
            anyhow::ensure!(
                !records.is_empty(),
                "no CVE ids fetched (usage: sync nvd CVE-2024-1234...)"
            );
        }
        "osv" => {
            let dir = args
                .iter()
                .find(|a| !a.starts_with('-') && *a != "osv")
                .context("sync osv needs a project directory")?;
            for e in deps::inventory_dir(Path::new(dir)) {
                if e.version.is_empty() {
                    continue;
                }
                let ecosystem = match e.source.as_str() {
                    "cargo-lock" => "crates.io", // OSV ecosystem name for RustSec
                    "requirements-txt" | "poetry-lock" | "pipenv-lock" => "PyPI",
                    s if s.starts_with("npm") || s.starts_with("yarn") || s.starts_with("pnpm") => {
                        "npm"
                    }
                    "nuget-lock" | "nuget-csproj" => "NuGet",
                    _ => continue,
                };
                match client.query_osv(&e.name, ecosystem, &e.version).await {
                    Ok(mut v) => records.append(&mut v),
                    Err(err) => {
                        tracing::warn!(dep = %e.name, error = %err, "osv query failed; continuing")
                    }
                }
            }
        }
        other => anyhow::bail!("unknown sync source {other:?} (kev|nvd|osv)"),
    }
    let mut source_note = format!("{} records from {}", records.len(), sub);
    if let Some(db) = arg(args, "--db") {
        let store = Store::open(db).await?;
        let n = store.upsert_cves(&records).await?;
        store
            .set_setting(&format!("{sub}_synced_records"), &n.to_string())
            .await?;
        source_note.push_str(&format!("; stored {n} in {db}"));
    }
    if let Some(out) = arg(args, "--out") {
        std::fs::write(out, serde_json::to_string_pretty(&records)?)
            .with_context(|| format!("writing {out}"))?;
        source_note.push_str(&format!("; wrote {out}"));
    }
    if arg(args, "--out").is_none() && arg(args, "--db").is_none() {
        return Ok(format!(
            "{}\n{}\n",
            source_note,
            serde_json::to_string_pretty(&records)?
        ));
    }
    Ok(format!("{source_note}\n"))
}

async fn cmd_history(args: &[String]) -> Result<String> {
    let db = arg(args, "--db").unwrap_or("vulncore.db");
    let store = Store::open(db).await?;
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&store.list_scans().await?)?
    ))
}

async fn cmd_findings(args: &[String]) -> Result<String> {
    let db = arg(args, "--db").unwrap_or("vulncore.db");
    let store = Store::open(db).await?;
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&store.latest_findings(200).await?)?
    ))
}

fn cmd_hash(args: &[String]) -> Result<String> {
    let f = first_positional(args).context("hash needs a file path")?;
    Ok(format!(
        "{}  {}\n",
        integrity::sha256_file(Path::new(f)).map_err(|e| anyhow::anyhow!(e))?,
        f
    ))
}

fn cmd_baseline(args: &[String]) -> Result<String> {
    let dir = first_positional(args).context("baseline needs a directory")?;
    let out = arg(args, "--out").context("baseline needs --out <file.json>")?;
    let base = integrity::create_baseline_excluding(Path::new(dir), &excludes(args))
        .map_err(|e| anyhow::anyhow!(e))?;
    std::fs::write(out, serde_json::to_string_pretty(&base)?)
        .with_context(|| format!("writing {out}"))?;
    Ok(format!("baseline: {} files -> {out}\n", base.len()))
}

fn cmd_check_baseline(args: &[String]) -> Result<String> {
    let dir = first_positional(args).context("check-baseline needs a directory")?;
    let f = arg(args, "--baseline").context("check-baseline needs --baseline <file.json>")?;
    let text = read_capped(f)?;
    let base: integrity::Baseline =
        serde_json::from_str(&text).with_context(|| format!("parsing {f}"))?;
    let changes = integrity::compare_baseline_excluding(Path::new(dir), &base, &excludes(args))
        .map_err(|e| anyhow::anyhow!(e))?;
    if changes.is_empty() {
        return Ok("no changes against baseline\n".to_string());
    }
    let mut s = String::new();
    for c in &changes {
        s.push_str(&format!("{:?} {}\n", c.kind, c.path));
    }
    Ok(s)
}

async fn cmd_audit(args: &[String]) -> Result<String> {
    let posture = match arg(args, "--posture") {
        Some(f) => {
            let text = read_capped(f)?;
            serde_json::from_str(&text).with_context(|| format!("parsing {f}"))?
        }
        None => vulncore::windows_audit::probe(),
    };
    let findings = vulncore::windows_audit::evaluate(&posture);
    if let Some(db) = arg(args, "--db") {
        let store = Store::open(db).await?;
        store.save_audit(&findings).await?;
    }
    match arg(args, "--format") {
        Some("csv") => {
            let mut s = String::from("check,status,detail,recommendation\n");
            for f in &findings {
                s.push_str(&format!(
                    "{},{:?},{},{}\n",
                    f.check,
                    f.status,
                    f.detail.replace(',', ";"),
                    f.recommendation.replace(',', ";")
                ));
            }
            Ok(s)
        }
        Some("html") => {
            let mut rows = String::new();
            for f in &findings {
                let esc = |x: &str| {
                    x.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                };
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{:?}</td><td>{}</td><td>{}</td></tr>\n",
                    esc(&f.check),
                    f.status,
                    esc(&f.detail),
                    esc(&f.recommendation)
                ));
            }
            Ok(format!("<!doctype html><html><head><meta charset=\"utf-8\"><title>VulnCore Windows Audit</title></head><body><h1>Windows Security Audit</h1><table border=\"1\"><tr><th>Check</th><th>Status</th><th>Detail</th><th>Recommendation</th></tr>\n{rows}</table></body></html>\n"))
        }
        _ => Ok(format!("{}\n", serde_json::to_string_pretty(&findings)?)),
    }
}
