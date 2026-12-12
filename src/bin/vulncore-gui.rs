#![windows_subsystem = "windows"]

use std::path::Path;
use std::rc::Rc;
use vulncore::deps;
use vulncore::inventory;
use vulncore::report::ScanReport;
use vulncore::risk::RiskLevel;
use vulncore::vuln::{correlate_all, CveRecord};

slint::include_modules!();

fn run_scan() -> ScanReport {
    let mut entries = deps::inventory_dir(Path::new("."));
    if let Ok(installed) = inventory::enumerate_installed() {
        entries.extend(installed);
    }
    entries = inventory::dedup(entries);
    let (cves, source): (Vec<CveRecord>, String) = match std::fs::read_to_string("cve-cache.json") {
        Ok(text) => match serde_json::from_str::<Vec<CveRecord>>(&text) {
            Ok(v) => {
                let src = format!("local-cache:cve-cache.json ({} records)", v.len());
                (v, src)
            }
            Err(e) => (Vec::new(), format!("cve-cache.json unreadable: {e}")),
        },
        Err(_) => (
            Vec::new(),
            "no cve-cache.json in current directory (inventory only)".to_string(),
        ),
    };
    let findings = correlate_all(&entries, &cves);
    ScanReport::new(&source, entries, findings)
}

fn string_model(rows: Vec<String>) -> Rc<slint::VecModel<slint::SharedString>> {
    Rc::new(slint::VecModel::from(
        rows.into_iter()
            .map(slint::SharedString::from)
            .collect::<Vec<_>>(),
    ))
}

fn apply_scan(ui: &MainWindow, report: &ScanReport) {
    let critical = report
        .findings
        .iter()
        .filter(|f| f.risk.level == RiskLevel::Critical)
        .count();
    ui.set_inventory_count(report.inventory_count.to_string().into());
    ui.set_findings_count(report.finding_count.to_string().into());
    ui.set_critical_count(critical.to_string().into());
    ui.set_inventory_items(
        string_model(
            report
                .inventory
                .iter()
                .map(|e| format!("{} {}  ({})", e.name, e.version, e.source))
                .collect(),
        )
        .into(),
    );
    ui.set_findings_items(
        string_model(
            report
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "{} {} {} — {} ({})",
                        f.cve_id, f.software, f.installed_version, f.status, f.risk.level
                    )
                })
                .collect(),
        )
        .into(),
    );
    ui.set_status_text(
        format!(
            "Scan complete: {} inventory items, {} findings. Source: {}",
            report.inventory_count, report.finding_count, report.intelligence_source
        )
        .into(),
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Default to Slint's software renderer unless the user picked a backend.
    // The OpenGL (femtovg) renderer panics with "Could not find any matching
    // GL configuration" on machines without a usable GL context (VMs, RDP,
    // stripped drivers), which looks like the app instantly closing. The
    // software renderer needs no GPU and is plenty for this dashboard.
    // Override with SLINT_BACKEND=winit (OpenGL) or =qt etc. if desired.
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "software");
    }
    let ui = MainWindow::new()?;
    let info = vulncore::windows_audit::system_info();
    ui.set_settings_text(
        format!(
            "VulnCore {}\nSystem: {}\n\nConfiguration:\n- CVE cache: ./cve-cache.json (or SQLite via CLI sync --db vulncore.db)\n- Database: ./vulncore.db (created by CLI scan/sync --db)\n- Baseline: ./baseline.json (CLI baseline command)\n- NVD API key: NVD_API_KEY environment variable (CLI sync only)\n- Log filter: RUST_LOG environment variable",
            env!("CARGO_PKG_VERSION"),
            info
        )
        .into(),
    );

    // Heavy work (scan / export / history / integrity hashing) runs on a
    // worker thread and only touches the UI via invoke_from_event_loop,
    // so the interface never freezes on a large tree or database.
    let weak = ui.as_weak();
    ui.on_scan_now(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_status_text("Scanning...".into());
        let weak2 = weak.clone();
        std::thread::spawn(move || {
            let report = run_scan();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak2.upgrade() {
                    apply_scan(&ui, &report);
                }
            });
        });
    });

    let weak = ui.as_weak();
    ui.on_refresh_audit(move || {
        let Some(ui) = weak.upgrade() else { return };
        let findings = vulncore::windows_audit::evaluate(&vulncore::windows_audit::probe());
        ui.set_audit_count(findings.len().to_string().into());
        ui.set_audit_items(
            string_model(
                findings
                    .iter()
                    .map(|f| format!("{:?} {} — {}", f.status, f.check, f.detail))
                    .collect(),
            )
            .into(),
        );
        ui.set_status_text(
            "Windows audit refreshed (UNKNOWN = could not be read on this host).".into(),
        );
    });

    let weak = ui.as_weak();
    ui.on_export_report(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_status_text("Exporting report...".into());
        let weak2 = weak.clone();
        std::thread::spawn(move || {
            let report = run_scan();
            let json = report.to_json().unwrap_or_default();
            let html = report.to_html();
            let msg = match (
                std::fs::write("vulncore-report.json", &json),
                std::fs::write("vulncore-report.html", &html),
            ) {
                (Ok(()), Ok(())) => format!(
                    "Wrote vulncore-report.json and vulncore-report.html ({} findings).",
                    report.finding_count
                ),
                (Err(e), _) | (_, Err(e)) => format!("Export failed: {e}"),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak2.upgrade() {
                    ui.set_status_text(msg.into());
                }
            });
        });
    });

    let weak = ui.as_weak();
    ui.on_refresh_history(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_status_text("Loading history...".into());
        let weak2 = weak.clone();
        std::thread::spawn(move || {
            let (lines, msg): (Vec<String>, String) = if !Path::new("vulncore.db").exists() {
                (Vec::new(), "No vulncore.db in current directory. Run a CLI scan with --db vulncore.db first.".to_string())
            } else {
                match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt.block_on(async {
                        match vulncore::store::Store::open("vulncore.db").await {
                            Ok(store) => match store.list_scans().await {
                                Ok(scans) => {
                                    let n = scans.len();
                                    (scans.iter().map(|s| s.to_string()).collect(), format!("Loaded {n} scan history entries from vulncore.db"))
                                }
                                Err(e) => (vec![format!("history error: {e}")], "History load failed".to_string()),
                            },
                            Err(e) => (vec![format!("database error: {e}")], "Database open failed".to_string()),
                        }
                    }),
                    Err(e) => (vec![format!("runtime error: {e}")], "Runtime start failed".to_string()),
                }
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak2.upgrade() {
                    ui.set_history_items(string_model(lines).into());
                    ui.set_status_text(msg.into());
                }
            });
        });
    });

    let weak = ui.as_weak();
    ui.on_check_integrity(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_status_text("Checking integrity...".into());
        let weak2 = weak.clone();
        std::thread::spawn(move || {
            let (lines, msg): (Vec<String>, String) = match std::fs::read_to_string("baseline.json") {
                Ok(text) => match serde_json::from_str::<vulncore::integrity::Baseline>(&text) {
                    Ok(base) => {
                        let excludes = vec!["target".to_string(), ".git".to_string()];
                        match vulncore::integrity::compare_baseline_excluding(Path::new("."), &base, &excludes) {
                            Ok(changes) => {
                                let n = changes.len();
                                (changes.iter().map(|c| format!("{:?} {}", c.kind, c.path)).collect(),
                                 format!("Integrity check done: {n} change(s) vs baseline.json (target/ and .git/ excluded)"))
                            }
                            Err(e) => (Vec::new(), format!("Integrity check failed: {e}")),
                        }
                    }
                    Err(e) => (Vec::new(), format!("baseline.json unreadable: {e}")),
                },
                Err(_) => (Vec::new(), "No baseline.json in current directory. Create one with: vulncore baseline . --out baseline.json".to_string()),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak2.upgrade() {
                    ui.set_integrity_items(string_model(lines).into());
                    ui.set_status_text(msg.into());
                }
            });
        });
    });

    let weak = ui.as_weak();
    ui.on_clear_results(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_inventory_items(string_model(Vec::new()).into());
        ui.set_findings_items(string_model(Vec::new()).into());
        ui.set_audit_items(string_model(Vec::new()).into());
        ui.set_history_items(string_model(Vec::new()).into());
        ui.set_integrity_items(string_model(Vec::new()).into());
        ui.set_inventory_count("-".into());
        ui.set_findings_count("-".into());
        ui.set_critical_count("-".into());
        ui.set_status_text("Cleared.".into());
    });

    match ui.run() {
        Ok(()) => Ok(()),
        Err(e) => {
            // GUI-subsystem binary has no console: leave a log behind so a
            // failed start is diagnosable after the fact.
            let _ = std::fs::write(
                "vulncore-gui.log",
                format!(
                    "VulnCore GUI failed to run: {e}\nSLINT_BACKEND={:?}\n",
                    std::env::var("SLINT_BACKEND")
                ),
            );
            let _ = std::fs::write(
                std::env::temp_dir().join("vulncore-gui.log"),
                format!("VulnCore GUI failed to run: {e}\n"),
            );
            Err(e.to_string().into())
        }
    }
}
