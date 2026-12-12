# VulnCore

Local Windows vulnerability intelligence engine (Rust): software inventory,
CVE correlation (NVD/OSV/CISA KEV), dependency lockfile audit, Windows
security configuration audit, transparent risk scoring, file integrity
baselines, and JSON/CSV/HTML reporting. Read-only and diagnostic by design —
no PowerShell, no registry writes, no automatic remediation.

## Status (0.2.0)

Implemented and tested: inventory (registry on Windows + `.reg` import),
CVE/CPE correlation, feed sync (NVD/OSV/KEV), SQLite storage (SQLx),
dependency parsers (Cargo, npm/yarn/pnpm, Python, NuGet), Windows audit
probe, integrity monitoring, reports, Slint GUI, Windows x64 release
binaries. Honest limitations (Secure Boot/TPM/BitLocker/Windows-Update
checks report UNKNOWN pending firmware/COM APIs; no live-Windows runtime
test yet) are documented in `docs/WINDOWS.md` and `docs/ROADMAP.md`. The
full product spec is `волнкор.md`; architecture in `docs/ARCHITECTURE.md`.

## Build

```sh
cargo build --release --features gui   # CLI + GUI
cargo test
```

Windows x64 from Linux: see `docs/BUILD.md` (cargo-zigbuild). Prebuilt
release: `release/windows-x64/` (GUI `VulnCore.exe` + CLI `vulncore.exe`).

## Usage

```sh
# Sync intelligence once (network), then scan fully offline:
vulncore sync kev --db vulncore.db
vulncore sync osv . --db vulncore.db
vulncore sync nvd CVE-2024-1234 --db vulncore.db   # NVD_API_KEY env optional

# Scan a project directory and persist to SQLite:
vulncore scan . --db vulncore.db
vulncore scan . --cve-db cve-cache.json --format html --out report.html
vulncore findings --db vulncore.db
vulncore history --db vulncore.db

# Windows host inventory via registry export (non-Windows hosts too):
vulncore scan . --registry-export uninstall.reg

# File integrity
vulncore hash some.dll
vulncore baseline . --out baseline.json --exclude target,.git
vulncore check-baseline . --baseline baseline.json --exclude target,.git

# Windows security audit (UNKNOWN = could not be read on this host)
vulncore audit
vulncore audit --posture posture.json --format html
```

GUI: run `VulnCore.exe` (or `cargo run --features gui --bin vulncore-gui`);
Scan Now inventories the current directory, Refresh Audit probes Windows,
Export Report writes JSON+HTML, History reads `./vulncore.db`, Integrity
compares `./baseline.json`. No demo data is ever shown.
