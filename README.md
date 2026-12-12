# VulnCore

Local Windows vulnerability intelligence engine (Rust). Inventories software,
correlates it against CVE records, audits dependency lockfiles, scores risk
transparently, and monitors file integrity. Read-only by default: nothing is
modified, no PowerShell, no auto-remediation.

## Status

Phase 1 MVP core (CLI) is implemented and tested — see `docs/ROADMAP.md`
for the audit, what's done, and the remaining phases (NVD/OSV/KEV sync,
windows-rs native probing, SQLite via SQLx, Slint GUI, remediation planner).
The full product spec is `волнкор.md`.

## Build

```sh
cargo build --release
cargo test
```

## Usage

```sh
# Scan a project dir (Cargo.lock / requirements.txt / package.json), correlate
# against a local CVE cache (JSON array of CveRecord), JSON report to stdout:
vulncore scan ./my-project --cve-db cve-cache.json

# Same, CSV findings to a file:
vulncore scan ./my-project --cve-db cve-cache.json --format csv --out report.csv

# Add a Windows Uninstall registry export:
vulncore scan ./my-project --cve-db cve-cache.json --registry-export uninstall.reg

# File integrity
vulncore hash some.dll
vulncore baseline ./dir --out baseline.json
vulncore check-baseline ./dir --baseline baseline.json

# Windows security posture audit (observed JSON, or UNKNOWN on non-Windows hosts)
vulncore audit --posture posture.json
```

CVE cache entry shape (`CveRecord` in `src/vuln.rs`): `id`, `vendor`,
`product`, `affected` (version ranges like `">=1.0,<2.0"`), optional `cpe`,
`cvss`, `kev`, `fixed_version`, `references`, `source`.
