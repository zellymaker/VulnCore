# VulnCore roadmap

## Audit of the starting state (2026-12-12)

- Directory contained only `волнкор.md` (the master prompt). No code, no git repo.
- Dev host: Linux x86_64, Rust 1.100 preinstalled, network to crates.io available.
- Windows target (`x86_64-pc-windows-*`) NOT installed; Windows-only behaviour is
  therefore `cfg(windows)`-gated and pure logic is verified on Linux.
- Product spec: Rust-only, Slint GUI, SQLx/SQLite, NVD/CISA-KEV/OSV intel,
  Windows inventory + security audit, dependency audit, integrity, remediation,
  reporting. Full spec in `волнкор.md` §1–§18.

Decision (ponytail): ship the testable core first as a CLI, GUI/DB/network
sync as later phases on top of the same library. No empty modules, no fake
data: anything not implemented returns an explicit error/TODO or UNKNOWN.

## Phase 1 — MVP core (done in this change)

- [x] `version` — dotted versions, prerelease ordering, range specs (`>=1,<2`, `=`, `!=`)
- [x] `inventory` — `SoftwareEntry`, dedup/normalisation, `.reg` Uninstall export parser
      (HKLM/HKCU/WOW6432Node exports), honest error on non-Windows hosts
- [x] `vuln` — `CveRecord` (NVD/OSV/KEV-shaped JSON cache), CPE 2.3 parsing,
      correlation statuses CONFIRMED/POTENTIAL/NEEDS_VERIFICATION/NOT_AFFECTED/UNKNOWN.
      Name-only matches are never CONFIRMED (vendor must also match).
- [x] `risk` — documented formula: `clamp(CVSS + KEV?2, 0, 10) * confidence`;
      unknown CVSS + not KEV = INFORMATIONAL "insufficient data", never inflated
- [x] `deps` — Cargo.lock, requirements.txt, package.json parsers (read-only)
- [x] `integrity` — streaming SHA-256, recursive baselines, change detection
- [x] `windows_audit` — pure posture evaluation; missing data = UNKNOWN, not FAIL
- [x] `report` — JSON report + CSV with proper quoting
- [x] CLI — `scan`, `hash`, `baseline`, `check-baseline`, `audit`
- [x] Tests: unit + known SHA-256 vector; `cargo test`, `cargo clippy`, release build

## Phase 2 — Intelligence feeds (next)

- NVD 2.0 API sync (API key from env, rate limit, incremental `lastModStartDate`), cache into local JSON/SQLite
- OSV bulk/API queries for Rust/Python/Node ecosystems
- CISA KEV catalogue sync (`kev=true`, date added, due date)
- Retry/backoff, ETag/`If-Modified-Since`, offline mode already works via `--cve-db`

## Phase 3 — Windows-native probing (windows-rs, cfg(windows))

- Registry Uninstall enumeration HKLM/HKCU/WOW6432Node (replaces `.reg` import)
- Defender/Firewall (INetFwPolicy2)/UAC/Secure Boot/TPM/BitLocker probes feeding `SystemPosture`
- Installed updates (Windows Update Agent API), services, startup entries
- Requires `rustup target add x86_64-pc-windows-gnu` (or MSVC) + a Windows host for smoke tests

## Phase 4 — Persistence (SQLite via SQLx)

- Tables: software, cves, findings, baselines, audit_log; migrations in `migrations/`
- Replaces file-based CVE cache; indexes on (vendor, product), cve_id

## Phase 5 — GUI (Slint)

- Dashboard/inventory/findings/remediation/reports/settings per spec §12
- Consumes this library crate unchanged; scan runs off the UI thread (tokio tasks + cancellation)

## Phase 6 — Remediation planner

- Report-only by default; plan preview, backup, confirmation, audit log (spec §11)
- No automatic destructive action, ever, without explicit per-item confirmation

## Explicit non-goals / safety invariants (spec §14)

No auto-remediation, no PowerShell execution, no registry writes, no credential
access, no hidden persistence. Scanners are read-only; unknown hash != malware;
unknown posture != vulnerability.
