# Architecture

Single Rust crate: library (`src/lib.rs`) + CLI (`src/main.rs`) + optional
Slint GUI (`src/bin/vulncore-gui.rs`, feature `gui`). The GUI and CLI share
the same library; no logic lives only in the UI.

| Module | Responsibility |
|---|---|
| `version` | Dotted versions, prerelease ordering, range specs (`>=1,<2`, `!=`) |
| `inventory` | `SoftwareEntry`, dedup/normalisation, `.reg` Uninstall export parser, host enumeration |
| `platform` | Windows-only layer (windows-rs): registry Uninstall enumeration (HKLM x64/x86, HKCU), DWORD reads for the auditor. Read-only (`KEY_READ`) |
| `vuln` | `CveRecord`, CPE 2.3 parsing, correlation statuses, per-finding recommendations |
| `intel` | Async feed clients: NVD 2.0, OSV, CISA KEV. Timeouts, bounded retries on 429/5xx, pure parsers |
| `risk` | Documented score formula (CVSS, KEV bonus, confidence, exposure); unknown data = INFORMATIONAL |
| `deps` | Lockfile/manifest parsers: Cargo.lock, package.json + package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, poetry.lock, Pipfile.lock, packages.lock.json, `.csproj` |
| `windows_audit` | `SystemPosture` evaluation (pure) + registry probe; missing data = UNKNOWN |
| `integrity` | Streaming SHA-256, recursive baselines with exclusions, change detection |
| `store` | SQLite via SQLx: software, cves, scans, findings, audit_results, baselines, settings. Parameterised queries only, transactions |
| `report` | JSON / CSV / HTML reports with summary, recommendations and limitations |

Data flow: inventory sources → `SoftwareEntry[]` → correlation against
`CveRecord[]` (local JSON cache and/or SQLite) → `Finding[]` with risk
assessment → report (JSON/CSV/HTML) and optional SQLite persistence.
Feed sync (`sync kev|nvd|osv`) populates the CVE cache/DB; scans work fully
offline against whatever cache is present.

Safety invariants: read-only operations, no PowerShell, no registry writes,
no automatic remediation, no credential access. Name-only software matches
are never CONFIRMED (vendor+product must match).
