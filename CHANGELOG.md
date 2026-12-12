# Changelog

## 0.2.0 — 2026-12-12

Complete the roadmap phases 2–5 on top of the phase-1 core:

- Intelligence feeds: NVD 2.0, OSV and CISA KEV clients (async, rustls,
  timeouts + bounded retries), pure parsers, mock-HTTP test.
- SQLite persistence via SQLx 0.9 (software, CVEs, scans, findings, audit
  results, baselines, settings) with migrations-as-schema, indexes, transactions.
- Windows-native probing via windows-rs: registry software inventory
  (HKLM x64/x86, HKCU) and registry-based Defender/Firewall/UAC/RDP/SMB1 audit.
- Dependency analyzer extended: package-lock.json, yarn.lock, pnpm-lock.yaml,
  poetry.lock, Pipfile.lock, packages.lock.json, `.csproj` PackageReference.
- Risk engine: exposure factor (internet-facing ×1.15, capped), recommendations
  on every finding and audit check.
- Integrity: baseline exclusions.
- Reports: JSON, CSV and self-contained HTML (summary, recommendations,
  limitations). PDF via browser print of the HTML report.
- GUI (Slint, feature `gui`): Dashboard, Inventory/Dependencies,
  Vulnerabilities, Windows Audit, Integrity, History, Reports, Settings —
  all wired to real library calls, no demo data.
- Windows x64 release built with cargo-zigbuild (GUI + CLI PE32+ executables),
  packaged under `release/windows-x64/` with SHA256SUMS and ZIP.
- Fixed `cargo audit` vulnerability in libsqlite3-sys by upgrading SQLx
  0.8 → 0.9 (libsqlite3-sys 0.40).

## 0.1.0 — 2026-12-12

Phase-1 MVP core: version ranges, `.reg` inventory parsing, CPE/CVE
correlation, documented risk formula, basic lockfile parsers, SHA-256
integrity baselines, JSON/CSV reports, CLI. See git history.
