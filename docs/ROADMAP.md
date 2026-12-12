# VulnCore roadmap

Status as of 0.2.0 (2026-12-12). Spec history: the original master prompt
(phase-1 MVP) was replaced by the user's rewritten `волнкор.md` demanding
full completion of all phases plus a Windows `.exe` release; this roadmap
tracks that completion honestly.

## Phase 1 — MVP core (done, 0.1.0)

- [x] `version`, `inventory` (.reg parser), `vuln` CPE/CVE correlation, `risk`
- [x] `deps` (Cargo.lock, requirements.txt, package.json), `integrity`, `report` (JSON/CSV), CLI

## Phase 2 — Intelligence feeds (done, 0.2.0)

- [x] NVD 2.0 client (by CVE id, apiKey from env, CVSS v4/v3.1/v3.0/v2, CPE ranges)
- [x] OSV client (`/query` per package; Cargo/PyPI/npm/NuGet mapping)
- [x] CISA KEV catalogue sync (kev=true; correlation stays NEEDS_VERIFICATION without ranges)
- [x] Timeouts, bounded retry/backoff on 429/5xx, pure parsers, mock-HTTP integration test
- [x] Offline operation via JSON cache (`--cve-db`) or SQLite (`--db`)

## Phase 3 — Windows-native probing (done in code, runtime verification pending)

- [x] windows-rs registry inventory: HKLM Uninstall, HKLM WOW6432Node, HKCU
- [x] Auditor probe: Defender (enabled/real-time), Firewall profiles, UAC, RDP, SMB1 via registry
- [ ] Secure Boot / TPM / BitLocker / Windows Update recency: UNKNOWN by design
      (firmware variables, TBS, BitLocker CIM, WU Agent API not yet wired) — see docs/WINDOWS.md
- [ ] Live Windows runtime test of the above (compile-verified for
      `x86_64-pc-windows-gnu` only; no Windows host in the dev environment)

## Phase 4 — Persistence (done, 0.2.0)

- [x] SQLite via SQLx 0.9: software, cves, scans, findings, audit_results,
      baselines+files, settings; indexes; transactions; parameterised queries
- [x] CLI: `scan --db`, `sync ... --db`, `history`, `findings`

## Phase 5 — GUI (done, 0.2.0)

- [x] Slint desktop app (`--features gui`): Dashboard, Inventory/Dependencies,
      Vulnerabilities, Windows Audit, Integrity, History, Reports, Settings
- [x] All controls wired to real library calls; no demo data; empty states shown

## Phase 6 — Remediation (report-only, by design)

- [x] Per-finding recommendations (fixed version / vendor advisory) in JSON/CSV/HTML
- [x] Per-check recommendations in the Windows audit
- [ ] Automatic remediation: intentionally absent (spec §7: diagnostic tool,
      no silent system changes). Any future executor must be opt-in per item
      with backup + confirmation + audit log.

## Release (done, 0.2.0)

- [x] Windows x64 GUI + CLI executables cross-built with cargo-zigbuild
      (`x86_64-pc-windows-gnu`), PE32+ verified, packaged in
      `release/windows-x64/` with `SHA256SUMS.txt` and a ZIP archive
- [x] GitHub Actions MSVC build workflow (artifacts only, no publishing)
- [ ] Code signing (needs maintainer certificate)
- [ ] Live Windows smoke test of the shipped binaries (no Windows host available here)
