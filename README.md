# VulnCore

[![CI](https://github.com/zellymaker/VulnCore/actions/workflows/ci.yml/badge.svg)](https://github.com/zellymaker/VulnCore/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-blue.svg)](#windows-requirements)
[![Security audit](https://img.shields.io/badge/security-deep%20audit-green.svg)](docs/SECURITY_AUDIT_REPORT.md)

A professional Rust-based Windows vulnerability intelligence and security
auditing engine. VulnCore inventories installed software, correlates it
against CVE data (NVD, OSV, CISA KEV) using CPE identity and version ranges,
audits dependency lockfiles, checks the Windows security configuration,
scores risk with a documented formula, monitors file integrity against
baselines, and produces JSON/CSV/HTML reports — locally, read-only, and
without any telemetry.

## Screenshot

![VulnCore GUI dashboard](assets/dashboard.png)

*GUI dashboard (Linux capture of the same Slint UI; the shipped application
targets Windows). No demo data is ever shown — the dashboard stays empty
until a real scan runs.*

## Feature overview

- **Software inventory** — Windows registry uninstall enumeration
  (HKLM x64/x86 + HKCU via windows-rs), `.reg` export import, and
  lockfile-based discovery; deduplication and normalisation.
- **Vulnerability intelligence** — NVD 2.0, OSV and CISA KEV clients with
  timeouts, bounded retries and capped response sizes; an offline SQLite/JSON
  CVE cache. Correlation requires a vendor **and** product match — a Similar
  Name alone is never reported as a confirmed vulnerability.
- **Dependency analysis** — `Cargo.lock`, `package.json`/`package-lock.json`,
  `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`,
  `Pipfile.lock`, `packages.lock.json`, `.csproj`.
- **Windows security audit** — Defender (enabled/real-time), Firewall profiles,
  UAC, Remote Desktop, SMBv1 via registry probes; every check carries a
  status, explanation and remediation recommendation. Values that cannot be
  read are reported as `UNKNOWN`, never guessed.
- **Risk engine** — transparent formula: CVSS + KEV bonus, scaled by match
  confidence and exposure; missing data yields INFORMATIONAL, not an
  inflated score.
- **Integrity monitoring** — streaming SHA-256 baselines with exclusions,
  added/modified/removed detection. Symlinks are never followed outside the
  scanned root.
- **Reports** — JSON, CSV and self-contained HTML with summary,
  recommendations and stated limitations (PDF via browser print of HTML).
- **Desktop GUI** — Slint dashboard, inventory, findings, audit, integrity,
  history, reports and settings pages, all wired to the same library as the
  CLI; heavy work runs off the UI thread.

## Architecture

One Rust crate: a library (`src/lib.rs`) shared by the CLI (`src/main.rs`)
and the optional Slint GUI (`src/bin/vulncore-gui.rs`, feature `gui`).

```
inventory sources ─► SoftwareEntry[] ─► CVE correlation ─► Finding[]
 (registry, .reg,      (deduped)         (CPE + ranges)     (risk-scored)
  lockfiles)                                      │
                              NVD/OSV/KEV sync ───┘
                                                  ▼
                              JSON/CSV/HTML report + SQLite (SQLx)
```

Module map and design rationale: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Technology stack

Rust stable · Slint GUI · Tokio · Reqwest (rustls) · SQLite via SQLx ·
Serde · anyhow/thiserror · tracing · sysinfo · windows-rs · RustCrypto (SHA-256)

## Installation

**Prebuilt (Windows x64):** download `VulnCore-Windows-x64-Release.zip` from
the [Releases](https://github.com/zellymaker/VulnCore/releases) page, verify
`SHA256SUMS.txt`, unzip, and run `VulnCore.exe` (GUI) or `vulncore.exe` (CLI).
The binaries are unsigned; the first run may trigger a SmartScreen prompt —
check the checksum before overriding it.

**From source** — see [Build instructions](#build-instructions) below.

## Build instructions

```sh
git clone https://github.com/zellymaker/VulnCore.git
cd VulnCore
cargo build --release --features gui   # CLI + GUI
cargo test --all-features
```

Cross-compiling the Windows x64 `.exe` from Linux (cargo-zigbuild) and the
Windows-host/MSVC build are documented in [docs/BUILD.md](docs/BUILD.md).

## Windows requirements

Windows 10 22H2 or Windows 11, x64. No Python/Node runtimes required and all
runtime dependencies are standard Windows system DLLs. Administrator rights
are **not** required; unreadable values surface as `UNKNOWN`. VulnCore never
elevates privileges, writes to the registry, or changes system settings.

## Usage

```sh
# Sync intelligence once (network), then scan fully offline:
vulncore sync kev --db vulncore.db
vulncore sync osv . --db vulncore.db
vulncore sync nvd CVE-2024-1234 --db vulncore.db   # NVD_API_KEY env optional

# Scan the current directory and persist to SQLite:
vulncore scan . --db vulncore.db
vulncore scan . --cve-db cve-cache.json --format html --out report.html
vulncore findings --db vulncore.db
vulncore history --db vulncore.db

# Windows host inventory via a registry export (also works off-Windows):
vulncore scan . --registry-export uninstall.reg

# File integrity:
vulncore baseline . --out baseline.json --exclude target,.git
vulncore check-baseline . --baseline baseline.json --exclude target,.git

# Windows security posture audit:
vulncore audit
```

Example finding (abridged):

```json
{
  "cve_id": "CVE-2021-32714",
  "software": "hyper",
  "installed_version": "0.14.5",
  "status": "CONFIRMED_MATCH",
  "risk": { "level": "HIGH", "score": 7.5 },
  "fixed_version": "0.14.10",
  "recommendation": "Upgrade hyper from 0.14.5 to 0.14.10 (vendor fixed version)"
}
```

## Security features

- Read-only everywhere: no shell execution, no PowerShell, no registry
  writes, no automatic remediation — remediation is recommendation-only.
- Parameterised SQL only; capped network responses; HTTPS-only credential
  transmission; redirect downgrade protection.
- HTML/CSV output escaping (including spreadsheet formula injection).
- Supply-chain gates in CI: `cargo audit`, `cargo deny`, `gitleaks`.
- A deep, dated audit with 15 findings (13 fixed) is published in
  [docs/SECURITY_AUDIT_REPORT.md](docs/SECURITY_AUDIT_REPORT.md).
  vulnerabilities should be reported privately — see [SECURITY.md](SECURITY.md).

## Supported data sources

| Source | Use | Auth |
|---|---|---|
| NVD 2.0 API | CVE records, CVSS v4/v3.1, CPE configurations | optional `NVD_API_KEY` |
| OSV API | RustSec/PyPI/npm/NuGet advisories per package | none |
| CISA KEV catalogue | known-exploited flag | none |
| Local cache / SQLite | fully offline correlation | — |

## Configuration

See [`config.example.toml`](config.example.toml) and `.env.example`; the
short version: `NVD_API_KEY` (environment variable, optional) and `RUST_LOG`
(log filter). CVE cache and database paths are CLI flags (`--cve-db`, `--db`).

## Privacy

VulnCore sends exactly three kinds of data to exactly three public APIs
(CVE id to NVD; package name/ecosystem/version to OSV; nothing to CISA KEV)
and only when the user runs `sync`. There is no telemetry. Full details:
[docs/PRIVACY.md](docs/PRIVACY.md).

## Testing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features   # 30 unit + 3 integration tests
cargo audit && cargo deny check
```

Coverage and the Windows-verification still outstanding are listed in
[docs/TESTING.md](docs/TESTING.md).

## Limitations

- Secure Boot, TPM, BitLocker volume state and Windows Update recency are
  reported as `UNKNOWN` pending firmware/TPM/WU-API integration — they are
  never fabricated.
- The Windows binaries are cross-compiled and statically verified (PE32+,
  system-DLL imports only) but have **not** yet been executed on a live
  Windows host; see [docs/WINDOWS.md](docs/WINDOWS.md).
- Binaries are unsigned (no code-signing certificate yet).
- The GUI is built with Slint, whose crates are offered under
  `GPL-3.0-only OR Slint royalty-free/software licences`; see the explicit
  exceptions in [`deny.toml`](deny.toml) before redistributing the GUI.

## Roadmap

Phases 1–5 of the original roadmap (core, feeds, Windows probes, SQLite,
GUI) are complete; the remaining items are the live-Windows verification
pass, the firmware-level audit probes above, native PDF output, and code
signing. Details: [docs/ROADMAP.md](docs/ROADMAP.md).

## License

MIT for the VulnCore code — see [LICENSE](LICENSE). The GUI links Slint,
which is available under the licences noted in *Limitations*.

## Contributing

Issues, parser coverage and Windows-probe implementations are welcome.
Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md); run the same fmt/clippy/test/audit
gates CI uses before opening a pull request.
