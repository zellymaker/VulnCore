# Testing

```sh
cargo fmt --all -- --check
cargo check
cargo check --features gui
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo audit            # RustSec scan of Cargo.lock
cargo build --release --features gui
```

## What is covered (33 tests)

- Version ordering (padding, prerelease) and range specs incl. `!=`.
- Registry `.reg` Uninstall export parsing; inventory dedup/sorting.
- CVE correlation: CONFIRMED / NOT_AFFECTED / NEEDS_VERIFICATION (vendor
  mismatch never confirms) / UNKNOWN; CPE 2.3 parsing incl. wildcard versions.
- Risk engine: KEV lift+cap, confidence scaling, exposure factor, unknown CVSS.
- Dependency parsers: Cargo.lock, requirements.txt, package.json,
  package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, Pipfile.lock,
  packages.lock.json, `.csproj`.
- Integrity: known SHA-256 vector (`"abc"`, FIPS 180-4), baseline diff
  (added/modified), exclusions.
- Windows audit evaluation: missing data = UNKNOWN (never FAIL); SMBv1/RDP
  inverted checks.
- Reports: CSV quoting, HTML escaping (no script injection via CVE text).
- Feeds: pure NVD/OSV/KEV parsers; one real HTTP round-trip against a local
  one-shot mock server (`fetch_kev_over_mock_http`). No test uses the internet.
- Store: SQLite round-trip (CVE upsert incl. multi-product composite PK,
  scan save + retention prune, settings, baseline, empty-DB handling) and an
  SQL-injection string stored verbatim as data (parameterised queries).
- Security regressions: CVE-id URL-injection validation, symlink escape in
  integrity walking, CSV formula injection, NVD multi-product parsing.
- External tools (see docs/SECURITY_AUDIT_REPORT.md): gitleaks (no leaks),
  cargo deny (advisories/bans/licenses/sources ok with deny.toml).

## Windows-only verification still required

Registry enumeration and the auditor probe compile for
`x86_64-pc-windows-gnu` (`cargo check`/build via cargo-zigbuild) but have not
been executed on a live Windows host. On Windows, run:
`vulncore.exe scan . --db vulncore.db`, `vulncore.exe audit`, and launch
`VulnCore.exe` (GUI) to confirm registry inventory and audit values.
