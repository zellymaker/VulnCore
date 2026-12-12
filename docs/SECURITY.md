# Security review of VulnCore itself

> Полный отчёт глубокого аудита 2026-12-13 (15 находок, 13 исправлено):
> `docs/SECURITY_AUDIT_REPORT.md`. Приватность и потоки данных:
> `docs/PRIVACY.md`.

Scope: the diagnostic tool must not become an attack surface. Reviewed
2026-12-12 against spec §7 of the current `волнкор.md`.

## Findings / controls

- **SQL injection**: all SQLite access uses SQLx parameterised binds; no
  string-formatted SQL. Covered by a test storing a `DROP TABLE` payload as data.
- **Command injection**: the application never spawns shells or PowerShell.
  Windows data comes from the Registry API (windows-rs, `KEY_READ`) or from
  user-supplied `.reg`/JSON files parsed as data.
- **Path traversal**: CLI file arguments are used as given by the local user
  (the trust boundary is the operator's own machine). Baseline walking uses
  `strip_prefix` on paths it constructed itself; symlinked dirs are followed
  only within the scanned root.
- **Deserialization**: JSON parsing via serde_json on feed/cache files;
  malformed input yields errors, not panics (feed parsers are total).
- **Secrets**: the NVD API key is read from `NVD_API_KEY` env var only, sent
  as the `apiKey` header, never logged, persisted or committed.
- **Network**: HTTPS (rustls) with 30 s timeouts; retries bounded (3, backoff)
  on 429/5xx only. No data is sent anywhere except the configured feed
  endpoints (NVD/OSV/CISA) and only package name/version/CVE id are queried.
- **Memory/DoS**: file hashing streams in 8 KiB chunks; lockfile/feed parsing
  is linear in input size; HTTP bodies go through reqwest's streaming JSON.
- **No destructive behaviour**: no registry writes, no setting changes, no
  file deletion, no auto-remediation. Remediation output is recommendations
  in reports only (REPORT ONLY mode).
- **Dependencies**: `cargo audit` run 2026-12-12. One vulnerability found
  (`libsqlite3-sys` via SQLx 0.8, RUSTSEC-2026-0459) and fixed by upgrading
  to SQLx 0.9 / libsqlite3-sys 0.40. Remaining audit output: unmaintained-crate
  warnings in transitive GUI/Linux-only dependencies (zbus, bincode, chrono,
  pin-utils, ttf-parser) — no known vulnerabilities; listed for transparency.
- **Panic paths**: production code avoids `unwrap` on untrusted input;
  remaining panics are programmer-error guards (e.g. TLS client build).

## Residual risks

- Windows registry values are attacker-influenceable on a compromised host;
  the auditor treats unreadable values as UNKNOWN rather than trusting them.
- Feed data is only as trustworthy as NVD/OSV/CISA; records keep their source
  and correlation requires vendor+product identity, limiting false positives.
