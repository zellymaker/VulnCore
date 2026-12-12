# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Report a
vulnerability** feature (the *Security* tab of this repository → *Advisories*).
Do not open a public issue for security problems, and do not send secrets or
proof-of-concept data in plain text.

Include, if possible: affected version/commit, component (CLI, GUI, feeds,
SQLite store, Windows probes), a minimal reproduction, and the impact you
expect. You will get an acknowledgement; fixes are developed privately and
published with an advisory and a patched release.

## Supported versions

Only the latest release on the default branch receives security fixes.

## Scope notes

VulnCore is a read-only diagnostic tool. It does not modify the registry,
system settings, or files other than the reports/databases the user
explicitly asks it to write, and it never runs shell commands. Reports of
"the scanner found no issue" for checks shown as `UNKNOWN` are not
vulnerabilities — UNKNOWN means the value could not be read on that host.

Design and privacy details: [`docs/PRIVACY.md`](docs/PRIVACY.md).
Latest deep audit: [`docs/SECURITY_AUDIT_REPORT.md`](docs/SECURITY_AUDIT_REPORT.md).

## Hardening rules for contributors

- No hardcoded secrets anywhere (source, tests, CI, docs). API keys come
  from environment variables only.
- All SQL must be parameterised; all external text must be escaped on output
  (HTML/CSV).
- Network code: HTTPS only for credentials, bounded retries, capped
  response sizes, no telemetry.
- Windows code: registry read-only (`KEY_READ`), no elevation, no shelling out.
