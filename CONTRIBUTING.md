# Contributing to VulnCore

Thanks for your interest. Bug reports, parser coverage (new lockfile
formats), Windows probe implementations, and documentation fixes are all
welcome.

## Development setup

- Rust stable (1.85+) via rustup: <https://rustup.rs>
- Optional: `cargo audit`, `cargo deny`, `gitleaks` for security checks
  described in `docs/TESTING.md`.

```sh
git clone https://github.com/zellymaker/VulnCore.git
cd VulnCore
cargo build --features gui   # GUI requires the `gui` feature (Slint)
cargo test
```

## Before opening a pull request

Run the same gates as CI:

```sh
cargo fmt --all -- --check
cargo check --all-features
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo audit
cargo deny check
gitleaks detect --redact=100
```

## Ground rules

- **No secrets in code, tests, or CI.** API keys come from environment
  variables (see `config.example.toml`); placeholders only in examples.
- **Read-only by design.** No registry writes, no shelling out to
  PowerShell/cmd, no automatic remediation, no telemetry. Security fixes
  must preserve existing functionality — add a regression test instead of
  removing features (see `SECURITY.md`).
- **Honest states.** A check that cannot be read on a host is `UNKNOWN`,
  never a guessed PASS/FAIL. Never fabricate scan data.
- **Tests for parsers and parsers' edge cases.** Malformed input should be
  an error, not a panic. Production code should not `unwrap`/`expect` on
  untrusted input.
- Keep dependencies minimal; justify new crates in the PR description and
  update `deny.toml` if a license exception is needed (Slint exceptions are
  documented there).

## Reporting bugs

Open an issue with: OS and Rust version, exact command/GUI action, expected
vs actual behaviour, and redacted logs (`RUST_LOG=info`). For security
issues, follow `SECURITY.md` instead of opening a public issue.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
