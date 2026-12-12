# Release

Layout (`release/windows-x64/`):

- `VulnCore.exe` — GUI application (Slint, feature `gui`)
- `vulncore.exe` — CLI application (same library)
- `README-WINDOWS.txt` — run/verify instructions
- `config.example.toml` — documented configuration keys (env/CLI today)
- `SHA256SUMS.txt` — checksums of the two executables

Plus `VulnCore-Windows-x64-Release.zip` next to the directory.

Build (from a Linux dev host, see BUILD.md for the zig-based cross build):

```sh
cargo zigbuild --target x86_64-pc-windows-gnu --release --features gui
file target/x86_64-pc-windows-gnu/release/vulncore-gui.exe
# must say: PE32+ executable for MS Windows ... x86-64
```

Versioning: `Cargo.toml` `version` (currently 0.2.0). The binary is not
code-signed; SmartScreen may warn on first run — verify against
`SHA256SUMS.txt`.
