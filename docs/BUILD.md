# Build

Requirements: Rust stable (1.85+), network access on first build (crates.io).

```sh
cargo build --release                 # CLI (Linux/macOS/Windows host)
cargo build --release --features gui  # CLI + Slint GUI
cargo test
```

## Windows x64 executable from Linux (cross-compile, used for the release)

The shipped `release/windows-x64/VulnCore.exe` was built on Linux with
`cargo-zigbuild` + zig (zig acts as the mingw-w64 linker/compiler):

```sh
rustup target add x86_64-pc-windows-gnu
pip install --user cargo-zigbuild     # plus a zig release on PATH
cargo zigbuild --target x86_64-pc-windows-gnu --release --features gui
```

Output: `target/x86_64-pc-windows-gnu/release/vulncore.exe` (CLI) and
`vulncore-gui.exe` (GUI). Verify with `file`: must report
`PE32+ executable for MS Windows ... x86-64`, not ELF.

## Windows host / CI

On a Windows machine (or the GitHub Actions workflow in
`.github/workflows/windows-build.yml`, MSVC target):

```powershell
cargo build --release --features gui
```

The workflow builds and uploads workflow artifacts only; nothing is
published without an explicit release action by the maintainer.
