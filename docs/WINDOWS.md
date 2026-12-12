# Windows specifics

Target: Windows 10 22H2 / Windows 11 x64 (built and compile-checked for
`x86_64-pc-windows-gnu`; see BUILD.md).

## What runs natively on Windows

- **Software inventory**: registry enumeration of
  `HKLM\SOFTWARE\...\Uninstall`, `HKLM\...\WOW6432Node\...\Uninstall` and
  `HKCU\...\Uninstall` via windows-rs (`src/platform.rs`). Architecture is
  derived from the hive used (`x86` for WOW6432Node, `x64` otherwise).
- **Security audit probe** (registry reads, `KEY_READ` only):
  Defender enabled/real-time (Policies + Real-Time Protection keys),
  Firewall Domain/Private/Public `EnableFirewall`, UAC `EnableLUA`,
  Remote Desktop `fDenyTSConnections`, SMBv1 `SMB1` value.
- **GUI**: `VulnCore.exe` (Slint, winit backend), dark theme, scales with
  Windows display scaling via the platform windowing layer.

## Known limitations (honest UNKNOWNs)

- **Secure Boot, TPM, BitLocker volume state, Windows Update recency** are
  reported as UNKNOWN: they need firmware variables, the TPM Base Services
  API, the BitLocker WMI/CIM namespace and the Windows Update Agent API
  respectively. They are not guessed and not faked.
- No admin rights are required for normal operation; some registry values
  may be unreadable for standard users and then show as UNKNOWN.
- The binaries are not code-signed (signing needs a maintainer certificate).

## Verifying on a real Windows machine

1. Run `VulnCore.exe`, press **Scan Now** — inventory should list installed
   programs from the registry (not just lockfiles in the current directory).
2. Press **Refresh Audit** — Defender/Firewall/UAC/RDP/SMB1 should show real
   PASS/FAIL values instead of UNKNOWN when readable.
3. CLI: `vulncore.exe audit`, `vulncore.exe scan . --db vulncore.db`,
   `vulncore.exe sync kev --db vulncore.db` (network), `vulncore.exe findings`.
