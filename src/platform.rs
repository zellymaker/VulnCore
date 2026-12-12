//! Windows registry access (windows-rs), the only OS-specific layer.
//! Read-only: opens keys with KEY_READ, never writes.
#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(windows)]
mod win {
    use crate::inventory::SoftwareEntry;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_VALUE_TYPE,
    };

    const ERROR_SUCCESS: WIN32_ERROR = WIN32_ERROR(0);
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;

    unsafe fn open(root: HKEY, path: &str) -> Option<HKEY> {
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut key = HKEY::default();
        let rc = RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut key);
        if rc == ERROR_SUCCESS {
            Some(key)
        } else {
            None
        }
    }

    unsafe fn subkey_names(key: HKEY) -> Vec<String> {
        let mut out = Vec::new();
        for index in 0u32.. {
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let rc = RegEnumKeyExW(
                key,
                index,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            buf.truncate(len as usize);
            out.push(String::from_utf16_lossy(&buf));
        }
        out
    }

    unsafe fn query_bytes(key: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut ty = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        let rc = RegQueryValueExW(
            key,
            PCWSTR(wide.as_ptr()),
            None,
            Some(std::ptr::addr_of_mut!(ty)),
            None,
            Some(std::ptr::addr_of_mut!(size)),
        );
        if rc != ERROR_SUCCESS || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = RegQueryValueExW(
            key,
            PCWSTR(wide.as_ptr()),
            None,
            Some(std::ptr::addr_of_mut!(ty)),
            Some(buf.as_mut_ptr()),
            Some(std::ptr::addr_of_mut!(size)),
        );
        if rc == ERROR_SUCCESS {
            Some((ty.0, buf))
        } else {
            None
        }
    }

    unsafe fn query_string(key: HKEY, name: &str) -> Option<String> {
        let (ty, bytes) = query_bytes(key, name)?;
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            return None;
        }
        let words: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(
            String::from_utf16_lossy(&words)
                .trim_end_matches('\0')
                .to_string(),
        )
    }

    unsafe fn query_dword(key: HKEY, name: &str) -> Option<u32> {
        let (ty, bytes) = query_bytes(key, name)?;
        if ty != REG_DWORD || bytes.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes(bytes[..4].try_into().ok()?))
    }

    /// Enumerate Uninstall entries under one root key/path.
    unsafe fn uninstall_under(root: HKEY, path: &str) -> Vec<SoftwareEntry> {
        let Some(uninstall) = open(root, path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for sub in subkey_names(uninstall) {
            let Some(key) = open(uninstall, &sub) else {
                continue;
            };
            let name = query_string(key, "DisplayName").unwrap_or_default();
            if !name.trim().is_empty() {
                let mut e = SoftwareEntry::new(
                    &name,
                    &query_string(key, "DisplayVersion").unwrap_or_default(),
                    "registry-uninstall",
                );
                e.publisher = query_string(key, "Publisher").unwrap_or_default();
                e.install_location = query_string(key, "InstallLocation").unwrap_or_default();
                e.install_date = query_string(key, "InstallDate").unwrap_or_default();
                e.product_id = sub;
                e.architecture = if path.contains("WOW6432Node") {
                    "x86".into()
                } else {
                    "x64".into()
                };
                out.push(e);
            }
            let _ = RegCloseKey(key);
        }
        let _ = RegCloseKey(uninstall);
        out
    }

    pub fn uninstall_entries() -> Result<Vec<SoftwareEntry>, String> {
        let base = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
        let wow = "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
        let mut out = unsafe { uninstall_under(HKEY_LOCAL_MACHINE, base) };
        out.extend(unsafe { uninstall_under(HKEY_LOCAL_MACHINE, wow) });
        out.extend(unsafe { uninstall_under(HKEY_CURRENT_USER, base) });
        Ok(crate::inventory::dedup(out))
    }

    /// Read a DWORD at `HKLM\...` / `HKCU\...` path. None = missing/unreadable.
    pub fn reg_dword_at(path: &str, value: &str) -> Option<u32> {
        let (root, sub) = path.split_once('\\')?;
        let root = match root {
            "HKLM" => HKEY_LOCAL_MACHINE,
            "HKCU" => HKEY_CURRENT_USER,
            _ => return None,
        };
        unsafe {
            let key = open(root, sub)?;
            let v = query_dword(key, value);
            let _ = RegCloseKey(key);
            v
        }
    }
}

#[cfg(windows)]
pub use win::{reg_dword_at, uninstall_entries};

#[cfg(not(windows))]
pub fn reg_dword_at(_path: &str, _value: &str) -> Option<u32> {
    None
}

#[cfg(not(windows))]
pub fn uninstall_entries() -> Result<Vec<crate::inventory::SoftwareEntry>, String> {
    Err("Windows inventory requires a Windows host or an imported .reg Uninstall export (--registry-export); dependency inventory works anywhere".to_string())
}
