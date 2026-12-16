use crate::error::{PlatformError, Result};
use crate::util::to_wide;
use serde::Serialize;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::HKEY;
use windows::Win32::System::Registry::*;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RegValue {
    String(String),
    MultiString(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    Unknown { kind: u32, size: usize },
    Missing,
}

impl RegValue {
    pub fn as_string(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Dword(v) => Some(*v),
            _ => None,
        }
    }
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }
}

pub fn read_value(root: HKEY, subkey: &str, value: Option<&str>, wow64: bool) -> Result<RegValue> {
    let sub = to_wide(subkey);
    let val = value.map(to_wide);
    let mut flags = RRF_RT_ANY;
    if wow64 {
        flags |= RRF_SUBKEY_WOW6464KEY;
    }
    let value_ptr = match &val {
        Some(v) => PCWSTR(v.as_ptr()),
        None => PCWSTR::null(),
    };

    let mut ty = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            PCWSTR(sub.as_ptr()),
            value_ptr,
            flags,
            Some(&mut ty),
            None,
            Some(&mut size),
        )
    };

    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(RegValue::Missing);
    }
    if rc != ERROR_SUCCESS && rc.0 != 234 {
        return Err(PlatformError::win32(
            format!(
                "reading registry value {subkey}\\{}",
                value.unwrap_or("(default)")
            ),
            rc.0,
        ));
    }
    if size == 0 {
        return Ok(RegValue::String(String::new()));
    }

    let mut buffer = vec![0u8; size as usize + 8];
    let mut size2 = buffer.len() as u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            PCWSTR(sub.as_ptr()),
            value_ptr,
            flags,
            Some(&mut ty),
            Some(buffer.as_mut_ptr() as *mut _),
            Some(&mut size2),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(PlatformError::win32(
            format!(
                "reading registry value {subkey}\\{}",
                value.unwrap_or("(default)")
            ),
            rc.0,
        ));
    }
    buffer.truncate(size2 as usize);

    let utf16 = |bytes: &[u8]| -> Vec<u16> {
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    };

    let result = if ty == REG_SZ || ty == REG_EXPAND_SZ {
        let u16s = utf16(&buffer);
        let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
        RegValue::String(String::from_utf16_lossy(&u16s[..end]))
    } else if ty == REG_MULTI_SZ {
        let u16s = utf16(&buffer);
        let mut out = Vec::new();
        let mut start = 0usize;
        for (i, &c) in u16s.iter().enumerate() {
            if c == 0 {
                if i > start {
                    out.push(String::from_utf16_lossy(&u16s[start..i]));
                }
                start = i + 1;
            }
        }
        RegValue::MultiString(out)
    } else if ty == REG_DWORD {
        RegValue::Dword(if buffer.len() >= 4 {
            u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]])
        } else {
            0
        })
    } else if ty == REG_QWORD {
        RegValue::Qword(if buffer.len() >= 8 {
            u64::from_le_bytes([
                buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6],
                buffer[7],
            ])
        } else {
            0
        })
    } else if ty == REG_BINARY {
        RegValue::Binary(buffer)
    } else {
        RegValue::Unknown {
            kind: ty.0,
            size: buffer.len(),
        }
    };
    Ok(result)
}

pub fn read_string(root: HKEY, subkey: &str, value: &str) -> Result<Option<String>> {
    match read_value(root, subkey, Some(value), false)? {
        RegValue::String(s) => Ok(Some(s)),
        RegValue::Missing => Ok(None),
        other => Err(PlatformError::InvalidData(format!(
            "registry value {subkey}\\{value} is not a string (got {other:?})"
        ))),
    }
}

pub fn read_u32(root: HKEY, subkey: &str, value: &str) -> Result<Option<u32>> {
    match read_value(root, subkey, Some(value), false)? {
        RegValue::Dword(v) => Ok(Some(v)),
        RegValue::Missing => Ok(None),
        other => Err(PlatformError::InvalidData(format!(
            "registry value {subkey}\\{value} is not a DWORD (got {other:?})"
        ))),
    }
}

pub fn read_multi_sz(root: HKEY, subkey: &str, value: &str) -> Result<Vec<String>> {
    match read_value(root, subkey, Some(value), false)? {
        RegValue::MultiString(v) => Ok(v),
        RegValue::String(s) => Ok(vec![s]),
        RegValue::Missing => Ok(Vec::new()),
        other => Err(PlatformError::InvalidData(format!(
            "registry value {subkey}\\{value} is not a multi-string (got {other:?})"
        ))),
    }
}

/// Does a registry key exist and is readable?
pub fn key_exists(root: HKEY, subkey: &str) -> bool {
    let path = to_wide(subkey);
    let mut hkey = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), 0, KEY_READ, &mut hkey) };
    if rc == ERROR_SUCCESS {
        let _guard = KeyGuard(hkey);
        true
    } else {
        false
    }
}

pub fn key_exists_any_access(root: HKEY, subkey: &str) -> bool {
    let path = to_wide(subkey);
    let mut hkey = HKEY::default();
    let rc = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(path.as_ptr()),
            0,
            REG_SAM_FLAGS(0x00020019),
            &mut hkey,
        )
    };
    if rc == ERROR_SUCCESS {
        let _guard = KeyGuard(hkey);
        true
    } else {
        false
    }
}

/// Enumerate the values of a registry key with their decoded data.
pub fn enum_values(root: HKEY, subkey: &str) -> Result<Vec<(String, RegValue)>> {
    let path = to_wide(subkey);
    let mut hkey = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(PlatformError::win32(
            format!("opening registry key {subkey}"),
            rc.0,
        ));
    }
    let _guard = KeyGuard(hkey);
    let mut out = Vec::new();
    for index in 0..512u32 {
        let mut name = vec![0u16; 1024];
        let mut name_len = name.len() as u32;
        let mut data = vec![0u8; 8192];
        let mut data_len = data.len() as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut ty as *mut REG_VALUE_TYPE as *mut u32),
                Some(data.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if rc == WIN32_ERROR(259) {
            break;
        }
        if rc == ERROR_MORE_DATA || rc.0 == 234 {
            // Value larger than the local buffer; report it without leaking data.
            let value_name = String::from_utf16_lossy(&name[..name_len as usize]);
            out.push((
                value_name,
                RegValue::Unknown {
                    kind: ty.0,
                    size: data_len as usize,
                },
            ));
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        data.truncate(data_len as usize);
        let value_name = String::from_utf16_lossy(&name[..name_len as usize]);
        let utf16 = |bytes: &[u8]| -> Vec<u16> {
            bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect()
        };
        let value = if ty == REG_SZ || ty == REG_EXPAND_SZ {
            let u16s = utf16(&data);
            let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
            RegValue::String(String::from_utf16_lossy(&u16s[..end]))
        } else if ty == REG_MULTI_SZ {
            let u16s = utf16(&data);
            let mut items = Vec::new();
            let mut start = 0usize;
            for (i, &c) in u16s.iter().enumerate() {
                if c == 0 {
                    if i > start {
                        items.push(String::from_utf16_lossy(&u16s[start..i]));
                    }
                    start = i + 1;
                }
            }
            RegValue::MultiString(items)
        } else if ty == REG_DWORD && data.len() >= 4 {
            RegValue::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        } else if ty == REG_QWORD && data.len() >= 8 {
            RegValue::Qword(u64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]))
        } else if ty == REG_BINARY {
            RegValue::Binary(data)
        } else {
            RegValue::Unknown {
                kind: ty.0,
                size: data.len(),
            }
        };
        out.push((value_name, value));
    }
    Ok(out)
}

/// Enumerate immediate subkeys of a registry path.
pub fn enum_subkeys(root: HKEY, subkey: &str) -> Result<Vec<String>> {
    let path = to_wide(subkey);
    let mut hkey = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(PlatformError::win32(
            format!("opening registry key {subkey}"),
            rc.0,
        ));
    }
    let _guard = KeyGuard(hkey);
    let mut out = Vec::new();
    for index in 0..512u32 {
        let mut name = vec![0u16; 512];
        let mut len = name.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if rc == WIN32_ERROR(259) {
            break;
        }
        if rc != ERROR_SUCCESS {
            if rc.0 == 5 {
                return Ok(out);
            }
            return Err(PlatformError::win32(
                format!("enumerating registry key {subkey}"),
                rc.0,
            ));
        }
        let s = String::from_utf16_lossy(&name[..len as usize]);
        if !s.is_empty() {
            out.push(s);
        }
    }
    Ok(out)
}

struct KeyGuard(HKEY);
impl Drop for KeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub const HKLM: HKEY = windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
pub const HKCU: HKEY = windows::Win32::System::Registry::HKEY_CURRENT_USER;
pub const HKCR: HKEY = windows::Win32::System::Registry::HKEY_CLASSES_ROOT;
