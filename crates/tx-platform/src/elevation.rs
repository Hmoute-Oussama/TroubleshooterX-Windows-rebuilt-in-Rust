use crate::error::{PlatformError, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenIntegrityLevel, SID, TOKEN_ELEVATION,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn current_token() -> Result<HANDLE> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| PlatformError::from_win_error("opening process token", &e))?;
    }
    Ok(token)
}

/// Authoritative elevation check based on the process token.
pub fn is_elevated() -> Result<bool> {
    let token = current_token()?;
    let _guard = HandleGuard(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .map_err(|e| PlatformError::from_win_error("querying token elevation", &e))?;
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// Integrity level as a human readable SID string ("High", "Medium"...), when
/// available. Used for display only; never for authorization decisions.
pub fn integrity_level() -> Option<String> {
    let token = current_token().ok()?;
    let _guard = HandleGuard(token);
    let mut needed = 0u32;
    unsafe {
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
    }
    if needed == 0 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    let mut returned = 0u32;
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr() as *mut _),
            buffer.len() as u32,
            &mut returned,
        )
        .ok()?;
        let label = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = label.Label.Sid;
        if sid.is_invalid() {
            return None;
        }
        let sid_ptr = sid.0 as *const SID;
        let count = (*sid_ptr).SubAuthorityCount as usize;
        if count == 0 {
            return None;
        }
        let rid = *(*sid_ptr).SubAuthority.as_ptr().add(count - 1);
        Some(
            match rid {
                0x0000 => "Untrusted",
                0x1000 => "Low",
                0x2000 => "Medium",
                0x2100 => "Medium Plus",
                0x3000 => "High",
                0x4000 => "System",
                _ => "Unknown",
            }
            .to_string(),
        )
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// LUID formatting helper used for privilege checks in the helper binary.
pub fn luid_string(luid: &LUID) -> String {
    format!("{:x}:{:x}", luid.HighPart, luid.LowPart)
}
