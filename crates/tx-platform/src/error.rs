use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("{context} (Windows error {code}: {message})")]
    Win32 {
        context: String,
        code: u32,
        message: String,
    },
    #[error("{context}: {message}")]
    Message { context: String, message: String },
    #[error("not supported: {0}")]
    NotSupported(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("access denied while {0}")]
    AccessDenied(String),
    #[error("timed out while {0}")]
    Timeout(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
}

impl PlatformError {
    pub fn win32(context: impl Into<String>, code: u32) -> Self {
        let context = context.into();
        let message = format_win32_code(code);
        Self::Win32 {
            context,
            code,
            message,
        }
    }

    pub fn message(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Message {
            context: context.into(),
            message: message.into(),
        }
    }

    pub fn from_win_error(context: impl Into<String>, err: &windows::core::Error) -> Self {
        let code = win32_code(err);
        Self::Win32 {
            context: context.into(),
            code,
            message: err.message(),
        }
    }

    pub fn is_access_denied(&self) -> bool {
        matches!(self, Self::AccessDenied(_))
            || matches!(self, Self::Win32 { code, .. } if *code == 5)
    }
}

pub fn format_win32_code(code: u32) -> String {
    // Errors from the `windows` crate arrive as HRESULT_FROM_WIN32
    // (0x8007xxxx); the low 16 bits are the Win32 code.
    let code = if code & 0xFFFF_0000 == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    };
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BAD_PATHNAME, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
        ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NOT_FOUND,
        ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR, ERROR_TIMEOUT,
    };
    match code {
        c if c == ERROR_ACCESS_DENIED.0 => "Access is denied".into(),
        c if c == ERROR_FILE_NOT_FOUND.0 => "The system cannot find the file specified".into(),
        c if c == ERROR_PATH_NOT_FOUND.0 => "The system cannot find the path specified".into(),
        c if c == ERROR_BAD_PATHNAME.0 => "The specified path is invalid".into(),
        c if c == ERROR_INVALID_HANDLE.0 => "Invalid handle".into(),
        c if c == ERROR_INVALID_PARAMETER.0 => "Invalid parameter".into(),
        c if c == ERROR_INSUFFICIENT_BUFFER.0 => "Insufficient buffer".into(),
        c if c == ERROR_MORE_DATA.0 => "More data is available".into(),
        c if c == ERROR_NOT_SUPPORTED.0 => "The request is not supported".into(),
        c if c == ERROR_NOT_FOUND.0 => "Element not found".into(),
        c if c == ERROR_SERVICE_DOES_NOT_EXIST.0 => "The specified service does not exist".into(),
        c if c == ERROR_SERVICE_NOT_ACTIVE.0 => "The service is not started".into(),
        c if c == ERROR_SERVICE_SPECIFIC_ERROR.0 => "A service-specific error occurred".into(),
        c if c == ERROR_TIMEOUT.0 => "The operation timed out".into(),
        _ => {
            // Use FormatMessage through std::io::Error for a system message.
            std::io::Error::from_raw_os_error(code as i32)
                .to_string()
                .trim_end_matches('.')
                .to_string()
        }
    }
}

pub type Result<T> = std::result::Result<T, PlatformError>;

/// Extract the Win32 status code from a `windows` error. Win32 APIs surface
/// failures as `HRESULT_FROM_WIN32` (0x8007xxxx), so the facility bits must be
/// masked off before comparing against `ERROR_*` constants.
pub fn win32_code(err: &windows::core::Error) -> u32 {
    let raw = err.code().0 as u32;
    if raw & 0xFFFF_0000 == 0x8007_0000 {
        raw & 0xFFFF
    } else {
        raw
    }
}
