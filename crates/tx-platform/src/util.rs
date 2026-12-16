use crate::error::{PlatformError, Result};
use windows::core::PWSTR;

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub use tx_core::util::sanitize_text;

pub fn to_wide_no_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Read a NUL-terminated UTF-16 string from a raw pointer. Bounded to `max`
/// code units when provided, so a corrupt length cannot cause a read overrun.
///
/// Private on purpose: callers must go through `from_pwstr` (or a buffer-based
/// helper), so no safe public API takes a raw pointer.
fn from_wide_ptr(ptr: *const u16, max: Option<usize>) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let limit = max.unwrap_or(32_768);
    let mut len = 0usize;
    unsafe {
        while len < limit && *ptr.add(len) != 0 {
            len += 1;
        }
        if len == 0 {
            return String::new();
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Read a wide string returned by a Win32 API.
///
/// The pointer must come from an API that returned a valid NUL-terminated
/// string; this helper does not validate the allocation.
pub fn from_pwstr(ptr: PWSTR) -> String {
    from_wide_ptr(ptr.0, None)
}

pub fn from_wide_buffer(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn from_fixed_utf16(buf: &[u16]) -> String {
    from_wide_buffer(buf)
}

pub fn guid_to_string(guid: &windows::core::GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

/// Convert FILETIME (100ns since 1601) to a UTC timestamp.
pub fn filetime_to_datetime(
    ft: &windows::Win32::Foundation::FILETIME,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    if ticks == 0 {
        return None;
    }
    let secs = ticks / 10_000_000;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    chrono::DateTime::from_timestamp(secs as i64 - 11_644_473_600, nanos)
}

pub fn os_error_code(err: &windows::core::Error) -> u32 {
    crate::error::win32_code(err)
}

pub fn ensure_not_null<T>(ptr: *const T, context: &str) -> Result<()> {
    if ptr.is_null() {
        Err(PlatformError::message(
            context,
            "API returned a null pointer",
        ))
    } else {
        Ok(())
    }
}

/// Run a closure on a dedicated thread with a timeout. Used for APIs with no
/// native timeout (COM enumeration, WMI-like calls) so diagnostics stay bounded.
pub async fn blocking_with_timeout<T, F>(
    label: &str,
    timeout: std::time::Duration,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(result)) => result,
        Ok(Err(join)) => Err(PlatformError::message(
            label,
            format!("worker task failed: {join}"),
        )),
        Err(_) => Err(PlatformError::Timeout(label.to_string())),
    }
}
