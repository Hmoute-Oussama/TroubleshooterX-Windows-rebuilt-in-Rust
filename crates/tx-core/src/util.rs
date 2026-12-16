use serde_json::{Map, Value};

/// Return the per-user application data directory, creating it if needed.
/// Falls back to the temp directory when LOCALAPPDATA is unavailable.
pub fn default_data_dir() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("TroubleshooterX");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Best-effort elevation hint for contexts created before the platform layer
/// has run. The platform layer provides the authoritative token check.
pub fn is_process_elevated_hint() -> bool {
    std::env::var_os("TX_ELEVATED").is_some()
}

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "private_key",
    "privatekey",
    "apikey",
    "api_key",
    "psk",
    "wifi_key",
    "network_key",
    "authorization",
];

const MAX_STRING_CHARS: usize = 4_000;
fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|frag| lower.contains(frag))
}

/// Recursively redact values whose key indicates a secret, and bound the size
/// of individual strings. This is defense-in-depth: modules must not collect
/// secrets in the first place.
pub fn redact_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_sensitive_key(&k) {
                    out.insert(k, Value::String("<redacted>".to_string()));
                } else {
                    out.insert(k, redact_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json).collect()),
        Value::String(s) if s.chars().count() > MAX_STRING_CHARS => {
            let mut truncated: String = s.chars().take(MAX_STRING_CHARS).collect();
            truncated.push_str("…<truncated>");
            Value::String(truncated)
        }
        other => other,
    }
}

/// Sanitize a string for display: strip control characters except newlines and
/// tabs, and cap the length. Useful for external command output and event XML.
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if ch == '\n' || ch == '\t' || ch == '\r' {
            out.push(if ch == '\r' { ' ' } else { ch });
        } else if ch.is_control() {
            continue;
        } else {
            out.push(ch);
        }
        if out.chars().count() >= max_chars {
            out.push('…');
            break;
        }
    }
    out
}

/// Truncate a UTF-16-derived string safely.
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        input.to_string()
    } else {
        let mut s: String = input.chars().take(max_chars).collect();
        s.push('…');
        s
    }
}
