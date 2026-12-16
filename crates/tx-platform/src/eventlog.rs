use crate::error::{PlatformError, Result};
use crate::util::{from_wide_buffer, to_wide};
use serde::Serialize;
use windows::core::PCWSTR;
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE, EVT_QUERY_FLAGS,
};

#[derive(Debug, Clone, Serialize)]
pub struct EventRecord {
    pub channel: String,
    pub event_id: u32,
    pub level: u32,
    pub provider: String,
    pub time_created: String,
    pub computer: String,
    pub record_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_hint: Option<String>,
    pub xml_excerpt: String,
}

#[derive(Debug, Clone)]
pub struct EventQuerySpec {
    pub channel: String,
    pub event_ids: Vec<u32>,
    pub provider: Option<String>,
    pub lookback_hours: u32,
    pub max_records: u32,
    pub level_max: Option<u32>,
}

impl EventQuerySpec {
    pub fn new(channel: impl Into<String>, event_ids: Vec<u32>, lookback_hours: u32) -> Self {
        Self {
            channel: channel.into(),
            event_ids,
            provider: None,
            lookback_hours,
            max_records: 30,
            level_max: None,
        }
    }

    pub fn provider(mut self, provider: impl Into<String>) -> Self {
        self.provider = Some(provider.into());
        self
    }

    pub fn max(mut self, max: u32) -> Self {
        self.max_records = max.min(200);
        self
    }

    pub fn level_max(mut self, level: u32) -> Self {
        self.level_max = Some(level);
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelQueryResult {
    pub channel: String,
    pub query: String,
    pub events: Vec<EventRecord>,
    pub error: Option<String>,
}

fn sanitize_provider(provider: &str) -> Option<String> {
    let cleaned: String = provider
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ' '))
        .collect();
    if cleaned.is_empty() || cleaned.len() > 120 {
        None
    } else {
        Some(cleaned)
    }
}

/// Build a bounded XPath query. All interpolated values are numeric or
/// sanitized provider names, never raw user input.
pub fn build_xpath(spec: &EventQuerySpec) -> String {
    let mut conditions: Vec<String> = Vec::new();
    if !spec.event_ids.is_empty() {
        let ids: Vec<String> = spec
            .event_ids
            .iter()
            .take(32)
            .map(|id| format!("EventID={id}"))
            .collect();
        conditions.push(format!("({})", ids.join(" or ")));
    }
    if let Some(provider) = spec.provider.as_deref().and_then(sanitize_provider) {
        conditions.push(format!("Provider[@Name='{provider}']"));
    }
    let lookback_ms = (spec.lookback_hours.clamp(1, 24 * 365) as u64) * 3_600_000;
    conditions.push(format!(
        "TimeCreated[timediff(@SystemTime) <= {lookback_ms}]"
    ));
    if let Some(level) = spec.level_max {
        conditions.push(format!("Level<={}", level.min(5)));
    }
    let system = conditions.join(" and ");
    format!("*[System[{system}]]")
}

fn xml_text(xml: &str, tag: &str) -> Option<String> {
    // Tags such as EventID often carry attributes
    // (`<EventID Qualifiers="16384">7034</EventID>`), so match the opening tag
    // name and skip to its closing bracket instead of requiring `<tag>`.
    let open = format!("<{tag}");
    let start_tag = xml.find(&open)?;
    let after_open = start_tag + open.len();
    let next = xml[after_open..].chars().next()?;
    if !(next == '>' || next.is_whitespace() || next == '/') {
        // A longer tag name shares this prefix (e.g. EventID vs EventIDX).
        return None;
    }
    let content_start = xml[after_open..].find('>')? + after_open + 1;
    let close = format!("</{tag}>");
    let end = xml[content_start..].find(&close)? + content_start;
    Some(xml[content_start..end].trim().to_string())
}

fn xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let tag_start = xml.find(&format!("<{tag}"))?;
    let tag_end = xml[tag_start..].find('>')? + tag_start;
    let segment = &xml[tag_start..tag_end];
    let needle = format!("{attr}=\"");
    let a = segment.find(&needle)? + needle.len();
    let b = segment[a..].find('"')? + a;
    Some(segment[a..b].to_string())
}

fn render_event(event: EVT_HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 8192];
    let mut used = 0u32;
    let mut properties = 0u32;
    let first = unsafe {
        EvtRender(
            EVT_HANDLE(0),
            event,
            EvtRenderEventXml.0,
            (buffer.len() * 2) as u32,
            Some(buffer.as_mut_ptr() as *mut _),
            &mut used,
            &mut properties,
        )
    };
    if first.is_err() {
        let err = first.err()?;
        let code = crate::error::win32_code(&err);
        if code == 122 {
            // ERROR_INSUFFICIENT_BUFFER: used holds required bytes.
            let needed_units = (used as usize / 2) + 64;
            buffer = vec![0u16; needed_units.min(1024 * 1024)];
            let mut used2 = 0u32;
            unsafe {
                EvtRender(
                    EVT_HANDLE(0),
                    event,
                    EvtRenderEventXml.0,
                    (buffer.len() * 2) as u32,
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut used2,
                    &mut properties,
                )
                .ok()?;
            }
        } else {
            return None;
        }
    }
    Some(from_wide_buffer(&buffer))
}

/// Query a single channel. Channel access failures are returned as structured
/// errors instead of aborting the whole diagnostic.
pub fn query_channel(spec: &EventQuerySpec) -> ChannelQueryResult {
    let xpath = build_xpath(spec);
    let channel_w = to_wide(&spec.channel);
    let query_w = to_wide(&xpath);
    let flags = EVT_QUERY_FLAGS(EvtQueryChannelPath.0 | EvtQueryReverseDirection.0);

    let handle = unsafe {
        EvtQuery(
            EVT_HANDLE(0),
            PCWSTR(channel_w.as_ptr()),
            PCWSTR(query_w.as_ptr()),
            flags.0,
        )
    };
    let handle = match handle {
        Ok(h) => h,
        Err(e) => {
            return ChannelQueryResult {
                channel: spec.channel.clone(),
                query: xpath,
                events: Vec::new(),
                error: Some(format!(
                    "cannot query channel '{}': {}",
                    spec.channel,
                    PlatformError::from_win_error("EvtQuery", &e)
                )),
            };
        }
    };
    let _guard = EventHandle(handle);

    let mut events = Vec::new();
    let mut collected = 0u32;
    while collected < spec.max_records {
        let want = (spec.max_records - collected).min(32) as usize;
        let mut raw = vec![0isize; want];
        let mut returned = 0u32;
        let next = unsafe { EvtNext(handle, &mut raw, 2_000, 0, &mut returned) };
        if let Err(e) = next {
            let code = crate::error::win32_code(&e);
            // ERROR_NO_MORE_ITEMS (259) and ERROR_TIMEOUT (1460) end the query.
            if code == 259 || code == 1460 {
                break;
            }
            return ChannelQueryResult {
                channel: spec.channel.clone(),
                query: xpath,
                events,
                error: Some(format!("reading events failed: {e}")),
            };
        }
        if returned == 0 {
            break;
        }
        for &raw_event in raw.iter().take(returned as usize) {
            let ev = EVT_HANDLE(raw_event);
            if let Some(xml) = render_event(ev) {
                let event_id = xml_text(&xml, "EventID")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let level = xml_text(&xml, "Level")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let provider = xml_attr(&xml, "Provider", "Name").unwrap_or_default();
                let time_created = xml_attr(&xml, "TimeCreated", "SystemTime").unwrap_or_default();
                let computer = xml_text(&xml, "Computer").unwrap_or_default();
                let record_id = xml_text(&xml, "EventRecordID").unwrap_or_default();
                let excerpt = crate::util::sanitize_text(&xml, spec_xml_limit());
                events.push(EventRecord {
                    channel: spec.channel.clone(),
                    event_id,
                    level,
                    provider,
                    time_created,
                    computer,
                    record_id,
                    message_hint: None,
                    xml_excerpt: excerpt,
                });
            }
            let _ = unsafe { EvtClose(ev) };
        }
        collected += returned;
        if returned < want as u32 {
            break;
        }
    }

    ChannelQueryResult {
        channel: spec.channel.clone(),
        query: xpath,
        events,
        error: None,
    }
}

fn spec_xml_limit() -> usize {
    3_500
}

struct EventHandle(EVT_HANDLE);
impl Drop for EventHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

/// Evidence-friendly description for an event level value.
pub fn level_label(level: u32) -> &'static str {
    match level {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "Unknown",
    }
}

pub fn event_summary(record: &EventRecord) -> String {
    format!(
        "{} [{}] id={} level={} ({}) at {}",
        record.provider,
        record.channel,
        record.event_id,
        record.level,
        level_label(record.level),
        record.time_created
    )
}

/// Query several channels, tolerating per-channel failures.
pub fn query_channels(specs: &[EventQuerySpec]) -> Vec<ChannelQueryResult> {
    specs.iter().map(query_channel).collect()
}

pub const CHANNEL_SYSTEM: &str = "System";
pub const CHANNEL_APPLICATION: &str = "Application";
pub const CHANNEL_WLAN: &str = "Microsoft-Windows-WLAN-AutoConfig/Operational";
pub const CHANNEL_DNS: &str = "Microsoft-Windows-DNS-Client/Operational";
pub const CHANNEL_DHCP: &str = "Microsoft-Windows-Dhcp-Client/Admin";
pub const CHANNEL_WU: &str = "Microsoft-Windows-WindowsUpdateClient/Operational";
pub const CHANNEL_AUDIO: &str = "Microsoft-Windows-Audio/Operational";
pub const CHANNEL_PRINT: &str = "Microsoft-Windows-PrintService/Admin";
pub const CHANNEL_BLUETOOTH: &str = "Microsoft-Windows-Bluetooth-BthLEEnum/Operational";
pub const CHANNEL_DEVICE: &str = "Microsoft-Windows-Kernel-PnP/Configuration";
pub const CHANNEL_DISK: &str = "System";
pub const CHANNEL_SERVICES: &str = "System";
pub const CHANNEL_POWER: &str = "System";

/// Render encoded event data (EventData section) as text. Only used for
/// informational evidence and capped in size.
pub fn event_data_text(xml: &str) -> Option<String> {
    let start = xml.find("<EventData>")?;
    let end = xml[start..].find("</EventData>")? + start;
    let block = &xml[start..end];
    let mut parts = Vec::new();
    for chunk in block.split("<Data") {
        if let Some(close) = chunk.find('>') {
            let rest = &chunk[close + 1..];
            if let Some(end_tag) = rest.find("</Data>") {
                let value = rest[..end_tag].trim();
                if !value.is_empty() {
                    parts.push(value.to_string());
                }
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(crate::util::sanitize_text(&parts.join(" | "), 2_000))
    }
}

pub fn query_error_hint(result: &ChannelQueryResult) -> Option<String> {
    result.error.as_ref().map(|e| {
        if e.contains("15007") || e.contains("channel") {
            format!("{e} (the channel may be disabled; enable it in Event Viewer to collect this evidence)")
        } else {
            e.clone()
        }
    })
}

pub type EventResult = Result<ChannelQueryResult>;

pub fn query_checked(spec: &EventQuerySpec) -> EventResult {
    let r = query_channel(spec);
    if r.error.is_some() {
        Err(PlatformError::message(
            "querying event channel",
            r.error.clone().unwrap_or_default(),
        ))
    } else {
        Ok(r)
    }
}
