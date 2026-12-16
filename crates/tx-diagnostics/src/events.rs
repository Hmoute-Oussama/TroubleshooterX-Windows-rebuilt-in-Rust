//! Bounded event-log collection shared by the troubleshooters.
//!
//! Event logs are secondary evidence: they explain *when* something failed and
//! which component reported it. A channel that cannot be queried produces a
//! note, never an invented error list.

use std::time::Duration;
use tx_core::{DiagnosticError, DiagnosticScope};
use tx_platform::eventlog::{self, ChannelQueryResult, EventQuerySpec};

use crate::util;

pub struct EventCollection {
    pub results: Vec<ChannelQueryResult>,
    pub evidence_id: uuid::Uuid,
    pub errors: Vec<String>,
}

impl EventCollection {
    pub fn problem_events(&self) -> Vec<&eventlog::EventRecord> {
        let mut out: Vec<&eventlog::EventRecord> = self
            .results
            .iter()
            .flat_map(|result| result.events.iter())
            .filter(|event| event.level <= 3)
            .collect();
        out.sort_by(|a, b| b.time_created.cmp(&a.time_created));
        out
    }

    pub fn error_notes(&self) -> Vec<String> {
        self.results
            .iter()
            .filter_map(|result| {
                result
                    .error
                    .as_ref()
                    .map(|error| format!("{}: {error}", result.channel))
            })
            .collect()
    }

    pub fn summary(&self, limit: usize) -> String {
        let events = self.problem_events();
        if events.is_empty() {
            return "No warning or error events in the queried window".to_string();
        }
        events
            .iter()
            .take(limit)
            .map(|event| {
                format!(
                    "{} id={} level={} {}",
                    event.provider, event.event_id, event.level, event.time_created
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Query a set of channels in one worker call and register the evidence.
pub async fn collect(
    scope: &mut DiagnosticScope,
    label: &'static str,
    specs: Vec<EventQuerySpec>,
    timeout: Duration,
) -> Result<EventCollection, DiagnosticError> {
    let results = util::call(label, timeout, move || eventlog::query_channels(&specs)).await?;
    let evidence_id = scope.evidence(
        "Windows Event Log",
        "event_log",
        format!("Bounded queries: {label}"),
        &results,
    );
    let errors = results
        .iter()
        .filter_map(|result| result.error.clone())
        .collect::<Vec<_>>();
    Ok(EventCollection {
        results,
        evidence_id,
        errors,
    })
}

/// Convenience constructor with the shared lookback and limits.
pub fn spec(
    channel: &str,
    provider: Option<&str>,
    lookback_hours: u32,
    max_records: u32,
) -> EventQuerySpec {
    let mut spec =
        EventQuerySpec::new(channel.to_string(), Vec::new(), lookback_hours).max(max_records);
    if let Some(provider) = provider {
        spec = spec.provider(provider);
    }
    spec.level_max(3)
}
