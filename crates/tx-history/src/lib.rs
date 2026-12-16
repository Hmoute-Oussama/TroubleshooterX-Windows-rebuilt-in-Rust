//! Local history storage backed by SQLite.
//!
//! Diagnostic reports are stored as their complete JSON representation plus a
//! few indexed columns for listing and filtering. Repairs are stored as audit
//! records. Nothing leaves the machine.

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use thiserror::Error;
use tx_core::{DiagnosticReport, RepairAuditRecord};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("report {0} was not found")]
    NotFound(Uuid),
    #[error("history path could not be created: {0}")]
    Path(String),
}

pub type Result<T> = std::result::Result<T, HistoryError>;

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS diagnostic_reports (
    id TEXT PRIMARY KEY,
    troubleshooter_id TEXT NOT NULL,
    troubleshooter_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    cancelled INTEGER NOT NULL DEFAULT 0,
    problem_count INTEGER NOT NULL DEFAULT 0,
    highest_severity TEXT,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_finished ON diagnostic_reports(finished_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_troubleshooter ON diagnostic_reports(troubleshooter_id);

CREATE TABLE IF NOT EXISTS repairs (
    id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    action_title TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    finished_at TEXT,
    state TEXT NOT NULL,
    approved_by_user INTEGER NOT NULL DEFAULT 0,
    elevated INTEGER NOT NULL DEFAULT 0,
    record_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_repairs_requested ON repairs(requested_at DESC);
"#;

/// Summary row for listing history without deserializing every report.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReportSummary {
    pub id: Uuid,
    pub troubleshooter_id: String,
    pub troubleshooter_name: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub cancelled: bool,
    pub problem_count: usize,
    pub highest_severity: Option<String>,
}

/// A stored repair row.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RepairSummary {
    pub id: Uuid,
    pub action_id: String,
    pub action_title: String,
    pub requested_at: String,
    pub finished_at: Option<String>,
    pub state: String,
    pub approved_by_user: bool,
}

/// SQLite-backed history store.
pub struct HistoryStore {
    connection: Connection,
}

impl HistoryStore {
    /// Open (or create) a database file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| HistoryError::Path(format!("{}: {err}", parent.display())))?;
        }
        let connection = Connection::open(path)?;
        Self::from_connection(connection)
    }

    /// Open an in-memory database, used by tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(connection: Connection) -> Result<Self> {
        connection.execute_batch(SCHEMA)?;
        Ok(Self { connection })
    }

    pub fn save_report(&self, report: &DiagnosticReport) -> Result<()> {
        let json = serde_json::to_string(report)?;
        let highest = report
            .highest_severity()
            .map(|severity| format!("{severity:?}"));
        self.connection.execute(
            "INSERT OR REPLACE INTO diagnostic_reports
             (id, troubleshooter_id, troubleshooter_name, started_at, finished_at,
              duration_ms, cancelled, problem_count, highest_severity, report_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                report.id.to_string(),
                report.troubleshooter_id,
                report.troubleshooter_name,
                report.started_at.to_rfc3339(),
                report.finished_at.to_rfc3339(),
                report.duration_ms as i64,
                report.cancelled as i64,
                report.problem_count() as i64,
                highest,
                json,
            ],
        )?;
        Ok(())
    }

    pub fn get_report(&self, id: Uuid) -> Result<DiagnosticReport> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT report_json FROM diagnostic_reports WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let json = json.ok_or(HistoryError::NotFound(id))?;
        Ok(serde_json::from_str(&json)?)
    }

    pub fn list_reports(&self, limit: usize) -> Result<Vec<ReportSummary>> {
        let mut statement = self.connection.prepare(
            "SELECT id, troubleshooter_id, troubleshooter_name, started_at, finished_at,
                    duration_ms, cancelled, problem_count, highest_severity
             FROM diagnostic_reports ORDER BY finished_at DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], |row| {
            let id: String = row.get(0)?;
            Ok(ReportSummary {
                id: Uuid::parse_str(&id).unwrap_or_default(),
                troubleshooter_id: row.get(1)?,
                troubleshooter_name: row.get(2)?,
                started_at: row.get(3)?,
                finished_at: row.get(4)?,
                duration_ms: row.get::<_, i64>(5)? as u64,
                cancelled: row.get::<_, i64>(6)? != 0,
                problem_count: row.get::<_, i64>(7)? as usize,
                highest_severity: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn save_repair(&self, record: &RepairAuditRecord) -> Result<()> {
        let json = serde_json::to_string(record)?;
        self.connection.execute(
            "INSERT OR REPLACE INTO repairs
             (id, action_id, action_title, requested_at, finished_at, state,
              approved_by_user, elevated, record_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.id.to_string(),
                record.action_id,
                record.action_title,
                record.requested_at.to_rfc3339(),
                record.finished_at.map(|time| time.to_rfc3339()),
                format!("{:?}", record.state),
                record.approved_by_user as i64,
                record.elevated as i64,
                json,
            ],
        )?;
        Ok(())
    }

    pub fn get_repair(&self, id: Uuid) -> Result<RepairAuditRecord> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT record_json FROM repairs WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let json = json.ok_or(HistoryError::NotFound(id))?;
        Ok(serde_json::from_str(&json)?)
    }

    pub fn list_repairs(&self, limit: usize) -> Result<Vec<RepairSummary>> {
        let mut statement = self.connection.prepare(
            "SELECT id, action_id, action_title, requested_at, finished_at, state, approved_by_user
             FROM repairs ORDER BY requested_at DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![limit as i64], |row| {
            let id: String = row.get(0)?;
            Ok(RepairSummary {
                id: Uuid::parse_str(&id).unwrap_or_default(),
                action_id: row.get(1)?,
                action_title: row.get(2)?,
                requested_at: row.get(3)?,
                finished_at: row.get(4)?,
                state: row.get(5)?,
                approved_by_user: row.get::<_, i64>(6)? != 0,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Delete reports and repairs older than `days`. Returns the number of
    /// deleted rows.
    pub fn prune_older_than(&self, days: u32) -> Result<usize> {
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(days as i64)).to_rfc3339();
        let reports = self.connection.execute(
            "DELETE FROM diagnostic_reports WHERE finished_at < ?1",
            params![cutoff],
        )?;
        let repairs = self.connection.execute(
            "DELETE FROM repairs WHERE requested_at < ?1",
            params![cutoff],
        )?;
        Ok(reports + repairs)
    }

    /// Count of stored reports and repairs.
    pub fn counts(&self) -> Result<(usize, usize)> {
        let reports: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM diagnostic_reports", [], |row| {
                    row.get(0)
                })?;
        let repairs: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM repairs", [], |row| row.get(0))?;
        Ok((reports as usize, repairs as usize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tx_core::{
        CheckResult, CheckStatus, Confidence, DiagnosticReport, Finding, Severity, Subsystem,
    };

    fn sample_report() -> DiagnosticReport {
        let now = chrono::Utc::now();
        DiagnosticReport {
            id: Uuid::new_v4(),
            troubleshooter_id: "network".to_string(),
            troubleshooter_name: "Network".to_string(),
            started_at: now,
            finished_at: now,
            duration_ms: 12,
            checks: vec![CheckResult {
                id: "gateway".to_string(),
                title: "Gateway".to_string(),
                status: CheckStatus::Failed,
                detail: "unreachable".to_string(),
                duration_ms: 3,
                evidence_ids: Vec::new(),
            }],
            findings: vec![Finding {
                id: Uuid::new_v4(),
                code: "NET-GATEWAY-UNREACHABLE".to_string(),
                troubleshooter: "network".to_string(),
                subsystem: Subsystem::Network,
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                title: "Gateway unreachable".to_string(),
                description: "ping failed".to_string(),
                detection_method: "ICMP".to_string(),
                possible_cause: None,
                recommended_actions: Vec::new(),
                requires_admin: false,
                evidence_ids: Vec::new(),
                dependencies: Vec::new(),
                is_root_cause: true,
                symptom_of: None,
                correlated_symptom_ids: Vec::new(),
            }],
            evidence: Vec::new(),
            root_causes: Vec::new(),
            cancelled: false,
            notes: Vec::new(),
            collection_errors: Vec::new(),
        }
    }

    #[test]
    fn round_trips_reports() {
        let store = HistoryStore::open_in_memory().unwrap();
        let report = sample_report();
        store.save_report(&report).unwrap();
        let loaded = store.get_report(report.id).unwrap();
        assert_eq!(loaded.troubleshooter_id, "network");
        assert_eq!(loaded.findings.len(), 1);
        let list = store.list_reports(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].problem_count, 1);
        assert_eq!(list[0].highest_severity.as_deref(), Some("High"));
    }

    #[test]
    fn missing_report_is_not_found() {
        let store = HistoryStore::open_in_memory().unwrap();
        assert!(matches!(
            store.get_report(Uuid::new_v4()),
            Err(HistoryError::NotFound(_))
        ));
    }
}
