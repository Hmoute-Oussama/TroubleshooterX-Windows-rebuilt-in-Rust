//! Passive scheduler for recurring diagnostic runs.
//!
//! The scheduler owns no thread and no timer: the host (UI or service) ticks it
//! with the current time, and it returns the tasks that are due. This keeps it
//! deterministic and testable, and lets the app decide whether it may run in
//! the background.

use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tx_core::{DiagnosticContext, DiagnosticError, DiagnosticReport, Engine};
use uuid::Uuid;

/// How often a task should run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Schedule {
    /// Runs once at the given time, then never again.
    Once { at: DateTime<Utc> },
    /// Every `seconds` from the last run.
    Interval { seconds: u64 },
    /// Every day at `hour:minute` local-to-UTC offset `offset_minutes` from UTC.
    Daily {
        hour: u8,
        minute: u8,
        offset_minutes: i32,
    },
    /// Manually triggered only.
    Manual,
}

impl Schedule {
    /// Next run strictly after `now`, or `None` for manual/expired schedules.
    pub fn next_after(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self {
            Self::Once { at } => (*at > now).then_some(*at),
            Self::Interval { seconds } => {
                let secs = (*seconds).max(30) as i64;
                Some(now + ChronoDuration::seconds(secs))
            }
            Self::Daily {
                hour,
                minute,
                offset_minutes,
            } => {
                let offset = ChronoDuration::minutes(*offset_minutes as i64);
                let local_now = now + offset;
                let mut candidate = Utc.from_utc_datetime(&local_now.date_naive().and_hms_opt(
                    *hour as u32,
                    *minute as u32,
                    0,
                )?) - offset;
                if candidate <= now {
                    candidate += ChronoDuration::days(1);
                }
                Some(candidate)
            }
            Self::Manual => None,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Once { at } => format!("Once at {}", at.to_rfc3339()),
            Self::Interval { seconds } => format!("Every {} s", (*seconds).max(30)),
            Self::Daily {
                hour,
                minute,
                offset_minutes,
            } => format!(
                "Daily at {:02}:{:02} (UTC{:+})",
                hour,
                minute,
                offset_minutes / 60
            ),
            Self::Manual => "Manual".to_string(),
        }
    }
}

/// Result of the last execution of a task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub at: DateTime<Utc>,
    pub reports: usize,
    pub findings: usize,
    pub root_causes: usize,
    pub errors: Vec<String>,
}

/// A recurring diagnostic task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledTask {
    pub id: Uuid,
    pub name: String,
    pub troubleshooter_ids: Vec<String>,
    pub schedule: Schedule,
    pub enabled: bool,
    pub next_run: Option<DateTime<Utc>>,
    pub last_run: Option<DateTime<Utc>>,
    pub last_outcome: Option<TaskOutcome>,
}

impl ScheduledTask {
    pub fn new(
        name: impl Into<String>,
        troubleshooter_ids: Vec<String>,
        schedule: Schedule,
    ) -> Self {
        let now = Utc::now();
        let next_run = schedule.next_after(now);
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            troubleshooter_ids,
            schedule,
            enabled: true,
            next_run,
            last_run: None,
            last_outcome: None,
        }
    }

    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.enabled && self.next_run.map(|next| next <= now).unwrap_or(false)
    }
}

/// Collection of tasks with due-time bookkeeping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scheduler {
    tasks: Vec<ScheduledTask>,
}

impl Scheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, task: ScheduledTask) -> Uuid {
        let id = task.id;
        self.tasks.push(task);
        id
    }

    pub fn remove(&mut self, id: Uuid) -> bool {
        let before = self.tasks.len();
        self.tasks.retain(|task| task.id != id);
        self.tasks.len() != before
    }

    pub fn tasks(&self) -> &[ScheduledTask] {
        &self.tasks
    }

    pub fn task(&self, id: Uuid) -> Option<&ScheduledTask> {
        self.tasks.iter().find(|task| task.id == id)
    }

    pub fn task_mut(&mut self, id: Uuid) -> Option<&mut ScheduledTask> {
        self.tasks.iter_mut().find(|task| task.id == id)
    }

    pub fn set_enabled(&mut self, id: Uuid, enabled: bool) -> bool {
        match self.task_mut(id) {
            Some(task) => {
                task.enabled = enabled;
                if enabled && task.next_run.is_none() {
                    task.next_run = task.schedule.next_after(Utc::now());
                }
                true
            }
            None => false,
        }
    }

    /// Earliest next run across enabled tasks.
    pub fn next_due(&self) -> Option<(Uuid, DateTime<Utc>)> {
        self.tasks
            .iter()
            .filter(|task| task.enabled)
            .filter_map(|task| task.next_run.map(|next| (task.id, next)))
            .min_by_key(|(_, next)| *next)
    }

    /// Tasks that are due at `now`. Their `next_run` is advanced immediately so
    /// a host tick cannot execute the same task twice.
    pub fn take_due(&mut self, now: DateTime<Utc>) -> Vec<ScheduledTask> {
        let mut due = Vec::new();
        for task in &mut self.tasks {
            if task.is_due(now) {
                task.next_run = task.schedule.next_after(now);
                due.push(task.clone());
            }
        }
        due
    }

    /// Record the outcome of a task execution.
    pub fn record_outcome(
        &mut self,
        id: Uuid,
        at: DateTime<Utc>,
        reports: &[DiagnosticReport],
        errors: Vec<String>,
    ) {
        if let Some(task) = self.task_mut(id) {
            task.last_run = Some(at);
            task.last_outcome = Some(TaskOutcome {
                at,
                reports: reports.len(),
                findings: reports.iter().map(|report| report.findings.len()).sum(),
                root_causes: reports.iter().map(|report| report.root_causes.len()).sum(),
                errors,
            });
        }
    }

    /// Trigger a manual run regardless of schedule.
    pub fn trigger_now(&mut self, id: Uuid) -> bool {
        match self.task_mut(id) {
            Some(task) => {
                task.next_run = Some(Utc::now());
                true
            }
            None => false,
        }
    }
}

/// Run every troubleshooter of a task, collecting reports and errors.
pub async fn execute_task(
    engine: &Engine,
    task: &ScheduledTask,
    ctx: &DiagnosticContext,
) -> (Vec<DiagnosticReport>, Vec<String>) {
    let mut reports = Vec::new();
    let mut errors = Vec::new();
    for id in &task.troubleshooter_ids {
        match engine.run(id, ctx).await {
            Ok(report) => reports.push(report),
            Err(DiagnosticError::Cancelled) => {
                errors.push(format!("{id}: cancelled"));
                break;
            }
            Err(err) => errors.push(format!("{id}: {err}")),
        }
    }
    (reports, errors)
}

/// Minimum interval the scheduler enforces for interval schedules.
pub const MIN_INTERVAL: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn interval_task_becomes_due() {
        let mut scheduler = Scheduler::new();
        let task = ScheduledTask::new(
            "net",
            vec!["network".into()],
            Schedule::Interval { seconds: 60 },
        );
        let id = scheduler.add(task);
        let now = Utc::now();
        assert!(scheduler.take_due(now).is_empty());
        let later = now + ChronoDuration::seconds(61);
        let due = scheduler.take_due(later);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);
        // Advanced, so an immediate second tick does not re-run it.
        assert!(scheduler.take_due(later).is_empty());
    }

    #[test]
    fn daily_schedule_rolls_to_tomorrow() {
        let schedule = Schedule::Daily {
            hour: 3,
            minute: 0,
            offset_minutes: 0,
        };
        let now = Utc.with_ymd_and_hms(2026, 5, 1, 4, 0, 0).unwrap();
        let next = schedule.next_after(now).unwrap();
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 5, 2, 3, 0, 0).unwrap());
    }

    #[test]
    fn disabled_task_is_not_due() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(ScheduledTask::new(
            "x",
            vec!["dns".into()],
            Schedule::Interval { seconds: 30 },
        ));
        scheduler.set_enabled(id, false);
        assert!(scheduler
            .take_due(Utc::now() + ChronoDuration::hours(1))
            .is_empty());
    }

    #[test]
    fn manual_schedule_has_no_next_run() {
        let schedule = Schedule::Manual;
        assert!(schedule.next_after(Utc::now()).is_none());
    }
}
