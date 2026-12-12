use std::str::FromStr;

use chrono::{DateTime, Utc};
use croner::Cron;

use crate::types::{JobSchedule, ScheduledJob};
use crate::{CoreError, Result};

/// Default grace window (1 hour) for catching up missed one-shot timers after a restart.
pub const DEFAULT_ONE_SHOT_GRACE_SECS: u64 = 3_600;

/// Outcome of inspecting an overdue job during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryDisposition {
    /// One-shot job is overdue within its grace window and should fire once now.
    FireCatchUp,
    /// One-shot job missed its grace window and should be dropped without firing.
    DropExpired { overdue_secs: i64, grace_secs: u64 },
    /// Cron job must NEVER burst-replay missed ticks; advance to the next future occurrence.
    AdvanceCron { next_run_at: DateTime<Utc> },
}

/// Validate a cron expression and compute the strictly next UTC tick after `after`.
pub fn parse_cron_next(expr: &str, after: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let cron = Cron::from_str(expr.trim()).map_err(|e| {
        CoreError::InvalidSchedule(format!("invalid cron expression '{expr}': {e}"))
    })?;
    cron.find_next_occurrence(&after, false)
        .map_err(|e| CoreError::InvalidSchedule(format!("no next occurrence for '{expr}': {e}")))
}

/// Determine type-aware recovery behavior for an overdue persisted job on engine startup.
pub fn classify_missed_job(job: &ScheduledJob, now: DateTime<Utc>) -> Result<RecoveryDisposition> {
    match &job.schedule {
        JobSchedule::OneShot {
            run_at,
            max_delay_secs,
        } => {
            let grace = max_delay_secs.unwrap_or(DEFAULT_ONE_SHOT_GRACE_SECS);
            let overdue_secs = (now - *run_at).num_seconds().max(0);
            if overdue_secs <= i64::try_from(grace).unwrap_or(i64::MAX) {
                Ok(RecoveryDisposition::FireCatchUp)
            } else {
                Ok(RecoveryDisposition::DropExpired {
                    overdue_secs,
                    grace_secs: grace,
                })
            }
        }
        JobSchedule::Cron { expr } => {
            let next_run_at = parse_cron_next(expr, now)?;
            Ok(RecoveryDisposition::AdvanceCron { next_run_at })
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use serde_json::json;

    use super::*;

    fn job_with(schedule: JobSchedule, next_run_at: DateTime<Utc>) -> ScheduledJob {
        ScheduledJob {
            job_id: "j1".into(),
            room_id: "r1".into(),
            plugin_id: "p1".into(),
            name: "tick".into(),
            payload: json!({}),
            schedule,
            next_run_at,
            paused: false,
        }
    }

    #[test]
    fn oneshot_within_grace_catches_up_and_past_grace_drops() {
        let now = Utc::now();

        // 10 minutes late with default 1h grace -> catch up
        let recent = job_with(
            JobSchedule::OneShot {
                run_at: now - Duration::minutes(10),
                max_delay_secs: None,
            },
            now - Duration::minutes(10),
        );
        assert_eq!(
            classify_missed_job(&recent, now).unwrap(),
            RecoveryDisposition::FireCatchUp
        );

        // 2 hours late with default 1h grace -> drop
        let stale = job_with(
            JobSchedule::OneShot {
                run_at: now - Duration::hours(2),
                max_delay_secs: None,
            },
            now - Duration::hours(2),
        );
        assert!(matches!(
            classify_missed_job(&stale, now).unwrap(),
            RecoveryDisposition::DropExpired {
                grace_secs: 3600,
                ..
            }
        ));

        // Custom 60s grace exceeded by 120s -> drop
        let custom = job_with(
            JobSchedule::OneShot {
                run_at: now - Duration::seconds(120),
                max_delay_secs: Some(60),
            },
            now - Duration::seconds(120),
        );
        assert!(matches!(
            classify_missed_job(&custom, now).unwrap(),
            RecoveryDisposition::DropExpired { grace_secs: 60, .. }
        ));
    }

    #[test]
    fn cron_never_burst_replays_and_advances_to_future() {
        let now = Utc::now();
        let overdue_cron = job_with(
            JobSchedule::Cron {
                expr: "*/5 * * * *".into(),
            },
            now - Duration::hours(6),
        );
        match classify_missed_job(&overdue_cron, now).unwrap() {
            RecoveryDisposition::AdvanceCron { next_run_at } => {
                assert!(next_run_at > now, "cron must advance strictly into future");
            }
            other => panic!("expected AdvanceCron, got {other:?}"),
        }
    }
}
