use chrono::{DateTime, Utc};
use croner::parser::{CronParser, Seconds};

use crate::types::{JobSchedule, ScheduledJob};
use crate::{CoreError, Result};

pub const DEFAULT_ONE_SHOT_GRACE_SECS: u64 = 3_600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryDisposition {
    FireCatchUp,
    DropExpired { overdue_secs: i64, grace_secs: u64 },
    AdvanceCron { next_run_at: DateTime<Utc> },
}

pub fn parse_cron_next(expr: &str, after: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let parser = CronParser::builder().seconds(Seconds::Disallowed).build();
    let cron = parser.parse(expr.trim()).map_err(|e| {
        CoreError::InvalidSchedule(format!("invalid 5-field cron expression '{expr}': {e}"))
    })?;
    cron.find_next_occurrence(&after, false)
        .map_err(|e| CoreError::InvalidSchedule(format!("no next occurrence for '{expr}': {e}")))
}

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
    fn cron_rejects_per_second_and_advances_to_future() {
        let now = Utc::now();
        assert!(parse_cron_next("* * * * * *", now).is_err());

        let overdue_cron = job_with(
            JobSchedule::Cron {
                expr: "*/5 * * * *".into(),
            },
            now - Duration::hours(6),
        );
        match classify_missed_job(&overdue_cron, now).unwrap() {
            RecoveryDisposition::AdvanceCron { next_run_at } => {
                assert!(next_run_at > now);
            }
            other => panic!("expected AdvanceCron, got {other:?}"),
        }
    }
}
