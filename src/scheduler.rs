use chrono::{DateTime, Duration, Offset, Utc};
use chrono_tz::Tz;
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

pub fn resolve_timezone(timezone: &str) -> Tz {
    match timezone.parse::<Tz>() {
        Ok(tz) => tz,
        Err(_) => {
            tracing::warn!(
                timezone = %timezone,
                "invalid timezone string in storage; falling back to UTC"
            );
            Tz::UTC
        }
    }
}

pub fn utc_offset_minutes_at(tz: Tz, at: DateTime<Utc>) -> i32 {
    at.with_timezone(&tz).offset().fix().local_minus_utc() / 60
}

pub fn format_utc_offset(offset_minutes: i32) -> String {
    let sign = if offset_minutes >= 0 { '+' } else { '-' };
    let abs = offset_minutes.abs();
    let hours = abs / 60;
    let mins = abs % 60;
    format!("UTC{sign}{hours:02}:{mins:02}")
}

pub fn parse_cron_next(expr: &str, after: DateTime<Utc>) -> Result<DateTime<Utc>> {
    parse_cron_next_in_tz(expr, after, Tz::UTC)
}

pub fn parse_cron_next_in_tz(expr: &str, after: DateTime<Utc>, tz: Tz) -> Result<DateTime<Utc>> {
    let parser = CronParser::builder().seconds(Seconds::Disallowed).build();
    let cron = parser.parse(expr.trim()).map_err(|e| {
        CoreError::InvalidSchedule(format!("invalid 5-field cron expression '{expr}': {e}"))
    })?;
    let after_local = after.with_timezone(&tz);
    let next_local = cron
        .find_next_occurrence(&after_local, false)
        .map_err(|e| CoreError::InvalidSchedule(format!("no next occurrence for '{expr}': {e}")))?;
    let next_utc = next_local.with_timezone(&Utc);
    if next_utc <= after {
        let bumped = (after + Duration::seconds(1)).with_timezone(&tz);
        let retry_local = cron.find_next_occurrence(&bumped, true).map_err(|e| {
            CoreError::InvalidSchedule(format!("no next occurrence for '{expr}': {e}"))
        })?;
        return Ok(retry_local.with_timezone(&Utc));
    }
    Ok(next_utc)
}

pub fn classify_missed_job(job: &ScheduledJob, now: DateTime<Utc>) -> Result<RecoveryDisposition> {
    classify_missed_job_in_tz(job, now, Tz::UTC)
}

pub fn classify_missed_job_in_tz(
    job: &ScheduledJob,
    now: DateTime<Utc>,
    tz: Tz,
) -> Result<RecoveryDisposition> {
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
            let next_run_at = parse_cron_next_in_tz(expr, now, tz)?;
            Ok(RecoveryDisposition::AdvanceCron { next_run_at })
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone};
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

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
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

    #[test]
    fn cron_evaluates_in_non_utc_timezones() {
        let jakarta: Tz = "Asia/Jakarta".parse().unwrap();
        // 2026-07-15 00:30 UTC == 2026-07-15 07:30 Asia/Jakarta (UTC+7)
        let after = utc(2026, 7, 15, 0, 30, 0);
        // 08:00 Asia/Jakarta == 01:00 UTC
        let next = parse_cron_next_in_tz("0 8 * * *", after, jakarta).unwrap();
        assert_eq!(next, utc(2026, 7, 15, 1, 0, 0));

        // 07:00 Asia/Jakarta already passed -> next day 07:00 Asia/Jakarta == 2026-07-16 00:00 UTC
        let next_tomorrow = parse_cron_next_in_tz("0 7 * * *", after, jakarta).unwrap();
        assert_eq!(next_tomorrow, utc(2026, 7, 16, 0, 0, 0));

        let ny: Tz = "America/New_York".parse().unwrap();
        // 2026-07-15 12:00 UTC == 2026-07-15 08:00 EDT (UTC-4)
        let summer_ny = utc(2026, 7, 15, 12, 0, 0);
        // 09:00 EDT == 13:00 UTC
        assert_eq!(
            parse_cron_next_in_tz("0 9 * * *", summer_ny, ny).unwrap(),
            utc(2026, 7, 15, 13, 0, 0)
        );

        // 2026-01-15 12:00 UTC == 2026-01-15 07:00 EST (UTC-5)
        let winter_ny = utc(2026, 1, 15, 12, 0, 0);
        // 09:00 EST == 14:00 UTC
        assert_eq!(
            parse_cron_next_in_tz("0 9 * * *", winter_ny, ny).unwrap(),
            utc(2026, 1, 15, 14, 0, 0)
        );
    }

    #[test]
    fn cron_handles_dst_spring_forward_gap_cleanly() {
        let ny: Tz = "America/New_York".parse().unwrap();
        // 2026-03-08: clocks in America/New_York jump from 01:59:59 EST (-05:00) to 03:00:00 EDT (-04:00) at 07:00 UTC.
        // 02:30 local does not exist on 2026-03-08.
        let before_gap = utc(2026, 3, 8, 6, 0, 0); // 01:00 EST
        let first = parse_cron_next_in_tz("30 2 * * *", before_gap, ny).unwrap();
        // Croner shifts fixed-time jobs in a spring-forward gap to the first valid instant after the gap (03:00 EDT == 07:00 UTC).
        assert_eq!(first, utc(2026, 3, 8, 7, 0, 0));
        assert!(first > before_gap);

        // After firing at 03:00 EDT, the next occurrence must advance cleanly to 2026-03-09 02:30 EDT (06:30 UTC).
        let second = parse_cron_next_in_tz("30 2 * * *", first, ny).unwrap();
        assert_eq!(second, utc(2026, 3, 9, 6, 30, 0));
        assert!(second > first);
    }

    #[test]
    fn cron_handles_dst_fall_back_ambiguity_without_double_fire_or_loops() {
        let ny: Tz = "America/New_York".parse().unwrap();
        // 2026-11-01: clocks in America/New_York fall back from 01:59:59 EDT (-04:00) to 01:00:00 EST (-05:00) at 06:00 UTC.
        // 01:30 occurs twice: 05:30 UTC (EDT) and 06:30 UTC (EST).
        let before_overlap = utc(2026, 11, 1, 4, 30, 0); // 00:30 EDT
        let first = parse_cron_next_in_tz("30 1 * * *", before_overlap, ny).unwrap();
        assert_eq!(first, utc(2026, 11, 1, 5, 30, 0)); // 01:30 EDT (first occurrence)

        // After firing at 01:30 EDT, next run must advance to next day 01:30 EST (2026-11-02 06:30 UTC), NOT double-fire at 01:30 EST.
        let after_first = parse_cron_next_in_tz("30 1 * * *", first, ny).unwrap();
        assert_eq!(after_first, utc(2026, 11, 2, 6, 30, 0));

        // Even when queried from inside the second fold before 01:30 EST (06:15 UTC == 01:15 EST),
        // a fixed-time daily job must not fire a second time on the same day.
        let in_second_fold = utc(2026, 11, 1, 6, 15, 0); // 01:15 EST
        let from_second_fold = parse_cron_next_in_tz("30 1 * * *", in_second_fold, ny).unwrap();
        assert_eq!(from_second_fold, utc(2026, 11, 2, 6, 30, 0));

        // Interval cron across fall-back remains strictly monotonic in UTC.
        let mut cursor = utc(2026, 11, 1, 5, 0, 0); // 01:00 EDT
        let mut ticks = Vec::new();
        for _ in 0..4 {
            let next = parse_cron_next_in_tz("*/30 * * * *", cursor, ny).unwrap();
            assert!(next > cursor);
            ticks.push(next);
            cursor = next;
        }
        assert_eq!(
            ticks,
            vec![
                utc(2026, 11, 1, 5, 30, 0), // 01:30 EDT
                utc(2026, 11, 1, 6, 0, 0),  // 01:00 EST
                utc(2026, 11, 1, 6, 30, 0), // 01:30 EST
                utc(2026, 11, 1, 7, 0, 0),  // 02:00 EST
            ]
        );
    }

    #[test]
    fn resolve_timezone_falls_back_to_utc_on_invalid_input() {
        assert_eq!(resolve_timezone("Asia/Jakarta"), chrono_tz::Asia::Jakarta);
        assert_eq!(resolve_timezone("Mars/Olympus"), Tz::UTC);
        assert_eq!(resolve_timezone(""), Tz::UTC);
        assert_eq!(
            utc_offset_minutes_at(chrono_tz::Asia::Jakarta, utc(2026, 7, 15, 0, 0, 0)),
            420
        );
        assert_eq!(
            utc_offset_minutes_at(chrono_tz::America::New_York, utc(2026, 7, 15, 0, 0, 0)),
            -240
        );
        assert_eq!(
            utc_offset_minutes_at(chrono_tz::America::New_York, utc(2026, 1, 15, 0, 0, 0)),
            -300
        );
        assert_eq!(format_utc_offset(420), "UTC+07:00");
        assert_eq!(format_utc_offset(-240), "UTC-04:00");
        assert_eq!(format_utc_offset(0), "UTC+00:00");
    }
}
