//! Shared fixtures for collector tests: a `Ctx` whose AWS clients are wired
//! to no network, so each test mounts only the responses it needs.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_cloudwatch::config::Config as CloudWatchConfig;
use aws_sdk_cloudwatchlogs::config::Config as LogsConfig;
use chrono::{TimeZone, Utc};
use tokio::sync::Semaphore;

use crate::access_logs::AccessLogReader;
use crate::cli::AccessLogLines;
use crate::model::{Ctx, Issues, Window};

pub fn sdk_config() -> SdkConfig {
    SdkConfig::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("eu-central-1"))
        .build()
}

pub fn ctx() -> Ctx {
    let config = sdk_config();
    let us_east_1 = config.to_builder().region(Region::new("us-east-1")).build();
    Ctx {
        window: Window {
            start: Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 11, 2, 0, 0, 0).unwrap(),
        },
        cw: aws_sdk_cloudwatch::Client::from_conf(
            CloudWatchConfig::builder().with_test_defaults().build(),
        ),
        logs: aws_sdk_cloudwatchlogs::Client::from_conf(
            LogsConfig::builder().with_test_defaults().build(),
        ),
        cw_us_east_1: aws_sdk_cloudwatch::Client::from_conf(
            CloudWatchConfig::builder().with_test_defaults().build(),
        ),
        logs_us_east_1: aws_sdk_cloudwatchlogs::Client::from_conf(
            LogsConfig::builder().with_test_defaults().build(),
        ),
        access_logs: AccessLogReader::new(&config, &us_east_1),
        root: scratch_root(),
        metric_period: 300,
        max_log_events: 5000,
        log_filter_pattern: None,
        max_log_file_bytes: 1_048_576,
        max_access_log_bytes: 1_048_576,
        access_log_lines: AccessLogLines::All,
        max_access_log_lines: 5000,
        concurrency: 4,
        resource_permits: Semaphore::new(4),
        filter: Vec::new(),
        metrics: true,
        logs_enabled: true,
        events: true,
        issues: Issues::default(),
    }
}

/// A unique, empty output directory for one test.
fn scratch_root() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("awstate-test-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

pub fn scope_messages(ctx: &Ctx) -> Vec<String> {
    ctx.issues
        .snapshot()
        .into_iter()
        .map(|issue| format!("{}: {}", issue.scope, issue.error))
        .collect()
}
