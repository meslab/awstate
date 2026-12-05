//! `awstate` snapshots the recent state of RDS, `ElastiCache`, EC2 Auto
//! Scaling, ECS, Application Load Balancer, and `CloudFront` resources
//! (inventory, `CloudWatch` metrics, logs, and service events) into a
//! directory designed to be handed to an AI model for analysis.

mod access_logs;
mod alb;
mod asg;
pub mod cli;
mod cloudfront;
mod cloudtrail;
mod collect;
mod correlate;
mod ecr;
mod ecs;
mod elasticache;
mod findings;
mod logs;
mod metrics;
mod model;
mod pglog;
pub mod profiles;
mod rds;
mod report;
pub mod show;
mod waf;

use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use std::time::Duration;

use aws_config::retry::RetryConfig;
use aws_config::timeout::TimeoutConfig;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_credential_types::provider::ProvideCredentials;
use chrono::Utc;

use access_logs::AccessLogReader;
use cli::{Args, DataKind, Service, Severity};
use model::{Ctx, Issues, ServiceReport, Window};
pub use report::RunReport;

/// Where global services (`CloudFront`) publish metrics, log deliveries,
/// and `CloudTrail` events.
const GLOBAL_SERVICES_REGION: &str = "us-east-1";

/// Attached to the error when AWS credentials cannot be loaded, so the
/// binary can exit with its own status and a caller knows to log in and
/// retry rather than treat the run as failed.
#[derive(Debug)]
pub struct CredentialsUnavailable {
    pub profile: Option<String>,
}

impl std::fmt::Display for CredentialsUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.profile {
            Some(profile) => write!(
                f,
                "could not load AWS credentials for profile {profile}; if it uses SSO, run `aws sso login --profile {profile}`"
            ),
            None => write!(
                f,
                "could not load AWS credentials; pass --profile or set AWS_PROFILE, and for SSO run `aws sso login` first"
            ),
        }
    }
}

/// What a finished run produced.
pub struct Snapshot {
    /// Severity of the most severe finding, if any.
    pub worst: Option<Severity>,
    /// What to print to stdout.
    pub report: RunReport,
}

/// Runs a full collection and returns where it was written.
///
/// # Errors
///
/// Fails on invalid arguments, a missing AWS region, or when the output
/// directory cannot be written. Per-resource AWS failures are not fatal;
/// they are recorded in the snapshot's "Collection issues".
pub async fn run(args: Args) -> Result<Snapshot> {
    let window = resolve_window(&args)?;
    let metric_period = resolve_metric_period(&args, window)?;

    let (config, region) = load_aws_config(&args).await?;

    let root = args.output.clone().unwrap_or_else(|| {
        PathBuf::from(format!("awstate-{}", Utc::now().format("%Y%m%dT%H%M%SZ")))
    });
    tokio::fs::create_dir_all(&root)
        .await
        .with_context(|| format!("creating output directory {}", root.display()))?;

    let us_east_1 = config
        .to_builder()
        .region(Region::new(GLOBAL_SERVICES_REGION))
        .build();
    let ctx = Ctx {
        window,
        cw: aws_sdk_cloudwatch::Client::new(&config),
        logs: aws_sdk_cloudwatchlogs::Client::new(&config),
        cw_us_east_1: aws_sdk_cloudwatch::Client::new(&us_east_1),
        logs_us_east_1: aws_sdk_cloudwatchlogs::Client::new(&us_east_1),
        access_logs: AccessLogReader::new(&config, &us_east_1),
        root,
        metric_period,
        max_log_events: args.max_log_events,
        log_filter_pattern: args.log_filter_pattern.clone(),
        max_log_file_bytes: args.max_log_file_bytes,
        max_access_log_bytes: args.max_access_log_bytes,
        access_log_lines: args.access_log_lines,
        concurrency: usize::from(args.concurrency),
        filter: args.filter.clone(),
        metrics: !args.skip.contains(&DataKind::Metrics),
        logs_enabled: !args.skip.contains(&DataKind::Logs),
        events: !args.skip.contains(&DataKind::Events),
        issues: Issues::default(),
    };

    let services = collect_services(&ctx, &args, &config, &us_east_1, &region).await;

    let findings = findings::evaluate(&services, &ctx.issues.snapshot());
    report::write(&ctx, &region, &services, &findings).await?;

    let report = report::RunReport::new(&ctx, &region, &services, &findings);
    Ok(Snapshot {
        worst: findings.first().map(|f| f.severity),
        report,
    })
}

/// Collects every requested service concurrently, in a fixed order.
async fn collect_services(
    ctx: &Ctx,
    args: &Args,
    config: &SdkConfig,
    us_east_1: &SdkConfig,
    region: &str,
) -> Vec<(&'static str, ServiceReport)> {
    let want_rds = args.services.contains(&Service::Rds);
    let want_elasticache = args.services.contains(&Service::Elasticache);
    let rds_client = aws_sdk_rds::Client::new(config);
    let elasticache_client = aws_sdk_elasticache::Client::new(config);

    let want_asg = args.services.contains(&Service::Asg);
    let want_ecs = args.services.contains(&Service::Ecs);
    let asg_client = aws_sdk_autoscaling::Client::new(config);
    let ecs_client = aws_sdk_ecs::Client::new(config);
    let registry_client = aws_sdk_ecr::Client::new(config);

    let want_alb = args.services.contains(&Service::Alb);
    let want_cloudfront = args.services.contains(&Service::Cloudfront);
    let want_waf = args.services.contains(&Service::Waf);
    let waf_client = aws_sdk_wafv2::Client::new(us_east_1);
    let alb_client = aws_sdk_elasticloadbalancingv2::Client::new(config);
    let cloudfront_client = aws_sdk_cloudfront::Client::new(us_east_1);
    let trail_client = aws_sdk_cloudtrail::Client::new(config);
    let trail_us_east_1_client = aws_sdk_cloudtrail::Client::new(us_east_1);

    let (
        rds_report,
        elasticache_report,
        asg_report,
        ecs_report,
        alb_report,
        cloudfront_report,
        waf_report,
    ) = tokio::join!(
        async {
            if want_rds {
                Some(rds::collect(ctx, &rds_client).await)
            } else {
                None
            }
        },
        async {
            if want_elasticache {
                Some(elasticache::collect(ctx, &elasticache_client).await)
            } else {
                None
            }
        },
        async {
            if want_asg {
                Some(asg::collect(ctx, &asg_client).await)
            } else {
                None
            }
        },
        async {
            if want_ecs {
                let images = ecr::ImageChecker::new(registry_client, region);
                Some(ecs::collect(ctx, &ecs_client, &images).await)
            } else {
                None
            }
        },
        async {
            if want_alb {
                Some(alb::collect(ctx, &alb_client, &trail_client).await)
            } else {
                None
            }
        },
        async {
            if want_cloudfront {
                Some(cloudfront::collect(ctx, &cloudfront_client, &trail_us_east_1_client).await)
            } else {
                None
            }
        },
        async {
            if want_waf {
                Some(waf::collect(ctx, &waf_client).await)
            } else {
                None
            }
        }
    );

    [
        ("rds", rds_report),
        ("elasticache", elasticache_report),
        ("asg", asg_report),
        ("ecs", ecs_report),
        ("alb", alb_report),
        ("cloudfront", cloudfront_report),
        ("waf", waf_report),
    ]
    .into_iter()
    .filter_map(|(name, report)| Some((name, report?)))
    .collect()
}

/// Loads AWS configuration and verifies that a region and working
/// credentials are available.
async fn load_aws_config(args: &Args) -> Result<(SdkConfig, String)> {
    if let Some(profile) = &args.profile {
        ensure!(
            profiles::is_configured(profile)?,
            "AWS profile {profile} is not configured in the shared config or credentials file; \
             run `awstate profiles` to list them"
        );
    }
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(region) = &args.region {
        loader = loader.region(Region::new(region.clone()));
    }
    if let Some(profile) = &args.profile {
        loader = loader.profile_name(profile);
    }
    // Collection fans out many CloudWatch calls at once; the default three
    // attempts are not enough to ride out throttling.
    let config = loader
        .retry_config(RetryConfig::adaptive().with_max_attempts(10))
        .timeout_config(request_timeouts())
        .load()
        .await;
    let Some(region) = config.region().map(ToString::to_string) else {
        bail!("no AWS region configured; pass --region or set AWS_REGION");
    };

    // Fail fast on unusable credentials (an expired SSO session, say);
    // otherwise every call would fail and yield an empty snapshot.
    let unavailable = || CredentialsUnavailable {
        profile: args
            .profile
            .clone()
            .or_else(|| std::env::var("AWS_PROFILE").ok().filter(|p| !p.is_empty())),
    };
    let Some(credentials) = config.credentials_provider() else {
        return Err(anyhow::Error::msg("no credentials provider").context(unavailable()));
    };
    credentials
        .provide_credentials()
        .await
        .map_err(|err| anyhow::Error::new(err).context(unavailable()))?;
    Ok((config, region))
}

/// The SDK default is no timeout, so one stalled connection would hang the
/// whole run. S3 object bodies are streamed after `send` returns, so these
/// do not bound that read.
fn request_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .operation_attempt_timeout(Duration::from_secs(120))
        .operation_timeout(Duration::from_secs(300))
        .build()
}

fn resolve_window(args: &Args) -> Result<Window> {
    let end = args.end.unwrap_or_else(Utc::now);
    let start = if let Some(start) = args.start {
        start
    } else {
        let span = chrono::Duration::from_std(args.last).context("--last is too large")?;
        end.checked_sub_signed(span)
            .context("--last is too large")?
    };
    ensure!(
        start < end,
        "window start ({start}) must be before its end ({end})"
    );
    Ok(Window { start, end })
}

fn resolve_metric_period(args: &Args, window: Window) -> Result<i32> {
    let period = args.metric_period.unwrap_or_else(|| {
        if window.end - window.start <= chrono::Duration::hours(48) {
            300
        } else {
            3600
        }
    });
    ensure!(
        period % 60 == 0,
        "--metric-period must be a multiple of 60 seconds, got {period}"
    );
    Ok(period)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    fn args(extra: &[&str]) -> Args {
        Args::try_parse_from(std::iter::once("awstate").chain(extra.iter().copied())).unwrap()
    }

    #[test]
    fn default_window_is_last_24_hours() {
        let w = resolve_window(&args(&["--end", "2026-11-16T00:00:00Z"])).unwrap();
        assert_eq!(w.end - w.start, chrono::Duration::hours(24));
    }

    #[test]
    fn explicit_start_overrides_last() {
        let w = resolve_window(&args(&[
            "--start",
            "2026-11-10T00:00:00Z",
            "--end",
            "2026-11-12T12:00:00Z",
        ]))
        .unwrap();
        assert_eq!(w.end - w.start, chrono::Duration::hours(60));
    }

    #[test]
    fn rejects_inverted_window() {
        let err = resolve_window(&args(&[
            "--start",
            "2026-11-12T00:00:00Z",
            "--end",
            "2026-11-10T00:00:00Z",
        ]));
        assert!(err.is_err());
    }

    #[test]
    fn start_conflicts_with_last() {
        let parsed =
            Args::try_parse_from(["awstate", "--last", "2h", "--start", "2026-11-10T00:00:00Z"]);
        assert!(parsed.is_err());
    }

    #[test]
    fn metric_period_scales_with_window_and_must_align_to_minutes() {
        let a = args(&["--last", "7d"]);
        assert_eq!(
            resolve_metric_period(&a, resolve_window(&a).unwrap()).unwrap(),
            3600
        );
        let a = args(&[]);
        assert_eq!(
            resolve_metric_period(&a, resolve_window(&a).unwrap()).unwrap(),
            300
        );
        let a = args(&["--metric-period", "90"]);
        assert!(resolve_metric_period(&a, resolve_window(&a).unwrap()).is_err());
    }

    #[test]
    fn waf_is_collected_by_default_and_can_be_selected() {
        assert!(args(&[]).services.contains(&Service::Waf));
        assert_eq!(args(&["--services", "waf"]).services, [Service::Waf]);
    }

    #[test]
    fn show_is_a_subcommand_that_takes_a_snapshot_directory() {
        let a = args(&[
            "show",
            "metrics",
            "snap",
            "--service",
            "rds",
            "--sort",
            "p95",
        ]);
        let Some(cli::Command::Show(show)) = a.command else {
            panic!("expected the show command");
        };
        assert_eq!(show.what, cli::ShowKind::Metrics);
        assert_eq!(show.snapshot, std::path::PathBuf::from("snap"));
        assert_eq!(show.service.as_deref(), Some("rds"));
        assert_eq!(show.sort, show::SortKey::P95);
        assert!(args(&[]).command.is_none());
        assert!(
            Args::try_parse_from(["awstate", "--last", "2h", "show", "events", "snap"]).is_err()
        );
    }

    #[test]
    fn profiles_is_a_subcommand_with_prefix_or_check() {
        let Some(cli::Command::Profiles(p)) =
            args(&["profiles", "--prefix", "awstate-collector-"]).command
        else {
            panic!("expected the profiles command");
        };
        assert_eq!(p.prefix.as_deref(), Some("awstate-collector-"));
        assert!(p.check.is_none());
        assert!(
            Args::try_parse_from(["awstate", "profiles", "--prefix", "a", "--check", "b"]).is_err()
        );
    }

    #[test]
    fn credential_failures_are_recognisable_through_context() {
        let err = anyhow::Error::msg("token expired").context(CredentialsUnavailable {
            profile: Some("prod".to_owned()),
        });
        assert!(err.downcast_ref::<CredentialsUnavailable>().is_some());
        assert!(err.to_string().contains("aws sso login --profile prod"));
    }

    #[test]
    fn services_and_skips_parse_as_comma_lists() {
        let a = args(&["--services", "rds", "--skip", "logs,events"]);
        assert_eq!(a.services, [Service::Rds]);
        assert_eq!(a.skip, [DataKind::Logs, DataKind::Events]);
    }
}
