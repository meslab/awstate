//! Command-line interface.

// Doc comments here are rendered verbatim as `--help` text, so they carry
// no markdown backticks.
#![allow(clippy::doc_markdown)]

use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use clap::{Parser, ValueEnum};

use crate::show::SortKey;

/// Pull RDS, ElastiCache, EC2 Auto Scaling, ECS, Application Load Balancer, CloudFront, and
/// WAF metrics, logs, and events for a time window into a directory laid out for AI analysis.
#[derive(Debug, Parser)]
#[command(version, about, args_conflicts_with_subcommands = true)]
pub struct Args {
    /// Inspect an existing snapshot instead of collecting a new one.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Length of the window ending now (or at --end), e.g. 24h, 90m, 7d.
    #[arg(long, default_value = "24h", value_parser = humantime::parse_duration, conflicts_with = "start")]
    pub last: Duration,

    /// Explicit window start (RFC 3339, e.g. 2026-11-15T00:00:00Z).
    #[arg(long)]
    pub start: Option<DateTime<Utc>>,

    /// Window end (RFC 3339). Defaults to now.
    #[arg(long)]
    pub end: Option<DateTime<Utc>>,

    /// AWS region. Defaults to the region from the environment/profile.
    #[arg(long)]
    pub region: Option<String>,

    /// AWS shared-config profile name.
    #[arg(long)]
    pub profile: Option<String>,

    /// Services to collect.
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Service::Rds, Service::Elasticache, Service::Asg, Service::Ecs, Service::Alb, Service::Cloudfront, Service::Waf])]
    pub services: Vec<Service>,

    /// Data kinds to skip.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub skip: Vec<DataKind>,

    /// Only collect resources whose identifier contains one of these
    /// substrings (repeatable or comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub filter: Vec<String>,

    /// Output directory. Defaults to ./awstate-<UTC timestamp>.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// CloudWatch metric period in seconds. Defaults to 300 for windows up
    /// to 48h, 3600 beyond that.
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    pub metric_period: Option<i32>,

    /// Maximum events to pull per CloudWatch log group (earliest first).
    #[arg(long, default_value_t = 5000)]
    pub max_log_events: usize,

    /// Maximum lines to keep per S3 access log set (newest files first).
    #[arg(long, default_value_t = 5000)]
    pub max_access_log_lines: usize,

    /// CloudWatch Logs filter pattern applied to every log group,
    /// e.g. ?ERROR ?FATAL ?deadlock.
    #[arg(long)]
    pub log_filter_pattern: Option<String>,

    /// Byte budget per DB instance for log files downloaded through the RDS
    /// API (used when an instance does not export logs to CloudWatch).
    /// 0 disables these downloads.
    #[arg(long, default_value_t = 1_048_576)]
    pub max_log_file_bytes: usize,

    /// Compressed-byte budget per load balancer or distribution for access
    /// log files downloaded from S3, newest first. 0 disables these downloads.
    #[arg(long, default_value_t = 64 * 1_048_576)]
    pub max_access_log_bytes: u64,

    /// Which S3 access log lines to keep.
    #[arg(long, value_enum, default_value_t = AccessLogLines::Errors)]
    pub access_log_lines: AccessLogLines,

    /// Number of resources collected concurrently.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..))]
    pub concurrency: u16,

    /// Exit with status 2 when a finding at or above this severity is
    /// raised, for alerting from scheduled runs.
    #[arg(long, value_enum)]
    pub fail_on: Option<Severity>,

    /// Format of the run report printed to stdout: where the snapshot is,
    /// what to read first, findings that need attention, and collection
    /// issues. The snapshot directory is the same either way.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Verbose progress logging (repeat for more).
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

/// An AWS service this tool knows how to collect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Service {
    /// Amazon RDS / Aurora.
    Rds,
    /// Amazon ElastiCache.
    Elasticache,
    /// EC2 Auto Scaling groups.
    Asg,
    /// Amazon ECS clusters and services.
    Ecs,
    /// Application Load Balancers.
    Alb,
    /// Amazon CloudFront distributions.
    Cloudfront,
    /// AWS WAF web ACLs in CloudFront scope.
    Waf,
}

/// Commands other than collecting a snapshot.
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Print a compact view of a snapshot: findings, metrics, events,
    /// PostgreSQL log analysis, or WAF rules and samples.
    Show(ShowArgs),
    /// List the AWS profiles in the shared config and credentials files,
    /// in the order the interactive menu uses.
    Profiles(ProfilesArgs),
}

/// Arguments of the profiles command.
#[derive(Debug, clap::Args)]
pub struct ProfilesArgs {
    /// Only profiles whose name starts with this, e.g. awstate-collector-.
    #[arg(long)]
    pub prefix: Option<String>,

    /// Print nothing; exit 0 when this profile is configured, 1 otherwise.
    #[arg(long, conflicts_with = "prefix")]
    pub check: Option<String>,
}

/// Arguments of the show command.
#[derive(Debug, clap::Args)]
pub struct ShowArgs {
    /// What to print.
    #[arg(value_enum)]
    pub what: ShowKind,

    /// Snapshot directory, as printed by a collection run.
    pub snapshot: PathBuf,

    /// Only this service (rds, elasticache, asg, ecs, alb, cloudfront, waf).
    #[arg(long)]
    pub service: Option<String>,

    /// Order of the metrics of each resource.
    #[arg(long, value_enum, default_value_t = SortKey::Max)]
    pub sort: SortKey,

    /// With events: also list the distinct messages with counts.
    #[arg(long)]
    pub messages: bool,
}

/// A view of a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShowKind {
    /// Window, findings most severe first, collection issues, and the
    /// line number of every summary.md heading.
    Findings,
    /// One line per metric with avg, max, p95, and when the max occurred.
    Metrics,
    /// Events grouped by source with counts and time ranges.
    Events,
    /// RDS PostgreSQL log analysis: busiest hour, connection reset bursts,
    /// top and rare messages.
    Pglog,
    /// WAF web ACLs: rules with blocked/allowed/counted totals, and the
    /// heaviest sampled IPs, countries, user agents, hosts, and requests.
    Waf,
}

/// Which lines of S3 access logs to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AccessLogLines {
    /// Requests answered with 4xx/5xx, or not answered.
    Errors,
    /// Every request.
    All,
}

/// Format of the run report printed to stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Aligned plain text.
    Text,
    /// One JSON object, for scripts and AI agents.
    Json,
}

/// A kind of data collected per resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DataKind {
    /// CloudWatch metrics.
    Metrics,
    /// CloudWatch Logs, RDS log files, and S3 access logs.
    Logs,
    /// Service events, and configuration changes from CloudTrail.
    Events,
}

/// How urgent a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing; not a problem by itself.
    Info,
    /// Likely a problem, or one in the making.
    Warning,
    /// Something is broken now.
    Critical,
}
