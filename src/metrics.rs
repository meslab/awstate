//! `CloudWatch` metric discovery and retrieval.
//!
//! Rather than hard-coding metric names per engine, every metric that
//! carries the resource's identifying dimension is discovered with
//! `ListMetrics` and then fetched with `GetMetricData`.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use aws_sdk_cloudwatch::types::{DimensionFilter, Metric, MetricDataQuery, MetricStat, ScanBy};
use futures::{StreamExt, stream};

use crate::model::{Ctx, MetricHead, MetricSeries, MetricSource, MetricSummary, iso_aws};

/// Statistics requested per metric, with their query-id suffix and the
/// column they fill.
const STATS: [(&str, &str, usize); 3] = [
    ("Average", "a", 0),
    ("Minimum", "n", 1),
    ("Maximum", "x", 2),
];

/// The statistic requested for summed metrics. It fills the first column,
/// so the summary describes per-period sums.
const SUM_STATS: [(&str, &str, usize); 1] = [("Sum", "s", 0)];

/// `GetMetricData` accepts at most 500 queries per request.
const METRICS_PER_REQUEST: usize = 500 / STATS.len();

/// Requests kept in flight per source. `GetMetricData` is rate-limited per
/// account, so a source must not fan out as wide as `--concurrency`.
const CHUNKS_IN_FLIGHT: usize = 4;

/// Fetches every metric matching `source`. Metrics without datapoints in
/// the window are dropped, and a failed chunk is recorded as an issue
/// without losing the other chunks.
pub async fn collect(ctx: &Ctx, source: &MetricSource) -> Result<Vec<MetricSeries>> {
    let metrics = discover(ctx, source).await?;
    let chunks: Vec<_> = stream::iter(metrics.chunks(METRICS_PER_REQUEST))
        .map(|chunk| fetch(ctx, source, chunk))
        .buffered(CHUNKS_IN_FLIGHT)
        .collect()
        .await;
    let mut out = Vec::with_capacity(metrics.len());
    for chunk in chunks {
        match chunk {
            Ok(series) => out.extend(series),
            Err(err) => ctx.issues.record(
                format!(
                    "{} metric data for {}",
                    source.namespace,
                    dimension_values(source)
                ),
                &err,
            ),
        }
    }
    Ok(out)
}

fn dimension_values(source: &MetricSource) -> String {
    source
        .dimensions
        .iter()
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join("/")
}

fn stats_for(
    source: &MetricSource,
    metric: &Metric,
) -> &'static [(&'static str, &'static str, usize)] {
    if source.is_summed(metric.metric_name().unwrap_or_default()) {
        &SUM_STATS
    } else {
        &STATS
    }
}

async fn discover(ctx: &Ctx, source: &MetricSource) -> Result<Vec<Metric>> {
    let namespace = source.namespace;
    let filters = source
        .dimensions
        .iter()
        .map(|(name, value)| DimensionFilter::builder().name(*name).value(value).build())
        .collect();
    let value = dimension_values(source);
    let mut pages = ctx
        .cw_for(source.us_east_1)
        .list_metrics()
        .namespace(namespace)
        .set_dimensions(Some(filters))
        .into_paginator()
        .send();
    let mut metrics = Vec::new();
    while let Some(page) = pages.next().await {
        let page = page.with_context(|| format!("listing {namespace} metrics for {value}"))?;
        metrics.extend(page.metrics.unwrap_or_default());
    }
    if source.exact {
        metrics.retain(|m| m.dimensions().len() == source.dimensions.len());
    }
    Ok(metrics)
}

/// Per-timestamp `[avg, min, max]`, keyed by epoch seconds.
type Points = BTreeMap<i64, [Option<f64>; 3]>;

async fn fetch(ctx: &Ctx, source: &MetricSource, metrics: &[Metric]) -> Result<Vec<MetricSeries>> {
    let mut queries = Vec::with_capacity(metrics.len() * STATS.len());
    for (idx, metric) in metrics.iter().enumerate() {
        for &(stat, suffix, _) in stats_for(source, metric) {
            let metric_stat = MetricStat::builder()
                .metric(metric.clone())
                .period(ctx.metric_period)
                .stat(stat)
                .build();
            queries.push(
                MetricDataQuery::builder()
                    .id(format!("m{idx}{suffix}"))
                    .metric_stat(metric_stat)
                    .return_data(true)
                    .build(),
            );
        }
    }

    let mut pages = ctx
        .cw_for(source.us_east_1)
        .get_metric_data()
        .start_time(ctx.window.aws_start())
        .end_time(ctx.window.aws_end())
        .scan_by(ScanBy::TimestampAscending)
        .set_metric_data_queries(Some(queries))
        .into_paginator()
        .send();

    let mut points: Vec<Points> = vec![Points::new(); metrics.len()];
    while let Some(page) = pages.next().await {
        let page = page.context("fetching metric data")?;
        for result in page.metric_data_results() {
            let Some((idx, column)) = result.id().and_then(parse_query_id) else {
                continue;
            };
            let Some(series) = points.get_mut(idx) else {
                continue;
            };
            for (ts, value) in result.timestamps().iter().zip(result.values()) {
                series.entry(ts.secs()).or_default()[column] = Some(*value);
            }
        }
    }

    Ok(metrics
        .iter()
        .zip(points)
        .filter_map(|(metric, points)| {
            let statistic = source
                .is_summed(metric.metric_name().unwrap_or_default())
                .then_some("Sum");
            build_series(metric, &points, ctx.metric_period, statistic)
        })
        .collect())
}

/// Splits a query id like `m12x` into the metric index and stat column.
fn parse_query_id(id: &str) -> Option<(usize, usize)> {
    let body = id.strip_prefix('m')?;
    let split = body.len().checked_sub(1)?;
    let (idx, suffix) = body.split_at_checked(split)?;
    let column = STATS
        .iter()
        .chain(&SUM_STATS)
        .find(|(_, s, _)| *s == suffix)?
        .2;
    Some((idx.parse().ok()?, column))
}

fn build_series(
    metric: &Metric,
    points: &Points,
    period: i32,
    statistic: Option<&'static str>,
) -> Option<MetricSeries> {
    let mut summary = summarize(points)?;
    if statistic.is_some() {
        summary.total = Some(points.values().filter_map(|p| p[0]).sum());
    }
    let dimensions = metric
        .dimensions()
        .iter()
        .filter_map(|d| Some((d.name()?.to_owned(), d.value()?.to_owned())))
        .collect();
    let rows = points
        .iter()
        .map(|(secs, [avg, min, max])| (iso_secs(*secs), *avg, *min, *max))
        .collect();
    Some(MetricSeries {
        head: MetricHead {
            namespace: metric.namespace().unwrap_or_default().to_owned(),
            name: metric.metric_name().unwrap_or_default().to_owned(),
            dimensions,
            statistic,
            summary,
        },
        period_seconds: period,
        columns: if statistic.is_some() {
            ["time", "sum", "min", "max"]
        } else {
            ["time", "avg", "min", "max"]
        },
        rows,
    })
}

fn iso_secs(secs: i64) -> String {
    iso_aws(&aws_sdk_cloudwatch::primitives::DateTime::from_secs(secs))
}

/// Summarizes a series; `None` when it has no average datapoints.
fn summarize(points: &Points) -> Option<MetricSummary> {
    let avgs: Vec<f64> = points.values().filter_map(|p| p[0]).collect();
    let (first, last) = (*avgs.first()?, *avgs.last()?);

    // Fall back to the average column if a min/max stat is missing.
    let min = points
        .values()
        .filter_map(|p| p[1].or(p[0]))
        .fold(f64::INFINITY, f64::min);
    let (max_at, max) = points
        .iter()
        .filter_map(|(ts, p)| Some((*ts, p[2].or(p[0])?)))
        .fold((0, f64::NEG_INFINITY), |best, cur| {
            if cur.1 > best.1 { cur } else { best }
        });

    #[allow(clippy::cast_precision_loss)] // datapoint counts are far below 2^52
    let mean = avgs.iter().sum::<f64>() / avgs.len() as f64;
    let datapoints = avgs.len();
    let mut sorted = avgs;
    sorted.sort_by(f64::total_cmp);

    Some(MetricSummary {
        datapoints,
        avg: mean,
        min,
        max,
        max_at: iso_secs(max_at),
        p95: percentile(&sorted, 95),
        first,
        last,
        zero_since: zero_since(points),
        total: None,
    })
}

/// See [`MetricSummary::zero_since`].
fn zero_since(points: &Points) -> Option<String> {
    let mut since = None;
    for (ts, avg) in points.iter().rev().filter_map(|(ts, p)| Some((*ts, p[0]?))) {
        if avg > 0.0 {
            return since.map(iso_secs);
        }
        since = Some(ts);
    }
    None
}

/// Nearest-rank percentile of an ascending, non-empty slice.
pub fn percentile(sorted: &[f64], pct: usize) -> f64 {
    let rank = (sorted.len() * pct).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_ids_round_trip() {
        assert_eq!(parse_query_id("m0a"), Some((0, 0)));
        assert_eq!(parse_query_id("m137x"), Some((137, 2)));
        assert_eq!(parse_query_id("m4s"), Some((4, 0)));
        assert_eq!(parse_query_id("m"), None);
        assert_eq!(parse_query_id("m5z"), None);
        assert_eq!(parse_query_id("x5a"), None);
    }

    #[test]
    fn percentile_uses_nearest_rank() {
        let values: Vec<f64> = (1..=100).map(f64::from).collect();
        assert!((percentile(&values, 95) - 95.0).abs() < f64::EPSILON);
        assert!((percentile(&[7.0], 95) - 7.0).abs() < f64::EPSILON);
    }

    #[test]
    fn summarize_combines_stat_columns() {
        let mut points = Points::new();
        points.insert(0, [Some(1.0), Some(0.5), Some(2.0)]);
        points.insert(300, [Some(3.0), Some(2.0), Some(9.0)]);
        points.insert(600, [Some(2.0), Some(1.0), Some(4.0)]);

        let s = summarize(&points).unwrap();
        assert_eq!(s.datapoints, 3);
        assert!((s.avg - 2.0).abs() < 1e-9);
        assert!((s.min - 0.5).abs() < 1e-9);
        assert!((s.max - 9.0).abs() < 1e-9);
        assert_eq!(s.max_at, "1970-01-01T00:05:00Z");
        assert!((s.first - 1.0).abs() < 1e-9);
        assert!((s.last - 2.0).abs() < 1e-9);
    }

    #[test]
    fn zero_since_marks_a_trailing_flatline_after_activity() {
        let series = |avgs: &[f64]| -> Points {
            (0..)
                .step_by(300)
                .zip(avgs)
                .map(|(ts, a)| (ts, [Some(*a), None, None]))
                .collect()
        };
        assert_eq!(
            zero_since(&series(&[3.0, 0.0, 5.0, 0.0, 0.0])).as_deref(),
            Some("1970-01-01T00:15:00Z")
        );
        assert_eq!(zero_since(&series(&[3.0, 0.0, 5.0])), None);
        assert_eq!(zero_since(&series(&[0.0, 0.0])), None);
        assert_eq!(zero_since(&series(&[-1.0, -1.0])), None);
    }

    #[tokio::test]
    async fn failed_chunk_is_recorded_and_the_other_chunks_are_kept() {
        use aws_sdk_cloudwatch::operation::get_metric_data::{
            GetMetricDataError, GetMetricDataOutput,
        };
        use aws_sdk_cloudwatch::operation::list_metrics::ListMetricsOutput;
        use aws_sdk_cloudwatch::primitives::DateTime as AwsDateTime;
        use aws_sdk_cloudwatch::types::{MetricDataResult, StatusCode};
        use aws_smithy_mocks::{RuleMode, mock, mock_client};

        let metrics: Vec<Metric> = (0..=METRICS_PER_REQUEST)
            .map(|i| {
                Metric::builder()
                    .namespace("AWS/RDS")
                    .metric_name(format!("M{i}"))
                    .build()
            })
            .collect();
        let listing = mock!(aws_sdk_cloudwatch::Client::list_metrics).then_output(move || {
            ListMetricsOutput::builder()
                .set_metrics(Some(metrics.clone()))
                .build()
        });
        let first_chunk = mock!(aws_sdk_cloudwatch::Client::get_metric_data)
            .match_requests(|r| r.metric_data_queries().len() > STATS.len())
            .then_output(|| {
                GetMetricDataOutput::builder()
                    .metric_data_results(
                        MetricDataResult::builder()
                            .id("m0a")
                            .status_code(StatusCode::Complete)
                            .timestamps(AwsDateTime::from_secs(0))
                            .values(4.0)
                            .build(),
                    )
                    .build()
            });
        let failed_chunk = mock!(aws_sdk_cloudwatch::Client::get_metric_data)
            .match_requests(|r| r.metric_data_queries().len() == STATS.len())
            .then_error(|| GetMetricDataError::unhandled("throttled"));

        let mut ctx = crate::testing::ctx();
        ctx.cw = mock_client!(
            aws_sdk_cloudwatch,
            RuleMode::MatchAny,
            [&listing, &first_chunk, &failed_chunk]
        );
        let source = MetricSource::by("AWS/RDS", "DBInstanceIdentifier", "db-1");

        let series = collect(&ctx, &source).await.unwrap();

        assert_eq!(series.len(), 1);
        assert_eq!(series[0].head.name, "M0");
        let issues = crate::testing::scope_messages(&ctx);
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert!(issues[0].starts_with("AWS/RDS metric data for db-1:"));
        let _ = std::fs::remove_dir_all(&ctx.root);
    }

    #[test]
    fn summarize_rejects_empty_series() {
        assert!(summarize(&Points::new()).is_none());
    }
}
