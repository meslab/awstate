//! Checks that need more than one resource or service: replaced instances
//! next to the ECS churn they cause, `CloudFront` traffic that never reaches
//! the load balancer, `CloudFront` 5xx that line up with TLS failures at the
//! load balancer, and database connection resets next to ECS task stops.

use std::collections::{BTreeMap, BTreeSet};

use chrono::DateTime;

use crate::cli::Severity;
use crate::findings::{Finding, cdn_error_share};
use crate::model::{Event, Resource, ServiceReport};

/// Terminations closer together than this belong to one replacement episode,
/// and ECS effects are looked for this long after the last one.
const CHURN_GAP_SECS: i64 = 20 * 60;
/// Minimum `CloudFront` requests before a gap to the load balancer means
/// anything.
const EDGE_MIN_REQUESTS: f64 = 1000.0;
/// `CloudFront` must see this many times the requests the load balancers do.
const EDGE_GAP_FACTOR: f64 = 3.0;
/// Share of requests answered 4xx that makes an edge/origin gap notable.
const EDGE_4XX_SHARE: f64 = 0.05;
/// Seconds either side of a task stop within which a reset burst counts as
/// its consequence.
const RESET_NEAR_SECS: i64 = 120;

/// Cross-resource findings, and the ECS services that an instance
/// replacement episode explains.
#[derive(Default)]
pub struct Correlation {
    pub findings: Vec<Finding>,
    /// ECS service id to the description of the episode that stopped its
    /// tasks.
    pub churned_services: BTreeMap<String, String>,
}

pub fn evaluate(services: &[(&str, ServiceReport)]) -> Correlation {
    let mut out = Correlation::default();
    let find = |name: &str| services.iter().find(|(n, _)| *n == name).map(|(_, r)| r);

    if let (Some(asg), Some(ecs)) = (find("asg"), find("ecs")) {
        churn(&asg.events, &ecs.events, &mut out);
    }
    if let (Some(cf), Some(alb)) = (find("cloudfront"), find("alb")) {
        edge_origin_gap(&cf.resources, &alb.resources, &mut out.findings);
        origin_tls(&cf.resources, &alb.resources, &mut out.findings);
    }
    if let (Some(rds), Some(ecs)) = (find("rds"), find("ecs")) {
        resets_near_task_stops(&rds.resources, &ecs.events, &mut out.findings);
    }
    out
}

fn epoch(time: Option<&str>) -> Option<i64> {
    DateTime::parse_from_rfc3339(time?)
        .ok()
        .map(|t| t.timestamp())
}

fn message(e: &Event) -> &str {
    e.message.as_deref().unwrap_or_default()
}

struct Episode<'a> {
    group: &'a str,
    spot: bool,
    start: i64,
    end: i64,
    terminations: usize,
}

/// Terminations an instance refresh or a Spot interruption caused, grouped
/// per Auto Scaling group into episodes.
fn episodes(asg_events: &[Event]) -> Vec<Episode<'_>> {
    let mut by_group: BTreeMap<&str, Vec<(i64, bool)>> = BTreeMap::new();
    for e in asg_events {
        let text = message(e);
        let spot = text.contains("Spot Instance interruption notice");
        if e.source_type.as_deref() == Some("auto-scaling-group")
            && text.contains("Terminating EC2 instance")
            && (spot || text.contains("instance refresh"))
            && let Some(at) = epoch(e.time.as_deref())
        {
            by_group
                .entry(e.source.as_deref().unwrap_or_default())
                .or_default()
                .push((at, spot));
        }
    }

    let mut out = Vec::new();
    for (group, mut terminations) in by_group {
        terminations.sort_unstable();
        let mut current: Option<Episode> = None;
        for (at, spot) in terminations {
            match &mut current {
                Some(ep) if at - ep.end <= CHURN_GAP_SECS => {
                    ep.end = at;
                    ep.spot |= spot;
                    ep.terminations += 1;
                }
                _ => {
                    out.extend(current.take());
                    current = Some(Episode {
                        group,
                        spot,
                        start: at,
                        end: at,
                        terminations: 1,
                    });
                }
            }
        }
        out.extend(current);
    }
    out.sort_by_key(|ep| (ep.start, ep.group));
    out
}

fn is_task_effect(e: &Event) -> bool {
    match e.source_type.as_deref() {
        Some("ecs-task-stopped") => true,
        Some("ecs-service") => {
            let text = message(e);
            text.contains("has stopped")
                || text.contains("begun draining")
                || text.contains("has started")
        }
        _ => false,
    }
}

fn clock(secs: i64) -> String {
    DateTime::from_timestamp(secs, 0).map_or_else(
        || secs.to_string(),
        |t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    )
}

fn churn(asg_events: &[Event], ecs_events: &[Event], out: &mut Correlation) {
    for ep in episodes(asg_events) {
        let mut per_service: BTreeMap<&str, usize> = BTreeMap::new();
        for e in ecs_events.iter().filter(|e| is_task_effect(e)) {
            if epoch(e.time.as_deref())
                .is_some_and(|t| t >= ep.start && t <= ep.end + CHURN_GAP_SECS)
            {
                *per_service
                    .entry(e.source.as_deref().unwrap_or_default())
                    .or_default() += 1;
            }
        }
        let cause = if ep.spot {
            "Spot interruption"
        } else {
            "instance refresh"
        };
        let span = format!("{} to {}", clock(ep.start), clock(ep.end));
        let effects: usize = per_service.values().sum();
        let message = if effects == 0 {
            format!(
                "{} instance replacement(s) from {cause}, {span}; no ECS task stop, drain, or \
                 start followed",
                ep.terminations
            )
        } else {
            let names: Vec<&str> = per_service.keys().copied().collect();
            format!(
                "{} instance replacement(s) from {cause}, {span}; {effects} ECS task stop/drain/\
                 start event(s) followed in {}. Task churn on a replaced instance is expected; \
                 check ALB health and database logs before calling it an outage",
                ep.terminations,
                names.join(", ")
            )
        };
        for service in per_service.keys() {
            out.churned_services.insert(
                (*service).to_owned(),
                format!("{cause} of asg {} at {}", ep.group, clock(ep.start)),
            );
        }
        out.findings.push(Finding {
            severity: Severity::Info,
            service: "asg".to_owned(),
            resource: ep.group.to_owned(),
            check: "churn-replacement",
            message,
        });
    }
}

fn total(r: &Resource, name: &str) -> Option<f64> {
    r.metrics
        .iter()
        .filter(|m| m.name == name)
        .min_by_key(|m| m.dimensions.len())
        .and_then(|m| m.summary.total)
}

fn edge_origin_gap(cf: &[Resource], alb: &[Resource], out: &mut Vec<Finding>) {
    let edge: f64 = cf.iter().filter_map(|r| total(r, "Requests")).sum();
    let origin: f64 = alb.iter().filter_map(|r| total(r, "RequestCount")).sum();
    if edge < EDGE_MIN_REQUESTS || origin <= 0.0 || edge < origin * EDGE_GAP_FACTOR {
        return;
    }
    for r in cf {
        let Some(share) = cdn_error_share(r, "4xxErrorRate") else {
            continue;
        };
        if share < EDGE_4XX_SHARE {
            continue;
        }
        let acl = match r.details["web_acl"].as_str() {
            Some(acl) => format!("web ACL {acl} is attached; check its blocked requests"),
            None => "no web ACL is attached; look at the distribution's error responses".to_owned(),
        };
        out.push(Finding {
            severity: Severity::Info,
            service: "cloudfront".to_owned(),
            resource: r.id.clone(),
            check: "edge-origin-gap",
            message: format!(
                "CloudFront served {edge:.0} requests but the load balancers only {origin:.0}, \
                 and {:.1}% of this distribution's requests were 4xx: most traffic ends at the \
                 edge (cache or WAF 403s), not in the app; {acl}",
                share * 100.0
            ),
        });
    }
}

fn values(r: &Resource, name: &str) -> BTreeMap<String, f64> {
    r.series(name).map_or_else(BTreeMap::new, |s| {
        s.rows
            .iter()
            .filter_map(|(time, value, _, _)| Some((time.clone(), (*value)?)))
            .collect()
    })
}

fn origin_tls(cf: &[Resource], alb: &[Resource], out: &mut Vec<Finding>) {
    for lb in alb {
        let tls = values(lb, "ClientTLSNegotiationErrorCount");
        if tls.values().all(|v| *v <= 0.0) {
            continue;
        }
        let elb_5xx = values(lb, "HTTPCode_ELB_5XX_Count");
        let target_5xx = values(lb, "HTTPCode_Target_5XX_Count");
        for dist in cf {
            let requests = values(dist, "Requests");
            let rates = values(dist, "5xxErrorRate");
            let matching: Vec<&String> = rates
                .iter()
                .filter(|(time, rate)| {
                    **rate > 0.0
                        && requests.get(*time).is_some_and(|n| *n > 0.0)
                        && tls.get(*time).is_some_and(|n| *n > 0.0)
                        && elb_5xx.get(*time).is_none_or(|n| *n <= 0.0)
                        && target_5xx.get(*time).is_none_or(|n| *n <= 0.0)
                })
                .map(|(time, _)| time)
                .collect();
            if let Some(first) = matching.first() {
                out.push(Finding {
                    severity: Severity::Warning,
                    service: "cloudfront".to_owned(),
                    resource: dist.id.clone(),
                    check: "cf-origin-tls",
                    message: format!(
                        "CloudFront 5xx in {} period(s) (first at {first}) coincide with \
                         ClientTLSNegotiationErrorCount on load balancer {} while the load \
                         balancer itself returned no 5xx: likely failed CloudFront to origin \
                         TLS handshakes (502s)",
                        matching.len(),
                        lb.id
                    ),
                });
            }
        }
    }
}

fn resets_near_task_stops(rds: &[Resource], ecs_events: &[Event], out: &mut Vec<Finding>) {
    let stops: Vec<(i64, &str)> = ecs_events
        .iter()
        .filter(|e| {
            e.source_type.as_deref() == Some("ecs-task-stopped")
                || (e.source_type.as_deref() == Some("ecs-service")
                    && (message(e).contains("has stopped") || message(e).contains("deployment")))
        })
        .filter_map(|e| Some((epoch(e.time.as_deref())?, e.source.as_deref()?)))
        .collect();
    if stops.is_empty() {
        return;
    }
    for r in rds {
        let Some(analysis) = &r.log_analysis else {
            continue;
        };
        let mut explained = 0usize;
        let mut minutes = Vec::new();
        let mut services: BTreeSet<&str> = BTreeSet::new();
        for (minute, count) in &analysis.connection_reset_minutes {
            let Some(at) = epoch(Some(&format!("{minute}:00Z"))) else {
                continue;
            };
            let near: Vec<&&str> = stops
                .iter()
                .filter(|(t, _)| (t - at).abs() <= RESET_NEAR_SECS)
                .map(|(_, s)| s)
                .collect();
            if !near.is_empty() {
                explained += count;
                minutes.push(minute.as_str());
                services.extend(near.into_iter().copied());
            }
        }
        if explained > 0 {
            out.push(Finding {
                severity: Severity::Info,
                service: "rds".to_owned(),
                resource: r.id.clone(),
                check: "connection-resets-task-stop",
                message: format!(
                    "{explained} \"Connection reset by peer\" log lines in {} minute(s) ({}) line \
                     up with ECS task stops or deployments of {}: old tasks closing \
                     connections, not a database fault",
                    minutes.len(),
                    minutes.join(", "),
                    services.into_iter().collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{MetricHead, MetricSeries, MetricSummary};
    use crate::pglog::LogAnalysis;

    fn event(
        time: &str,
        source_type: &str,
        source: &str,
        categories: &[&str],
        text: &str,
    ) -> Event {
        Event {
            time: Some(time.to_owned()),
            source_type: Some(source_type.to_owned()),
            source: Some(source.to_owned()),
            categories: categories.iter().map(|c| (*c).to_owned()).collect(),
            message: Some(text.to_owned()),
        }
    }

    fn terminate(time: &str, cause: &str) -> Event {
        event(
            time,
            "auto-scaling-group",
            "g",
            &["Successful"],
            &format!("Terminating EC2 instance: i-1 | {cause}"),
        )
    }

    fn resource(
        kind: &'static str,
        service: &'static str,
        id: &str,
        details: serde_json::Value,
    ) -> Resource {
        Resource {
            service,
            kind,
            id: id.to_owned(),
            details,
            metrics_file: None,
            metrics: Vec::new(),
            logs: Vec::new(),
            notes: Vec::new(),
            log_analysis: None,
            series: Vec::new(),
        }
    }

    #[allow(clippy::cast_precision_loss)] // test fixtures are tiny
    fn with_series(mut r: Resource, name: &str, summed: bool, rows: &[(&str, f64)]) -> Resource {
        let total: f64 = rows.iter().map(|(_, v)| v).sum();
        let summary = MetricSummary {
            datapoints: rows.len(),
            avg: total / rows.len().max(1) as f64,
            min: 0.0,
            max: rows.iter().map(|(_, v)| *v).fold(0.0, f64::max),
            max_at: "t".to_owned(),
            p95: 0.0,
            first: 0.0,
            last: 0.0,
            zero_since: None,
            total: summed.then_some(total),
        };
        let head = MetricHead {
            namespace: "AWS/X".to_owned(),
            name: name.to_owned(),
            dimensions: BTreeMap::new(),
            statistic: summed.then_some("Sum"),
            summary,
        };
        r.metrics.push(head.clone());
        r.series.push(MetricSeries {
            head,
            period_seconds: 300,
            columns: ["time", "avg", "min", "max"],
            rows: rows
                .iter()
                .map(|(t, v)| ((*t).to_owned(), Some(*v), None, None))
                .collect(),
        });
        r
    }

    #[test]
    fn spot_and_refresh_terminations_become_episodes_with_ecs_effects() {
        let asg = vec![
            terminate(
                "2026-11-17T10:00:00Z",
                "in response to an EC2 Spot Instance interruption notice.",
            ),
            terminate("2026-11-17T10:10:00Z", "instance refresh"),
            terminate("2026-11-17T14:00:00Z", "instance refresh"),
            terminate("2026-11-17T15:00:00Z", "scale in by policy"),
        ];
        let ecs = vec![
            event(
                "2026-11-17T10:03:00Z",
                "ecs-service",
                "c/web",
                &[],
                "(service web) has stopped 1 running tasks: (task a).",
            ),
            event(
                "2026-11-17T10:05:00Z",
                "ecs-task-stopped",
                "c/api",
                &["ServiceSchedulerInitiated"],
                "t | stopped",
            ),
            event(
                "2026-11-17T12:00:00Z",
                "ecs-service",
                "c/web",
                &[],
                "(service web) has started 1 tasks: (task b).",
            ),
            event(
                "2026-11-17T10:04:00Z",
                "ecs-service",
                "c/web",
                &[],
                "(service web) has reached a steady state.",
            ),
        ];
        let mut out = Correlation::default();
        churn(&asg, &ecs, &mut out);

        assert_eq!(out.findings.len(), 2);
        let first = &out.findings[0];
        assert_eq!(first.check, "churn-replacement");
        assert_eq!(first.resource, "g");
        assert!(
            first
                .message
                .starts_with("2 instance replacement(s) from Spot interruption")
        );
        assert!(
            first
                .message
                .contains("2 ECS task stop/drain/start event(s) followed in c/api, c/web")
        );
        assert!(out.findings[1].message.contains("from instance refresh"));
        assert!(out.findings[1].message.contains("no ECS task stop"));
        assert_eq!(
            out.churned_services.keys().collect::<Vec<_>>(),
            ["c/api", "c/web"]
        );
    }

    #[test]
    fn gap_between_cloudfront_and_alb_needs_volume_and_4xx() {
        let cf = |requests: f64, rate: f64, acl: Option<&str>| {
            let r = resource("distribution", "cloudfront", "E1", json!({"web_acl": acl}));
            let r = with_series(r, "Requests", true, &[("t1", requests)]);
            with_series(r, "4xxErrorRate", false, &[("t1", rate)])
        };
        let alb = |n: f64| {
            with_series(
                resource("load-balancer", "alb", "lb", json!({})),
                "RequestCount",
                true,
                &[("t1", n)],
            )
        };
        let run = |cf: Resource, alb: Resource| {
            let mut out = Vec::new();
            edge_origin_gap(&[cf], &[alb], &mut out);
            out
        };

        let hit = run(cf(10_000.0, 60.0, Some("arn:acl")), alb(1_000.0));
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].check, "edge-origin-gap");
        assert!(hit[0].message.contains("web ACL arn:acl is attached"));
        assert!(
            run(cf(10_000.0, 60.0, None), alb(1_000.0))[0]
                .message
                .contains("no web ACL")
        );
        assert!(run(cf(10_000.0, 1.0, None), alb(1_000.0)).is_empty());
        assert!(run(cf(10_000.0, 60.0, None), alb(5_000.0)).is_empty());
        assert!(run(cf(500.0, 60.0, None), alb(10.0)).is_empty());
    }

    #[test]
    fn cloudfront_5xx_matching_alb_tls_errors_without_alb_5xx_is_flagged() {
        let dist = || {
            let r = resource("distribution", "cloudfront", "E1", json!({}));
            let r = with_series(
                r,
                "Requests",
                true,
                &[("t1", 50.0), ("t2", 50.0), ("t3", 50.0)],
            );
            with_series(
                r,
                "5xxErrorRate",
                false,
                &[("t1", 10.0), ("t2", 10.0), ("t3", 0.0)],
            )
        };
        let lb = |target_5xx_at_t2: f64| {
            let r = resource("load-balancer", "alb", "lb", json!({}));
            let r = with_series(
                r,
                "ClientTLSNegotiationErrorCount",
                true,
                &[("t1", 4.0), ("t2", 4.0), ("t3", 4.0)],
            );
            with_series(
                r,
                "HTTPCode_Target_5XX_Count",
                true,
                &[("t1", 0.0), ("t2", target_5xx_at_t2), ("t3", 0.0)],
            )
        };

        let mut out = Vec::new();
        origin_tls(&[dist()], &[lb(0.0)], &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].check, "cf-origin-tls");
        assert_eq!(out[0].severity, Severity::Warning);
        assert!(
            out[0]
                .message
                .starts_with("CloudFront 5xx in 2 period(s) (first at t1)")
        );

        let mut out = Vec::new();
        origin_tls(&[dist()], &[lb(3.0)], &mut out);
        assert!(out[0].message.starts_with("CloudFront 5xx in 1 period(s)"));

        let quiet = with_series(
            resource("load-balancer", "alb", "lb", json!({})),
            "ClientTLSNegotiationErrorCount",
            true,
            &[("t1", 0.0)],
        );
        let mut out = Vec::new();
        origin_tls(&[dist()], &[quiet], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn reset_bursts_near_task_stops_are_explained() {
        let mut db = resource("instance", "rds", "db", json!({}));
        db.log_analysis = Some(LogAnalysis {
            connection_reset_minutes: BTreeMap::from([
                ("2026-11-17T10:03".to_owned(), 12),
                ("2026-11-17T16:00".to_owned(), 9),
            ]),
            ..LogAnalysis::default()
        });
        let ecs = vec![
            event(
                "2026-11-17T10:03:40Z",
                "ecs-service",
                "c/web",
                &[],
                "(service web) has stopped 2 running tasks: (task a).",
            ),
            event(
                "2026-11-17T13:00:00Z",
                "ecs-task-stopped",
                "c/api",
                &[],
                "t | stopped",
            ),
        ];
        let mut out = Vec::new();
        resets_near_task_stops(&[db], &ecs, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].check, "connection-resets-task-stop");
        assert!(out[0].message.starts_with(
            "12 \"Connection reset by peer\" log lines in 1 minute(s) (2026-11-17T10:03)"
        ));
        assert!(out[0].message.contains("c/web"));
        assert!(!out[0].message.contains("c/api"));
    }

    #[test]
    fn evaluate_skips_checks_whose_services_are_missing() {
        let report = ServiceReport::default();
        let got = evaluate(&[("rds", report)]);
        assert!(got.findings.is_empty());
        assert!(got.churned_services.is_empty());
    }
}
