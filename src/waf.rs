//! AWS WAF collection for `CloudFront`-scope web ACLs: rules, logging
//! destination, request metrics, and (for the last three hours) weighted
//! samples of what each rule matched.
//!
//! `CloudFront`-scope ACLs and their metrics live in us-east-1.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use aws_sdk_wafv2::Client;
use aws_sdk_wafv2::types::{Rule, SampledHttpRequest, Scope, TimeWindow, WebAcl};
use chrono::{DateTime, Duration, Utc};
use futures::{StreamExt, stream};
use serde::Serialize;
use serde_json::json;

use crate::collect::{collect_one, write_json};
use crate::model::{
    Ctx, LogCapture, LogSource, MetricSource, Resource, ServiceReport, Spec, Window, iso_chrono,
};

const SERVICE: &str = "waf";
const NAMESPACE: &str = "AWS/WAFV2";
/// `GetSampledRequests` only reaches this far back.
const SAMPLE_HORIZON: Duration = Duration::hours(3);
const MAX_SAMPLES: i64 = 500;
const TOP_VALUES: usize = 5;

/// Collects every `CloudFront`-scope web ACL.
pub async fn collect(ctx: &Ctx, client: &Client) -> ServiceReport {
    let acls = list_acls(client).await.unwrap_or_else(|err| {
        ctx.issues.record("waf inventory", &err);
        Vec::new()
    });
    let specs: Vec<(Spec, Vec<String>, String)> =
        stream::iter(acls.iter().filter(|a| ctx.wanted(a.name())))
            .map(|summary| acl_spec(ctx, client, summary.name(), summary.id()))
            .buffer_unordered(ctx.concurrency)
            .filter_map(|spec| async move { spec })
            .collect()
            .await;

    let resources: Vec<Resource> = stream::iter(specs)
        .map(|(spec, rule_metrics, arn)| async move {
            let rel_dir = spec.rel_dir();
            let mut resource = collect_one(ctx, spec).await;
            if ctx.logs_enabled {
                sample(ctx, client, &mut resource, &rel_dir, &arn, &rule_metrics).await;
            }
            resource
        })
        .buffer_unordered(ctx.concurrency)
        .collect()
        .await;
    let mut resources = resources;
    resources.sort_by(|a, b| a.id.cmp(&b.id));
    ServiceReport {
        resources,
        events: Vec::new(),
    }
}

struct AclSummary {
    name: String,
    id: String,
}

impl AclSummary {
    fn name(&self) -> &str {
        &self.name
    }

    fn id(&self) -> &str {
        &self.id
    }
}

async fn list_acls(client: &Client) -> Result<Vec<AclSummary>> {
    let mut out = Vec::new();
    let mut marker: Option<String> = None;
    loop {
        let page = client
            .list_web_acls()
            .scope(Scope::Cloudfront)
            .limit(100)
            .set_next_marker(marker.take())
            .send()
            .await
            .context("listing web ACLs")?;
        out.extend(page.web_acls().iter().filter_map(|a| {
            Some(AclSummary {
                name: a.name()?.to_owned(),
                id: a.id()?.to_owned(),
            })
        }));
        match page.next_marker() {
            Some(next) if !page.web_acls().is_empty() => marker = Some(next.to_owned()),
            _ => return Ok(out),
        }
    }
}

async fn logging_destinations(client: &Client, arn: &str) -> Result<Vec<String>> {
    match client
        .get_logging_configuration()
        .resource_arn(arn)
        .send()
        .await
    {
        Ok(out) => Ok(out
            .logging_configuration()
            .map_or_else(Vec::new, |c| c.log_destination_configs().to_vec())),
        Err(err)
            if err
                .as_service_error()
                .is_some_and(aws_sdk_wafv2::operation::get_logging_configuration::GetLoggingConfigurationError::is_waf_nonexistent_item_exception) =>
        {
            Ok(Vec::new())
        }
        Err(err) => Err(err).with_context(|| format!("getting logging configuration of {arn}")),
    }
}

async fn acl_spec(
    ctx: &Ctx,
    client: &Client,
    name: &str,
    id: &str,
) -> Option<(Spec, Vec<String>, String)> {
    let scope = format!("waf/web-acl/{name}");
    let acl = match client
        .get_web_acl()
        .scope(Scope::Cloudfront)
        .name(name)
        .id(id)
        .send()
        .await
    {
        Ok(out) => out.web_acl.clone(),
        Err(err) => {
            ctx.issues.record(
                format!("{scope} config"),
                &anyhow::Error::from(err).context(format!("getting web ACL {name}")),
            );
            return None;
        }
    }?;
    let arn = acl.arn().to_owned();
    let destinations = logging_destinations(client, &arn)
        .await
        .unwrap_or_else(|err| {
            ctx.issues.record(format!("{scope} logging"), &err);
            Vec::new()
        });

    let details = json!({
        "id": id,
        "arn": arn,
        "default_action": default_action(&acl),
        "rules": acl.rules().iter().map(rule_details).collect::<Vec<_>>(),
        "capacity": acl.capacity(),
        "logging": {"destinations": destinations},
    });
    let rule_metrics = acl
        .rules()
        .iter()
        .filter_map(|r| r.visibility_config().map(|v| v.metric_name().to_owned()))
        .collect();
    let log_sources = destinations
        .iter()
        .filter_map(|d| log_group(d))
        .map(|group| LogSource {
            group: group.to_owned(),
            stream_prefix: None,
            us_east_1: true,
        })
        .collect();
    let spec = Spec {
        service: SERVICE,
        kind: "web-acl",
        id: name.to_owned(),
        details,
        metric_sources: vec![
            MetricSource::by(NAMESPACE, "WebACL", name)
                .in_us_east_1()
                .summing(summed),
        ],
        log_sources,
        access_log_sources: Vec::new(),
        notes: Vec::new(),
    };
    Some((spec, rule_metrics, arn))
}

fn default_action(acl: &WebAcl) -> &'static str {
    match acl.default_action() {
        Some(a) if a.block().is_some() => "block",
        Some(a) if a.allow().is_some() => "allow",
        _ => "unknown",
    }
}

fn rule_action(rule: &Rule) -> &'static str {
    if let Some(a) = rule.action() {
        if a.block().is_some() {
            return "block";
        }
        if a.allow().is_some() {
            return "allow";
        }
        if a.count().is_some() {
            return "count";
        }
        if a.captcha().is_some() {
            return "captcha";
        }
        if a.challenge().is_some() {
            return "challenge";
        }
    }
    match rule.override_action() {
        Some(o) if o.count().is_some() => "group (count)",
        Some(_) => "group",
        None => "unknown",
    }
}

fn rule_details(rule: &Rule) -> serde_json::Value {
    json!({
        "priority": rule.priority(),
        "name": rule.name(),
        "action": rule_action(rule),
        "metric": rule.visibility_config().map(aws_sdk_wafv2::types::VisibilityConfig::metric_name),
    })
}

fn summed(name: &str) -> bool {
    name.ends_with("Requests")
}

/// The log group a `logs` destination ARN names.
fn log_group(destination: &str) -> Option<&str> {
    let name = destination.split_once(":log-group:")?.1;
    Some(name.strip_suffix(":*").unwrap_or(name))
}

/// The part of the collection window that sampling can still reach, or
/// `None` when it is all too old.
fn sample_window(window: Window, now: DateTime<Utc>) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let from = window.start.max(now - SAMPLE_HORIZON);
    let to = window.end.min(now);
    (from < to).then_some((from, to))
}

/// One sampled request, reduced to what is grouped on.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Sample {
    client_ip: String,
    country: String,
    user_agent: String,
    host: String,
    request: String,
    weight: u64,
}

impl Sample {
    fn from_sdk(s: &SampledHttpRequest) -> Option<Self> {
        let request = s.request()?;
        let header = |name: &str| {
            request
                .headers()
                .iter()
                .find(|h| h.name().is_some_and(|n| n.eq_ignore_ascii_case(name)))
                .and_then(|h| h.value())
                .unwrap_or_default()
                .to_owned()
        };
        Some(Self {
            client_ip: request.client_ip().unwrap_or_default().to_owned(),
            country: request.country().unwrap_or_default().to_owned(),
            user_agent: header("user-agent"),
            host: header("host"),
            request: format!(
                "{} {}",
                request.method().unwrap_or_default(),
                request.uri().unwrap_or_default()
            ),
            weight: u64::try_from(s.weight()).unwrap_or(0),
        })
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Weighted {
    value: String,
    weight: u64,
}

/// Top values per field, by summed sample weight: a sample stands for
/// `weight` requests, so counting samples would misstate the mix.
fn group_samples(samples: &[Sample]) -> BTreeMap<&'static str, Vec<Weighted>> {
    type Field = (&'static str, fn(&Sample) -> &str);
    let fields: [Field; 5] = [
        ("client_ip", |s| &s.client_ip),
        ("country", |s| &s.country),
        ("user_agent", |s| &s.user_agent),
        ("host", |s| &s.host),
        ("request", |s| &s.request),
    ];
    fields
        .into_iter()
        .map(|(field, get)| {
            let mut sums: BTreeMap<&str, u64> = BTreeMap::new();
            for s in samples {
                *sums.entry(get(s)).or_default() += s.weight;
            }
            let mut ranked: Vec<Weighted> = sums
                .into_iter()
                .map(|(value, weight)| Weighted {
                    value: value.to_owned(),
                    weight,
                })
                .collect();
            ranked.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.value.cmp(&b.value)));
            ranked.truncate(TOP_VALUES);
            (field, ranked)
        })
        .collect()
}

#[derive(Serialize)]
struct RuleSample {
    rule_metric: String,
    weight: u64,
    groups: BTreeMap<&'static str, Vec<Weighted>>,
}

async fn sample(
    ctx: &Ctx,
    client: &Client,
    resource: &mut Resource,
    rel_dir: &str,
    arn: &str,
    rule_metrics: &[String],
) {
    let scope = format!("waf/web-acl/{}", resource.id);
    let Some((from, to)) = sample_window(ctx.window, Utc::now()) else {
        resource.notes.push(
            "sampled requests are only available for the last 3 hours, which this window does \
             not reach"
                .to_owned(),
        );
        return;
    };
    let mut rules = Vec::new();
    for metric in rule_metrics {
        match sampled(client, arn, metric, from, to).await {
            Ok(samples) => {
                let weight: u64 = samples.iter().map(|s| s.weight).sum();
                if weight > 0 {
                    rules.push(RuleSample {
                        rule_metric: metric.clone(),
                        weight,
                        groups: group_samples(&samples),
                    });
                }
            }
            Err(err) => ctx
                .issues
                .record(format!("{scope} sampled requests {metric}"), &err),
        }
    }
    resource.notes.push(format!(
        "sampled requests cover {} to {} only (WAF keeps three hours)",
        iso_chrono(from),
        iso_chrono(to)
    ));
    if rules.is_empty() {
        return;
    }
    let rel = format!("{rel_dir}/sampled-requests.json");
    let body = json!({"from": iso_chrono(from), "to": iso_chrono(to), "rules": rules});
    let bytes = body.to_string().len();
    match write_json(ctx, &rel, &body).await {
        Ok(()) => resource.logs.push(LogCapture {
            source: "waf-sampled-requests".to_owned(),
            file: Some(rel),
            lines: rules.len(),
            bytes,
            truncated: false,
        }),
        Err(err) => ctx.issues.record(format!("{scope} sampled requests"), &err),
    }
}

async fn sampled(
    client: &Client,
    arn: &str,
    rule_metric: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<Sample>> {
    let window = TimeWindow::builder()
        .start_time(aws_sdk_wafv2::primitives::DateTime::from_millis(
            from.timestamp_millis(),
        ))
        .end_time(aws_sdk_wafv2::primitives::DateTime::from_millis(
            to.timestamp_millis(),
        ))
        .build()
        .context("building sampling window")?;
    let out = client
        .get_sampled_requests()
        .web_acl_arn(arn)
        .rule_metric_name(rule_metric)
        .scope(Scope::Cloudfront)
        .time_window(window)
        .max_items(MAX_SAMPLES)
        .send()
        .await
        .with_context(|| format!("sampling requests of rule {rule_metric}"))?;
    Ok(out
        .sampled_requests()
        .iter()
        .filter_map(Sample::from_sdk)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn sample(ip: &str, country: &str, weight: u64) -> Sample {
        Sample {
            client_ip: ip.to_owned(),
            country: country.to_owned(),
            user_agent: "curl".to_owned(),
            host: "example.com".to_owned(),
            request: "GET /".to_owned(),
            weight,
        }
    }

    #[test]
    fn log_group_comes_from_the_destination_arn() {
        assert_eq!(
            log_group("arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-app:*"),
            Some("aws-waf-logs-app")
        );
        assert_eq!(
            log_group("arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-app"),
            Some("aws-waf-logs-app")
        );
        assert_eq!(log_group("arn:aws:s3:::aws-waf-logs-bucket"), None);
    }

    #[test]
    fn sample_window_is_clipped_to_the_last_three_hours() {
        let now = at("2026-11-17T12:00:00Z");
        let window = |a: &str, b: &str| Window {
            start: at(a),
            end: at(b),
        };
        assert_eq!(
            sample_window(window("2026-11-16T12:00:00Z", "2026-11-17T12:00:00Z"), now),
            Some((at("2026-11-17T09:00:00Z"), now))
        );
        assert_eq!(
            sample_window(window("2026-11-17T10:00:00Z", "2026-11-17T11:00:00Z"), now),
            Some((at("2026-11-17T10:00:00Z"), at("2026-11-17T11:00:00Z")))
        );
        assert_eq!(
            sample_window(window("2026-11-16T00:00:00Z", "2026-11-16T12:00:00Z"), now),
            None
        );
    }

    #[test]
    fn grouping_sums_weights_and_keeps_the_top_values() {
        let mut samples = vec![
            sample("1.1.1.1", "DE", 10),
            sample("1.1.1.1", "DE", 5),
            sample("2.2.2.2", "US", 20),
        ];
        for n in 0..8 {
            samples.push(sample(&format!("9.9.9.{n}"), "FR", 1));
        }
        let groups = group_samples(&samples);
        assert_eq!(
            groups["client_ip"][..2],
            [
                Weighted {
                    value: "1.1.1.1".to_owned(),
                    weight: 15
                },
                Weighted {
                    value: "2.2.2.2".to_owned(),
                    weight: 20
                },
            ]
            .into_iter()
            .rev()
            .collect::<Vec<_>>()[..]
        );
        assert_eq!(groups["client_ip"].len(), TOP_VALUES);
        assert_eq!(
            groups["country"][0],
            Weighted {
                value: "US".to_owned(),
                weight: 20
            }
        );
        assert_eq!(
            groups["country"][1],
            Weighted {
                value: "DE".to_owned(),
                weight: 15
            }
        );
        assert_eq!(
            groups["user_agent"],
            [Weighted {
                value: "curl".to_owned(),
                weight: 43
            }]
        );
    }

    #[test]
    fn only_request_counts_are_summed() {
        assert!(summed("BlockedRequests"));
        assert!(summed("AllowedRequests"));
        assert!(!summed("SomethingElse"));
    }
}
