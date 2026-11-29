//! `awstate show`: compact views of an existing snapshot, so a person or an
//! agent does not need `jq` to get one line per metric or per event group.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::Value;

use crate::cli::{ShowArgs, ShowKind};
use crate::report::{fmt_num, one_line, template};

const DISTINCT_MESSAGES: usize = 40;
const DEFAULT_FINDINGS_FILE: &str = "findings.json";
const SUMMARY_FILE: &str = "summary.md";
const CONNECTION_RESET_MINUTES_SHOWN: usize = 20;
const SAMPLED_VALUES_SHOWN: usize = 3;
const SAMPLED_FIELDS: [&str; 5] = ["client_ip", "country", "user_agent", "host", "request"];
const WAF_ACTION_METRICS: [(&str, &str); 3] = [
    ("blocked", "BlockedRequests"),
    ("allowed", "AllowedRequests"),
    ("counted", "CountedRequests"),
];

/// Which statistic orders the metrics of each resource, highest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SortKey {
    Max,
    P95,
    Avg,
}

impl SortKey {
    fn field(self) -> &'static str {
        match self {
            Self::Max => "max",
            Self::P95 => "p95",
            Self::Avg => "avg",
        }
    }
}

/// Renders the requested view of the snapshot at `args.snapshot`.
///
/// # Errors
///
/// Fails when the directory is not a snapshot or a file in it is unreadable.
pub fn run(args: &ShowArgs) -> Result<String> {
    let manifest = read_json(&args.snapshot.join("manifest.json"))
        .with_context(|| format!("{} is not an awstate snapshot", args.snapshot.display()))?;
    let service = args.service.as_deref();
    match args.what {
        ShowKind::Findings => {
            let file = manifest["findings_file"]
                .as_str()
                .unwrap_or(DEFAULT_FINDINGS_FILE);
            let findings = read_json(&args.snapshot.join(file))?;
            let summary_path = args.snapshot.join(SUMMARY_FILE);
            let summary = std::fs::read_to_string(&summary_path)
                .with_context(|| format!("reading {}", summary_path.display()))?;
            Ok(render_findings(&manifest, &findings, &summary, service))
        }
        ShowKind::Pglog => Ok(render_pglog(&manifest)),
        ShowKind::Waf => render_waf(&manifest, &args.snapshot),
        ShowKind::Metrics => Ok(render_metrics(
            &manifest,
            args.service.as_deref(),
            args.sort,
        )),
        ShowKind::Events => {
            let mut out = String::new();
            for service in services(&manifest, args.service.as_deref()) {
                let Some(file) = service["events_file"].as_str() else {
                    continue;
                };
                let events = read_json(&args.snapshot.join(file))?;
                out.push_str(&render_events(
                    service["service"].as_str().unwrap_or("?"),
                    events.as_array().map_or(&[][..], Vec::as_slice),
                    args.messages,
                ));
            }
            Ok(out)
        }
    }
}

fn read_json(path: &Path) -> Result<Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn services<'a>(manifest: &'a Value, only: Option<&'a str>) -> impl Iterator<Item = &'a Value> {
    manifest["services"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |s| only.is_none_or(|o| s["service"] == o))
}

/// Left-aligns rows into columns separated by two spaces.
fn align(rows: &[Vec<String>]) -> String {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|c| {
            rows.iter()
                .filter_map(|r| r.get(c))
                .map(String::len)
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for row in rows {
        let line: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(c, cell)| format!("{cell:width$}", width = widths[c]))
            .collect();
        let _ = writeln!(out, "{}", line.join("  ").trim_end());
    }
    out
}

/// One line per metric, aggregate series only (per-AZ series dropped):
/// `service/kind/id  metric  avg  max  p95  max_at  datapoints`.
pub fn render_metrics(manifest: &Value, service: Option<&str>, sort: SortKey) -> String {
    let mut rows = Vec::new();
    for svc in services(manifest, service) {
        for resource in svc["resources"].as_array().into_iter().flatten() {
            let mut metrics: Vec<&Value> = resource["metrics"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|m| m["dimensions"].get("AvailabilityZone").is_none())
                .collect();
            let key = |m: &&Value| m["summary"][sort.field()].as_f64().unwrap_or(f64::MIN);
            metrics.sort_by(|a, b| key(b).total_cmp(&key(a)));
            let name = resource_name(resource);
            for m in metrics {
                let s = &m["summary"];
                let num = |field: &str| s[field].as_f64().map_or_else(|| "-".to_owned(), fmt_num);
                let sum = if m["statistic"] == "Sum" {
                    " (sum)"
                } else {
                    ""
                };
                rows.push(vec![
                    name.clone(),
                    format!(
                        "{}{sum}{}",
                        m["name"].as_str().unwrap_or("?"),
                        extra_dimensions(m, resource["id"].as_str().unwrap_or_default())
                    ),
                    num("avg"),
                    num("max"),
                    num("p95"),
                    s["max_at"].as_str().unwrap_or("-").to_owned(),
                    s["datapoints"].as_u64().unwrap_or(0).to_string(),
                ]);
            }
        }
    }
    if rows.is_empty() {
        return "no metrics\n".to_owned();
    }
    rows.insert(
        0,
        [
            "resource", "metric", "avg", "max", "p95", "max_at", "points",
        ]
        .map(str::to_owned)
        .to_vec(),
    );
    align(&rows)
}

/// Dimensions other than those naming the resource itself, as
/// `{key=value,...}`, so series of one metric can be told apart.
fn extra_dimensions(metric: &Value, resource_id: &str) -> String {
    let extra: Vec<String> = metric["dimensions"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| {
            v.as_str()
                .is_some_and(|v| resource_id.split('/').all(|p| p != v))
        })
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default()))
        .collect();
    if extra.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", extra.join(","))
    }
}

/// Events of one service grouped by source type and source, with counts and
/// time ranges; `messages` adds the distinct message templates.
pub fn render_events(service: &str, events: &[Value], messages: bool) -> String {
    let mut out = format!("=== {service}: {} events ===\n", events.len());
    let mut groups: BTreeMap<(String, String), (usize, String, String)> = BTreeMap::new();
    for e in events {
        let key = (
            e["source_type"].as_str().unwrap_or("-").to_owned(),
            e["source"].as_str().unwrap_or("-").to_owned(),
        );
        let time = e["time"].as_str().unwrap_or_default().to_owned();
        let entry = groups.entry(key).or_insert((0, time.clone(), time.clone()));
        entry.0 += 1;
        if time < entry.1 {
            entry.1.clone_from(&time);
        }
        if time > entry.2 {
            entry.2 = time;
        }
    }
    let mut ranked: Vec<_> = groups.into_iter().collect();
    ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    let rows: Vec<Vec<String>> = ranked
        .into_iter()
        .map(|((source_type, source), (count, first, last))| {
            vec![
                count.to_string(),
                source_type,
                source,
                format!("{first} .. {last}"),
            ]
        })
        .collect();
    out.push_str(&align(&rows));

    if messages {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in events {
            *counts
                .entry(template(e["message"].as_str().unwrap_or_default()))
                .or_default() += 1;
        }
        let mut ranked: Vec<_> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.push_str("--- distinct messages (ids and numbers masked) ---\n");
        for (message, count) in ranked.into_iter().take(DISTINCT_MESSAGES) {
            let _ = writeln!(out, "{count:>6}  {message}");
        }
    }
    out.push('\n');
    out
}

fn resource_name(resource: &Value) -> String {
    format!(
        "{}/{}/{}",
        resource["service"].as_str().unwrap_or("?"),
        resource["kind"].as_str().unwrap_or("?"),
        resource["id"].as_str().unwrap_or("?")
    )
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "warning" => 1,
        "info" => 2,
        _ => 3,
    }
}

/// The overview to read before anything else: window, findings most severe
/// first, collection issues, and where each summary.md section starts.
pub fn render_findings(
    manifest: &Value,
    findings: &Value,
    summary: &str,
    service: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "window:   {} to {} UTC, region {}, metric period {}s",
        manifest["window"]["start"].as_str().unwrap_or("?"),
        manifest["window"]["end"].as_str().unwrap_or("?"),
        manifest["region"].as_str().unwrap_or("?"),
        manifest["metric_period_seconds"].as_i64().unwrap_or(0),
    );
    let _ = writeln!(
        out,
        "snapshot: generated {} by awstate {}",
        manifest["generated_at"].as_str().unwrap_or("?"),
        manifest["version"].as_str().unwrap_or("?"),
    );

    let mut selected: Vec<&Value> = findings
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| service.is_none_or(|s| f["service"] == s))
        .collect();
    selected.sort_by_key(|f| severity_rank(f["severity"].as_str().unwrap_or_default()));
    let count = |severity: &str| {
        selected
            .iter()
            .filter(|f| f["severity"] == severity)
            .count()
    };
    let _ = writeln!(
        out,
        "\nfindings: {} critical, {} warning, {} info",
        count("critical"),
        count("warning"),
        count("info")
    );
    let rows: Vec<Vec<String>> = selected
        .iter()
        .map(|f| {
            let field = |k: &str| f[k].as_str().unwrap_or("-").to_owned();
            vec![
                format!("  {}", field("severity")),
                field("service"),
                field("resource"),
                format!("{}: {}", field("check"), one_line(&field("message"))),
            ]
        })
        .collect();
    out.push_str(&align(&rows));

    let issues: Vec<&Value> = manifest["issues"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| {
            service.is_none_or(|s| {
                i["scope"]
                    .as_str()
                    .is_some_and(|scope| scope.split('/').next() == Some(s))
            })
        })
        .collect();
    if issues.is_empty() {
        out.push_str("\ncollection issues: none\n");
    } else {
        let _ = writeln!(
            out,
            "\ncollection issues: {} (data for these is incomplete)",
            issues.len()
        );
        for issue in issues {
            let _ = writeln!(
                out,
                "  {}: {}",
                issue["scope"].as_str().unwrap_or("?"),
                one_line(issue["error"].as_str().unwrap_or_default())
            );
        }
    }

    out.push_str("\nsummary.md sections (line: heading):\n");
    for (index, line) in summary.lines().enumerate() {
        if line.starts_with("## ") || line.starts_with("### ") {
            let _ = writeln!(out, "{:>6}: {line}", index + 1);
        }
    }
    out
}

/// RDS `PostgreSQL` log analysis per instance, from the manifest's
/// `log_analysis`.
pub fn render_pglog(manifest: &Value) -> String {
    let mut out = String::new();
    for resource in services(manifest, Some("rds"))
        .flat_map(|s| s["resources"].as_array().into_iter().flatten())
        .filter(|r| r["log_analysis"].is_object())
    {
        render_one_pglog(&mut out, resource);
    }
    if out.is_empty() {
        return "no PostgreSQL log analysis in this snapshot\n".to_owned();
    }
    out
}

fn render_one_pglog(out: &mut String, resource: &Value) {
    let analysis = &resource["log_analysis"];
    let _ = writeln!(
        out,
        "=== {}: {} lines ===",
        resource_name(resource),
        analysis["lines"].as_u64().unwrap_or(0)
    );

    let per_hour = analysis["lines_per_hour"].as_object();
    if let Some((hour, lines)) = per_hour.into_iter().flatten().max_by(|a, b| {
        let lines = |v: &Value| v.as_u64().unwrap_or(0);
        lines(a.1).cmp(&lines(b.1)).then_with(|| b.0.cmp(a.0))
    }) {
        let _ = writeln!(
            out,
            "busiest hour: {hour} ({} lines)",
            lines.as_u64().unwrap_or(0)
        );
    }

    let resets: Vec<(&String, u64)> = analysis["connection_reset_minutes"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(minute, count)| (minute, count.as_u64().unwrap_or(0)))
        .collect();
    if resets.is_empty() {
        out.push_str("connection reset bursts: none\n");
    } else {
        let total: u64 = resets.iter().map(|(_, c)| c).sum();
        let _ = writeln!(
            out,
            "connection reset bursts: {} minute(s), {total} resets",
            resets.len()
        );
        let shown: Vec<String> = resets
            .iter()
            .take(CONNECTION_RESET_MINUTES_SHOWN)
            .map(|(minute, count)| format!("{minute} ({count})"))
            .collect();
        let more = resets.len().saturating_sub(CONNECTION_RESET_MINUTES_SHOWN);
        let suffix = if more > 0 {
            format!(", ... {more} more")
        } else {
            String::new()
        };
        let _ = writeln!(out, "  {}{suffix}", shown.join(", "));
    }

    for (title, key) in [
        ("top messages", "top_messages"),
        ("rare messages", "rare_messages"),
    ] {
        let messages = analysis[key].as_array().map_or(&[][..], Vec::as_slice);
        if messages.is_empty() {
            continue;
        }
        let _ = writeln!(out, "--- {title} (ids and numbers masked) ---");
        let rows: Vec<Vec<String>> = messages
            .iter()
            .map(|m| {
                let peak = m["peak_hour"].as_str().map_or_else(
                    || "-".to_owned(),
                    |hour| format!("{hour} ({})", m["peak_hour_count"].as_u64().unwrap_or(0)),
                );
                vec![
                    format!("{:>6}", m["count"].as_u64().unwrap_or(0)),
                    m["level"].as_str().unwrap_or("-").to_owned(),
                    peak,
                    one_line(m["message"].as_str().unwrap_or_default()),
                ]
            })
            .collect();
        out.push_str(&align(&rows));
    }
    out.push('\n');
}

/// WAF web ACLs: rule table with request totals per action, and the
/// heaviest sampled values per rule.
///
/// # Errors
///
/// Fails when a sampled-requests file listed in the manifest is unreadable.
pub fn render_waf(manifest: &Value, snapshot: &Path) -> Result<String> {
    let mut out = String::new();
    for resource in services(manifest, Some("waf"))
        .flat_map(|s| s["resources"].as_array().into_iter().flatten())
    {
        let sampled_file = resource["logs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|l| l["source"] == "waf-sampled-requests")
            .and_then(|l| l["file"].as_str());
        let sampled = sampled_file
            .map(|file| read_json(&snapshot.join(file)))
            .transpose()?;
        render_one_waf(&mut out, resource, sampled.as_ref());
    }
    if out.is_empty() {
        return Ok("no WAF web ACLs in this snapshot\n".to_owned());
    }
    Ok(out)
}

fn render_one_waf(out: &mut String, resource: &Value, sampled: Option<&Value>) {
    let details = &resource["details"];
    let destinations: Vec<&str> = details["logging"]["destinations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let logging = if destinations.is_empty() {
        "logging off".to_owned()
    } else {
        format!("logging to {}", destinations.join(", "))
    };
    let _ = writeln!(
        out,
        "=== {}: default {}, {logging} ===",
        resource_name(resource),
        details["default_action"].as_str().unwrap_or("unknown"),
    );

    let total = |rule_metric: &str, metric: &str| {
        waf_rule_total(resource, rule_metric, metric).map_or_else(|| "-".to_owned(), fmt_num)
    };
    let mut rows = vec![
        ["priority", "rule", "action", "metric"]
            .into_iter()
            .chain(WAF_ACTION_METRICS.iter().map(|(label, _)| *label))
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    let mut acl_row = vec![
        "-".to_owned(),
        "(web ACL)".to_owned(),
        "-".to_owned(),
        "ALL".to_owned(),
    ];
    acl_row.extend(WAF_ACTION_METRICS.iter().map(|(_, m)| total("ALL", m)));
    rows.push(acl_row);
    for rule in details["rules"].as_array().into_iter().flatten() {
        let metric = rule["metric"].as_str().unwrap_or("-");
        let mut row = vec![
            rule["priority"]
                .as_i64()
                .map_or_else(|| "-".to_owned(), |p| p.to_string()),
            rule["name"].as_str().unwrap_or("?").to_owned(),
            rule["action"].as_str().unwrap_or("?").to_owned(),
            metric.to_owned(),
        ];
        row.extend(WAF_ACTION_METRICS.iter().map(|(_, m)| total(metric, m)));
        rows.push(row);
    }
    out.push_str(&align(&rows));

    match sampled {
        None => {
            for note in resource["notes"].as_array().into_iter().flatten() {
                if let Some(note) = note.as_str().filter(|n| n.contains("sampled")) {
                    let _ = writeln!(out, "sampled requests: none ({note})");
                }
            }
        }
        Some(sampled) => render_waf_samples(out, sampled),
    }
    out.push('\n');
}

/// Window total of a WAF request metric for one rule (`ALL` for the whole
/// ACL), taken from the series with the fewest dimensions.
fn waf_rule_total(resource: &Value, rule_metric: &str, metric: &str) -> Option<f64> {
    resource["metrics"]
        .as_array()?
        .iter()
        .filter(|m| m["name"] == metric && m["dimensions"]["Rule"] == rule_metric)
        .min_by_key(|m| m["dimensions"].as_object().map_or(0, serde_json::Map::len))
        .and_then(|m| m["summary"]["total"].as_f64())
}

fn render_waf_samples(out: &mut String, sampled: &Value) {
    let _ = writeln!(
        out,
        "sampled requests {} .. {} (weights are estimated requests):",
        sampled["from"].as_str().unwrap_or("?"),
        sampled["to"].as_str().unwrap_or("?")
    );
    for rule in sampled["rules"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "  {} (weight {})",
            rule["rule_metric"].as_str().unwrap_or("?"),
            rule["weight"].as_u64().unwrap_or(0)
        );
        let rows: Vec<Vec<String>> = SAMPLED_FIELDS
            .iter()
            .filter_map(|field| {
                let values: Vec<String> = rule["groups"][*field]
                    .as_array()?
                    .iter()
                    .take(SAMPLED_VALUES_SHOWN)
                    .map(|v| {
                        let value = v["value"].as_str().filter(|s| !s.is_empty()).unwrap_or("-");
                        format!(
                            "{} ({})",
                            one_line(value),
                            v["weight"].as_u64().unwrap_or(0)
                        )
                    })
                    .collect();
                (!values.is_empty()).then(|| vec![format!("    {field}"), values.join(", ")])
            })
            .collect();
        out.push_str(&align(&rows));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;

    fn manifest() -> Value {
        json!({"services": [
            {"service": "rds", "events_file": "rds/events.json", "resources": [{
                "service": "rds", "kind": "instance", "id": "db",
                "metrics": [
                    {"name": "CPUUtilization", "dimensions": {"DBInstanceIdentifier": "db"},
                     "summary": {"avg": 10.0, "max": 40.0, "p95": 20.0, "max_at": "t1", "datapoints": 288}},
                    {"name": "FreeableMemory", "dimensions": {}, "statistic": "Sum",
                     "summary": {"avg": 2.0e9, "max": 3.0e9, "p95": 2.5e9, "max_at": "t2", "datapoints": 288}},
                    {"name": "Req", "dimensions": {"DBInstanceIdentifier": "db", "Rule": "ALL"},
                     "summary": {"avg": 1.0, "max": 5.0, "p95": 1.0, "max_at": "t4", "datapoints": 3}},
                    {"name": "PerAz", "dimensions": {"AvailabilityZone": "a"},
                     "summary": {"avg": 1.0, "max": 99.0, "p95": 1.0, "max_at": "t3", "datapoints": 1}},
                ]}]},
            {"service": "ecs", "resources": []},
        ]})
    }

    #[test]
    fn metrics_are_one_line_each_sorted_and_without_per_az_rows() {
        let out = render_metrics(&manifest(), None, SortKey::Max);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().any(|l| l.contains("Req{Rule=ALL}")));
        assert!(lines[0].starts_with("resource"));
        assert!(lines[1].starts_with("rds/instance/db  FreeableMemory (sum)  2G"));
        assert!(lines[2].contains("CPUUtilization "));
        assert!(lines[3].contains("Req{Rule=ALL}"));
        assert!(!out.contains("PerAz"));

        let by_avg = render_metrics(&manifest(), Some("rds"), SortKey::Avg);
        assert!(by_avg.lines().nth(1).unwrap().contains("FreeableMemory"));
        assert_eq!(
            render_metrics(&manifest(), Some("ecs"), SortKey::Max),
            "no metrics\n"
        );
    }

    #[test]
    fn events_group_by_source_with_ranges_and_templates() {
        let events = vec![
            json!({"time": "2026-11-17T10:00:00Z", "source_type": "ecs-service", "source": "c/web", "message": "started 1 tasks: (task 1f2e)"}),
            json!({"time": "2026-11-17T09:00:00Z", "source_type": "ecs-service", "source": "c/web", "message": "started 2 tasks: (task 9a8b)"}),
            json!({"time": "2026-11-17T11:00:00Z", "source_type": "auto-scaling-group", "source": "g", "message": "Launching"}),
        ];
        let out = render_events("ecs", &events, true);
        assert!(out.starts_with("=== ecs: 3 events ===\n"));
        assert!(out.contains(
            "2  ecs-service         c/web  2026-11-17T09:00:00Z .. 2026-11-17T10:00:00Z"
        ));
        assert!(out.contains("     2  started # tasks: (task #)"));
        assert!(!render_events("ecs", &events, false).contains("distinct messages"));
    }

    #[test]
    fn findings_sort_by_severity_filter_by_service_and_index_sections() {
        let manifest = json!({
            "window": {"start": "2026-11-28T00:00:00Z", "end": "2026-11-29T00:00:00Z"},
            "region": "eu-central-1", "metric_period_seconds": 300,
            "generated_at": "2026-11-29T00:01:00Z", "version": "0.1.3",
            "issues": [
                {"scope": "rds/instance/db logs", "error": "AccessDenied\n  more"},
                {"scope": "ecs/service/c/web", "error": "boom"},
            ],
        });
        let findings = json!([
            {"severity": "info", "service": "rds", "resource": "db", "check": "rds-event", "message": "x"},
            {"severity": "critical", "service": "rds", "resource": "db", "check": "storage-low", "message": "2%\nfree"},
            {"severity": "warning", "service": "ecs", "resource": "c/web", "check": "tasks-stopped", "message": "y"},
        ]);
        let summary = "# AWS state snapshot\n\n## Findings\n\n## rds\n\n### instance db\n";

        let out = render_findings(&manifest, &findings, summary, None);
        assert!(out.starts_with("window:   2026-11-28T00:00:00Z to 2026-11-29T00:00:00Z UTC, region eu-central-1, metric period 300s\n"));
        assert!(out.contains("findings: 1 critical, 1 warning, 1 info"));
        let critical = out.find("storage-low: 2% free").unwrap();
        let warning = out.find("tasks-stopped").unwrap();
        let info = out.find("rds-event").unwrap();
        assert!(critical < warning && warning < info);
        assert!(out.contains("collection issues: 2"));
        assert!(out.contains("  rds/instance/db logs: AccessDenied more\n"));
        assert!(out.contains("     3: ## Findings\n     5: ## rds\n     7: ### instance db\n"));

        let rds = render_findings(&manifest, &findings, summary, Some("rds"));
        assert!(rds.contains("findings: 1 critical, 0 warning, 1 info"));
        assert!(!rds.contains("tasks-stopped"));
        assert!(rds.contains("collection issues: 1"));
        assert!(
            render_findings(&manifest, &findings, summary, Some("waf"))
                .contains("collection issues: none")
        );
    }

    #[test]
    fn pglog_shows_busiest_hour_resets_and_messages() {
        let manifest = json!({"services": [{"service": "rds", "resources": [
            {"service": "rds", "kind": "instance", "id": "db", "log_analysis": {
                "lines": 120,
                "top_messages": [{"level": "LOG", "message": "connection received: host=#", "count": 100, "peak_hour": "2026-11-28T10", "peak_hour_count": 60}],
                "rare_messages": [{"level": "ERROR", "message": "deadlock detected", "count": 1, "peak_hour": "2026-11-28T11", "peak_hour_count": 1}],
                "lines_per_hour": {"2026-11-28T10": 80, "2026-11-28T11": 40},
                "connection_reset_minutes": {"2026-11-28T10:01": 5, "2026-11-28T10:02": 3},
            }},
            {"service": "rds", "kind": "instance", "id": "mysql"},
        ]}]});
        let out = render_pglog(&manifest);
        assert!(out.starts_with("=== rds/instance/db: 120 lines ===\n"));
        assert!(out.contains("busiest hour: 2026-11-28T10 (80 lines)"));
        assert!(out.contains("connection reset bursts: 2 minute(s), 8 resets\n  2026-11-28T10:01 (5), 2026-11-28T10:02 (3)\n"));
        assert!(out.contains("--- rare messages"));
        assert!(out.contains("     1  ERROR  2026-11-28T11 (1)  deadlock detected"));
        assert!(!out.contains("mysql"));
        assert_eq!(
            render_pglog(&json!({"services": []})),
            "no PostgreSQL log analysis in this snapshot\n"
        );
    }

    fn waf_resource(logs: &Value, notes: &Value) -> Value {
        json!({
            "service": "waf", "kind": "web-acl", "id": "app",
            "details": {
                "default_action": "allow",
                "logging": {"destinations": []},
                "rules": [{"priority": 0, "name": "rate", "action": "block", "metric": "rate-m"}],
            },
            "metrics": [
                {"name": "BlockedRequests", "dimensions": {"WebACL": "app", "Rule": "ALL"}, "summary": {"total": 1500.0}},
                {"name": "BlockedRequests", "dimensions": {"WebACL": "app", "Rule": "rate-m"}, "summary": {"total": 1200.0}},
                {"name": "BlockedRequests", "dimensions": {"WebACL": "app", "Rule": "rate-m", "Country": "NL"}, "summary": {"total": 7.0}},
                {"name": "AllowedRequests", "dimensions": {"WebACL": "app", "Rule": "ALL"}, "summary": {"total": 9000.0}},
            ],
            "logs": logs,
            "notes": notes,
        })
    }

    #[test]
    fn waf_tabulates_rules_and_explains_missing_samples() {
        let manifest = json!({"services": [{"service": "waf", "resources": [waf_resource(
            &json!([]),
            &json!(["sampled requests are only available for the last 3 hours, which this window does not reach"]),
        )]}]});
        let out = render_waf(&manifest, Path::new("/nonexistent")).unwrap();
        assert!(out.starts_with("=== waf/web-acl/app: default allow, logging off ===\n"));
        assert!(out.contains("(web ACL)  -       ALL     1500     9000     -"));
        assert!(out.contains("rate       block   rate-m  1200     -        -"));
        assert!(out.contains("sampled requests: none (sampled requests are only available"));
    }

    #[test]
    fn waf_reads_sampled_requests_from_the_snapshot() {
        let dir: PathBuf =
            std::env::temp_dir().join(format!("awstate-show-waf-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("waf/web-acl/app")).unwrap();
        std::fs::write(
            dir.join("waf/web-acl/app/sampled-requests.json"),
            json!({"from": "f", "to": "t", "rules": [{"rule_metric": "rate-m", "weight": 40, "groups": {
                "client_ip": [{"value": "192.0.2.1", "weight": 30}, {"value": "192.0.2.2", "weight": 10}],
                "country": [{"value": "", "weight": 40}],
            }}]})
            .to_string(),
        )
        .unwrap();
        let manifest = json!({"services": [{"service": "waf", "resources": [waf_resource(
            &json!([{"source": "waf-sampled-requests", "file": "waf/web-acl/app/sampled-requests.json"}]),
            &json!([]),
        )]}]});
        let out = render_waf(&manifest, &dir).unwrap();
        assert!(out.contains("sampled requests f .. t"));
        assert!(out.contains("  rate-m (weight 40)\n"));
        assert!(out.contains("    client_ip  192.0.2.1 (30), 192.0.2.2 (10)\n"));
        assert!(out.contains("    country    - (40)\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_reads_a_snapshot_directory() {
        let dir: PathBuf =
            std::env::temp_dir().join(format!("awstate-show-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("rds")).unwrap();
        std::fs::write(dir.join("manifest.json"), manifest().to_string()).unwrap();
        std::fs::write(
            dir.join("rds/events.json"),
            json!([{"time": "t", "source_type": "db-instance", "source": "db", "message": "x"}])
                .to_string(),
        )
        .unwrap();

        let args = |what, service: Option<&str>| ShowArgs {
            what,
            snapshot: dir.clone(),
            service: service.map(str::to_owned),
            sort: SortKey::Max,
            messages: false,
        };
        assert!(
            run(&args(ShowKind::Metrics, None))
                .unwrap()
                .contains("CPUUtilization")
        );
        assert!(
            run(&args(ShowKind::Events, Some("rds")))
                .unwrap()
                .contains("db-instance")
        );
        assert_eq!(run(&args(ShowKind::Events, Some("ecs"))).unwrap(), "");

        let missing = ShowArgs {
            snapshot: dir.join("nope"),
            ..args(ShowKind::Metrics, None)
        };
        assert!(
            run(&missing)
                .unwrap_err()
                .to_string()
                .contains("not an awstate snapshot")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
