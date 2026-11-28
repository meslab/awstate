//! `awstate show`: compact views of an existing snapshot, so a person or an
//! agent does not need `jq` to get one line per metric or per event group.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::Value;

use crate::cli::{ShowArgs, ShowKind};
use crate::report::{fmt_num, template};

const DISTINCT_MESSAGES: usize = 40;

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
    match args.what {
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
            let name = format!(
                "{}/{}/{}",
                resource["service"].as_str().unwrap_or("?"),
                resource["kind"].as_str().unwrap_or("?"),
                resource["id"].as_str().unwrap_or("?")
            );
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
