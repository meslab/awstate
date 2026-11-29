# awstate

Snapshot the recent state of AWS RDS/Aurora, ElastiCache, EC2 Auto Scaling,
ECS, Application Load Balancers, CloudFront, and WAF into a directory laid out for
analysis by a person or an AI model: inventory, CloudWatch metrics, logs,
service events, CloudTrail configuration changes, and rule-based findings.

```sh
awstate --profile prod --region eu-west-1 --last 6h --format json
```

## Install

### Homebrew

```sh
brew install meslab/tap/awstate
```

Prebuilt bottles cover Apple Silicon on macOS 26 and x86_64 Linux; other
platforms build from source, which needs no extra setup but takes a few
minutes.

### From source

```sh
make install            # release build, stripped, copied to ~/.local/bin
make install PREFIX=/usr/local/bin
```

Requires a recent stable Rust toolchain (edition 2024).

## Usage

```sh
# Last 24h, every service, default output directory ./awstate-<UTC timestamp>
awstate --profile prod

# An incident window, only RDS and ECS, only resources matching "checkout"
awstate --start 2026-11-15T08:00:00Z --end 2026-11-15T11:00:00Z \
  --services rds,ecs --filter checkout -o incident-1115

# Error lines only, no metrics
awstate --last 2h --skip metrics --log-filter-pattern '?ERROR ?FATAL ?deadlock'

# Scheduled run: exit 2 when anything at warning or above is found
awstate --last 24h --fail-on warning --format json > run.json
```

`awstate --help` lists every option. The most useful ones:

| option | default | purpose |
|---|---|---|
| `--last` / `--start`, `--end` | `24h` | time window (RFC 3339 for explicit bounds) |
| `--services` | all | `rds,elasticache,asg,ecs,alb,cloudfront,waf` |
| `--skip` | none | `metrics,logs,events` |
| `--filter` | none | substrings a resource identifier must contain |
| `-o, --output` | `./awstate-<ts>` | snapshot directory |
| `--metric-period` | 300s (≤48h), 3600s | CloudWatch period; multiple of 60 |
| `--max-log-events` | 5000 | events per log group / lines per access log |
| `--max-access-log-bytes` | 64 MiB | S3 access log budget per LB or distribution |
| `--access-log-lines` | `errors` | `errors` (4xx/5xx/unanswered) or `all` |
| `--fail-on` | none | exit 2 at or above `info`/`warning`/`critical` |
| `--format` | `text` | stdout run report: `text` or `json` |

Credentials come from the standard AWS chain (`--profile`, `AWS_PROFILE`,
SSO, environment, instance role). The run fails fast, with exit code 3 and
before creating the output directory, if they cannot be loaded; for SSO,
run `aws sso login` first. CloudFront metrics, logs, and
CloudTrail events are read from us-east-1 regardless of `--region`.

Without `--profile`, `AWS_PROFILE`, or `AWS_ACCESS_KEY_ID`, and when run
from a terminal, awstate lists the profiles in `~/.aws/config` and
`~/.aws/credentials` (or `AWS_CONFIG_FILE` / `AWS_SHARED_CREDENTIALS_FILE`)
in a menu: `awstate*` profiles first, then prod/production, stg/staging,
controlplane/backplane/cp/bp, dev/qa, then the rest. Move with ↑/↓, pick
with Enter; Esc or `q` keeps the default chain. Non-interactive runs (cron,
pipes) are never prompted.

### Inspecting a snapshot

`awstate show` prints compact views of an existing snapshot, without `jq`:

```sh
awstate show findings awstate-20261120T101500Z
awstate show metrics awstate-20261120T101500Z --service rds --sort p95
awstate show events awstate-20261120T101500Z --service ecs --messages
awstate show pglog awstate-20261120T101500Z
awstate show waf awstate-20261120T101500Z
```

- `findings`: window, every finding most severe first, collection issues,
  and the line number of each `summary.md` heading (for `sed -n`).
  `--service` narrows findings and issues.
- `metrics`: one line per metric (avg, max, p95, when the max occurred,
  datapoints; per-AZ series dropped).
- `events`: events grouped by source with counts and time ranges;
  `--messages` adds the distinct message templates.
- `pglog`: per RDS PostgreSQL instance, the busiest hour, `Connection reset
  by peer` bursts by minute, and the top and rare masked messages with
  their peak hour.
- `waf`: per web ACL, default action, logging destination, each rule with
  its blocked/allowed/counted totals, and the heaviest sampled client IPs,
  countries, user agents, hosts, and requests per rule (by summed weight).

### Profiles

```sh
awstate profiles                               # name and region, menu order
awstate profiles --prefix awstate-collector-
awstate profiles --check prod && echo configured
```

A `--profile` that is not in the shared files is rejected before any AWS
call.

### Exit codes

| code | meaning |
|---|---|
| 0 | success |
| 1 | error (bad arguments, unknown profile, unwritable output, ...) |
| 2 | `--fail-on` threshold reached |
| 3 | AWS credentials could not be loaded (e.g. expired SSO session); log in and rerun |

## Output

The command prints a run report to stdout; progress logging goes to stderr,
so `--format json` output can be piped straight into `jq` or an agent.

```
snapshot:   awstate-20261120T101500Z
window:     2026-11-19T10:15:00Z to 2026-11-20T10:15:00Z UTC, region eu-west-1, metric period 300s
read first: awstate-20261120T101500Z/summary.md
findings:   awstate-20261120T101500Z/findings.json
manifest:   awstate-20261120T101500Z/manifest.json

services:
  rds     2 resources     14 events
  ecs     5 resources    310 events

findings: 1 critical, 2 warning, 4 info
  critical  rds  db-1  storage-low: ...
  warning   ecs  main/api  tasks-stopped: ...

collection issues: 1 (data for these is incomplete)
  rds/instance/db-1 logs: AccessDenied ...
```

The JSON form has the same content: `snapshot_dir`, `read_first`,
`findings_file`, `manifest_file`, `region`, `window`,
`metric_period_seconds`, `services`, `finding_counts`, `findings` (critical
and warning only, at most 50), `findings_omitted`, and `collection_issues`.

The snapshot directory:

```
summary.md                        start here: findings, per-resource metric tables, grouped events
findings.json                     every finding, most severe first
manifest.json                     window, resources, details, metric summaries, file paths, issues
<service>/events.json             service events and CloudTrail changes
<service>/<kind>/<id>/metrics.json  full time series per metric
<service>/<kind>/<id>/logs/*.log    CloudWatch Logs, RDS log files, S3 access logs
waf/web-acl/<name>/sampled-requests.json  weighted top IPs, countries, user agents, hosts, URIs per rule
```

`summary.md` opens with a `Sections` list giving the line number of every
heading, so one part can be read with `sed -n 'START,ENDp'`.

All paths inside the snapshot are relative to its root. In `metrics.json`
each series has `columns` (`time, avg, min, max`, or `time, sum, min, max`
for count-like metrics fetched as sums) and one `rows` entry per period.
Metrics are discovered with `ListMetrics`, so every metric a resource
publishes is included, not a fixed list.

For RDS PostgreSQL, `manifest.json` also carries a `log_analysis` per
resource: log messages with ids and numbers masked, counted (top 25, plus
those seen at most three times), lines per hour, and minutes with bursts of
`Connection reset by peer`.

WAF covers CloudFront-scope web ACLs (us-east-1): rules and actions, logging
destination, request metrics per rule, the ACL's log group, and samples of
what each rule matched. WAF only keeps samples for three hours, so a window
that ends earlier gets none.

Snapshots can contain database and access logs; `/awstate-*/` is
git-ignored.

## Findings

Conservative rule-based checks over the collected data, meant to point at
where to look rather than replace analysis. Each finding has a `severity`
(`info`, `warning`, `critical`), `service`, `resource`, a stable `check`
name, and a `message`. Examples:

- any resource: `cpu-high`
- RDS: `storage-low`, `swap-sustained`, `cpu-credits-exhausted`,
  `connections-dropped`, `backups-disabled`, `rds-event`
- ElastiCache: `memory-high`, `evictions`
- Auto Scaling: `instances-unhealthy`, `capacity-below-desired`,
  `status-check-failed`, `scaling-failed`, `spot-interruptions`
- ECS: `tasks-below-desired`, `task-start-failures`, `tasks-stopped`,
  `deployment-failed`, `circuit-breaker-disabled`, `image-missing`,
  `mutable-image-tag`
- ALB: `targets-unhealthy`, `target-group-empty`, `connections-rejected`,
  `target-connection-errors`, `elb-5xx`, `target-5xx`
- CloudFront: `error-rate-5xx`, `error-rate-4xx` (judged only over periods
  with at least 20 requests; a spike on fewer is reported as info with its
  request count)
- WAF: `waf-block-share`, `waf-logging-off`
- RDS PostgreSQL: `pg-log-cluster` (an error message mostly within one hour)
- Across services, from events and metric series:
  - `churn-replacement`: instances replaced after a Spot interruption or
    instance refresh, with the ECS task stops, drains, and starts that
    followed. ECS `tasks-below-desired`, `tasks-stopped`, and
    `task-start-failures` warnings on services it affected are demoted to
    info and say why.
  - `edge-origin-gap`: CloudFront saw at least three times the requests the
    load balancers did, and many were 4xx (cache or WAF 403s, not the app).
  - `cf-origin-tls`: CloudFront 5xx in the same periods as ALB
    `ClientTLSNegotiationErrorCount`, with no 5xx from the load balancer
    itself (failed CloudFront to origin TLS).
  - `connection-resets-task-stop`: PostgreSQL `Connection reset by peer`
    bursts within two minutes of an ECS task stop or deployment.
- `collection-incomplete` when some data could not be collected

Thresholds are constants at the top of `src/findings.rs`.

## IAM

`iam-policy.json` is a read-only policy covering everything the tool calls:
CloudWatch metrics and logs, RDS, ElastiCache, Auto Scaling, ECS, ECR,
ELB, CloudFront, WAF (`ListWebACLs`, `GetWebACL`, `GetSampledRequests`,
`GetLoggingConfiguration`), CloudTrail `LookupEvents`, and `s3:GetObject`/`ListBucket`
for access logs (plus `GetBucketLocation`). Missing permissions are not fatal; the affected parts are
listed as collection issues.

## Development

```sh
make format lint test
```

## License

[MIT](LICENSE)
