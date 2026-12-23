# Alert Archaeology Report

- **Generated:** 2026-12-02 05:49 UTC
- **Mode:** demo (built-in fictional data)
- **Alert definitions:** 25 from 5 input file(s)
- **Stale after:** 730 days without modification
- **Tool:** alert-archaeology 0.1.0

> Built offline from exported files. The tool made no network calls and changed nothing in any monitoring system. Every flag and every keep/fix/drop suggestion is a heuristic starting point: confirm each one with the alert's owner.

## Summary

| Input | File | Alerts | Note |
|---|---|---|---|
| Alertmanager config | demo/alertmanager.yml | - | 5 receivers, 1 time intervals, 1 inhibit rules (used for routing) |
| Prometheus rules | demo/prometheus-rules.yml | 9 | 1 recording rule(s) skipped |
| Grafana alert rules | demo/grafana-alert-rules.json | 4 | - |
| Datadog monitors | demo/datadog-monitors.json | 4 | - |
| Generic CSV | demo/legacy-alerts.csv | 8 | - |

**Severity (normalised):** critical 11, high 5, medium 7, info 1, unknown 1

**Suggested (heuristic):** keep 1, fix 22, drop 2

| Flag | Tag | Alerts | Risk | Why it matters |
|---|---|---|---|---|
| No owner or route | no-owner | 6 | lost | Nobody is clearly responsible. Either it notifies no one, or only a catch-all route sees it, and nobody can say whether it is still needed. |
| Vendor-specific metric names | otel-metric | 21 | breaks | These names change under OpenTelemetry semantic conventions (and often the attributes and units change with them). A rule copied as-is queries a series that no longer exists. |
| Label keys that typically get renamed | labels | 12 | breaks | Filters and groupings on these keys match nothing once resource attributes follow OTel naming. Check how your backend translates them. |
| Unit-sensitive threshold | unit | 9 | breaks | The number is only right in the unit it was written for. OTel uses seconds, bytes and 0-1 ratios; legacy tools often use milliseconds, megabytes and percent. |
| No-data handling | no-data | 18 | breaks | What happens when the data stops is exactly what changes during a migration: renamed metrics look like missing data. |
| Time window, schedule or suppression logic | schedule | 10 | lost | Business hours, mute timings and suppression rules live outside the query and are easy to drop. Each one encodes a decision that needs recording and rebuilding. |
| Non-default (magic) threshold | magic | 11 | lost | Somebody chose this number for a reason, often after an incident. Ask the owner why, and write the reason down before it is reset to a default. |
| Duplicate or near-duplicate query | duplicate | 6 | clean-up | Same or almost the same condition defined more than once. Migrate one and retire the rest, or merge them deliberately. |
| Very old or never modified | stale | 14 | clean-up | Untouched for years. It may still be right, or it may watch something that no longer exists. Ask. |
| Disabled, paused or muted | disabled | 1 | clean-up | Not active today. Migrating it adds noise; dropping it is usually right, but confirm first. |

Risk: **breaks** = a copied rule stops working or fires wrongly; **lost** = knowledge that disappears unless someone writes it down; **clean-up** = noise to retire rather than migrate.

## Prove these first

The 10 most critical alerts, ranked by severity and then by how directly the route reaches a person (pager first). Test each one end to end during the parallel run, before the old platform is switched off. Alerts suggested for drop are left out.

| # | Alert | Source | Severity | Route | Before you test | How to prove it |
|---|---|---|---|---|---|---|
| 1 | [P1] Web CPU high on {{host.name}} | Datadog | critical | @pagerduty-web-oncall @slack-web-alerts | fix first: otel-metric, labels, unit, no-data | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm @pagerduty-web-oncall @slack-web-alerts reaches a person who can acknowledge |
| 2 | AppD Checkout ART | AppDynamics (CSV) | critical | payments-pagerduty | fix first: otel-metric, unit | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm payments-pagerduty reaches a person who can acknowledge |
| 3 | CheckoutErrorRateBusinessHours | Prometheus | critical | payments-pagerduty (pagerduty) | fix first: otel-metric, labels, no-data | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm payments-pagerduty (pagerduty) reaches a person who can acknowledge |
| 4 | CheckoutLatencyHigh | Prometheus | critical | payments-pagerduty (pagerduty) | fix first: otel-metric, labels, no-data | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm payments-pagerduty (pagerduty) reaches a person who can acknowledge |
| 5 | DiskAlmostFull | Prometheus | critical | platform-opsgenie (opsgenie) | fix first: otel-metric, unit, no-data | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm platform-opsgenie (opsgenie) reaches a person who can acknowledge |
| 6 | PaymentsBatchMissing | Prometheus | critical | payments-pagerduty (pagerduty) | fix first: otel-metric, labels | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm payments-pagerduty (pagerduty) reaches a person who can acknowledge; also stop the data once and confirm the no-data alert fires |
| 7 | SolarWinds node down | SolarWinds (CSV) | critical | noc-pager | fix first: otel-metric | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm noc-pager reaches a person who can acknowledge |
| 8 | UIM disk usage /opt | Nimsoft (CSV) | critical | unix-oncall@example.com | fix first: otel-metric, unit, duplicate | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm unix-oncall@example.com reaches a person who can acknowledge |
| 9 | UIM disk usage /var | Nimsoft (CSV) | critical | unix-oncall@example.com | fix first: otel-metric, unit, duplicate | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm unix-oncall@example.com reaches a person who can acknowledge |
| 10 | HostDown | Prometheus | critical | default-email (email, catch-all) | fix first: no-owner, otel-metric, labels, no-data | In the parallel run, trigger the condition on a test target (or a test copy with a lowered threshold) and confirm default-email (email, catch-all) reaches a person who can acknowledge |

## Inventory

One row per alert definition. **Suggested** is a heuristic, not a decision; **Owner to confirm** is the best guess at who should make that decision. Flag tags are explained in the summary table.

| # | Alert | Source | Severity | Owner / route | Threshold | Metrics | Label keys | Flags | Suggested (heuristic) | Owner to confirm |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | HostHighCPU | Prometheus | medium | owner: platform; route: platform-opsgenie (opsgenie) | > 90 | node_cpu_seconds_total | mode, instance | otel-metric, labels, unit, no-data, schedule | fix: map metric names to OTel; rename label keys; rescale the threshold; add a no-data or absence check | platform (label team) |
| 2 | DiskAlmostFull | Prometheus | critical | owner: platform; route: platform-opsgenie (opsgenie) | < 7.5 | node_filesystem_avail_bytes, node_filesystem_size_bytes | mountpoint, fstype | otel-metric, unit, no-data, schedule, magic, duplicate | fix: map metric names to OTel; rescale the threshold; add a no-data or absence check | platform (label team) |
| 3 | HostDown | Prometheus | critical | route: default-email (email, catch-all) | == 0 | up | job | no-owner, otel-metric, labels, no-data | fix: assign an owner and route; map metric names to OTel; rename label keys; add a no-data or absence check | UNASSIGNED: find an owner |
| 4 | NodeMemoryPressure | Prometheus | medium | owner: platform; route: platform-opsgenie (opsgenie) | < 0.1 | node_memory_MemAvailable_bytes, node_memory_MemTotal_bytes | - | otel-metric, no-data, schedule, duplicate | fix: map metric names to OTel; add a no-data or absence check; merge with its near-duplicate | platform (label team) |
| 5 | LowMemory | Prometheus | medium | owner: platform; route: platform-opsgenie (opsgenie) | < 0.15 | node_memory_MemAvailable_bytes, node_memory_MemTotal_bytes | - | otel-metric, no-data, schedule, magic, duplicate | fix: map metric names to OTel; add a no-data or absence check; merge with its near-duplicate | platform (label team) |
| 6 | CheckoutLatencyHigh | Prometheus | critical | owner: payments; route: payments-pagerduty (pagerduty) | > 1.5 | http_request_duration_seconds_bucket | service, env, le | otel-metric, labels, no-data, magic | fix: map metric names to OTel; rename label keys; add a no-data or absence check | payments (label team) |
| 7 | CheckoutErrorRateBusinessHours | Prometheus | critical | owner: payments; route: payments-pagerduty (pagerduty) | > 0.025 | http_requests_total | service, code | otel-metric, labels, no-data, schedule, magic | fix: map metric names to OTel; rename label keys; add a no-data or absence check | payments (label team) |
| 8 | PaymentsBatchMissing | Prometheus | critical | owner: payments; route: payments-pagerduty (pagerduty) | - | up | job | otel-metric, labels, no-data | fix: map metric names to OTel; rename label keys | payments (label team) |
| 9 | PaymentsPodRestarts | Prometheus | info | route: blackhole (no integrations) | > 3 | kube_pod_container_status_restarts_total | namespace | no-owner, otel-metric, labels, no-data | fix: assign an owner and route; map metric names to OTel; rename label keys; add a no-data or absence check | UNASSIGNED: find an owner |
| 10 | API p95 latency | Grafana | high | owner: api; route: contact point api-oncall-pagerduty | > 750 | http_server_duration_milliseconds_bucket | service_name, env, le | otel-metric, labels, unit, no-data, stale | fix: map metric names to OTel; rename label keys; rescale the threshold; add a no-data or absence check | api (label team) |
| 11 | Payments queue depth | Grafana | critical | route: notification policies (not part of this export) | > 1180 | rabbitmq_queue_messages_ready | queue | no-owner, no-data, magic, stale | fix: assign an owner and route | UNASSIGNED: find an owner |
| 12 | Disk /var almost full (Grafana copy) | Grafana | medium | owner: platform; route: contact point platform-email | < 7.5 | node_filesystem_avail_bytes, node_filesystem_size_bytes | mountpoint, fstype | otel-metric, unit, no-data, schedule, magic, duplicate, stale | drop: exact duplicate of 'DiskAlmostFull'; migrate that one | platform (label team) |
| 13 | Legacy cron heartbeat | Grafana | medium | route: notification policies (not part of this export) | > 90000 | cron_last_run_timestamp_seconds | job | no-owner, labels, no-data, stale, disabled | drop: disabled or muted today; drop unless the owner says it still matters | UNASSIGNED: find an owner |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | critical | owner: web; route: @pagerduty-web-oncall @slack-web-alerts | > 92 (warning 85) | system.cpu.user | host, env, service | otel-metric, labels, unit, no-data, magic, stale | fix: map metric names to OTel; rename label keys; rescale the threshold; add a no-data or absence check | web (tag team) |
| 15 | Disk in use /data | Datadog | high | owner: storage; route: @ops-storage@example.com | > 0.88 | system.disk.in_use | host, device | otel-metric, labels, no-data, magic | fix: map metric names to OTel; rename label keys | storage (tag team) |
| 16 | Checkout p99 latency (APM) | Datadog | unknown | route: @slack-payments-alerts | > 2 | trace.http.request | service, env | otel-metric, labels, no-data, schedule | fix: map metric names to OTel; rename label keys; add a no-data or absence check | whoever receives @slack-payments-alerts |
| 17 | Nightly reconciliation did not complete | Datadog | high | none | < 1 | recon.jobs.completed | job | no-owner, labels, no-data, schedule, stale | fix: assign an owner and route; rename label keys | former.engineer@example.com (creator; may have moved on) |
| 18 | UIM disk usage /opt | Nimsoft (CSV) | critical | owner: Unix team; route: unix-oncall@example.com | 92 | 'disk usage' (keyword) | - | otel-metric, unit, magic, duplicate, stale | fix: map metric names to OTel; rescale the threshold; merge with its near-duplicate | Unix team (CSV owner) |
| 19 | UIM disk usage /var | Nimsoft (CSV) | critical | owner: Unix team; route: unix-oncall@example.com | 92 | 'disk usage' (keyword) | - | otel-metric, unit, magic, duplicate, stale | fix: map metric names to OTel; rescale the threshold; merge with its near-duplicate | Unix team (CSV owner) |
| 20 | UIM CPU usage | Nimsoft (CSV) | high | none | 90 | 'cpu usage' (keyword) | - | no-owner, otel-metric, unit, stale | fix: assign an owner and route; map metric names to OTel; rescale the threshold | UNASSIGNED: find an owner |
| 21 | SolarWinds node down | SolarWinds (CSV) | critical | owner: Network ops; route: noc-pager | - | 'reachability' (keyword) | - | otel-metric, stale | fix: map metric names to OTel | Network ops (CSV owner) |
| 22 | SolarWinds interface utilization | SolarWinds (CSV) | medium | owner: Network ops; route: noc-email@example.com | 85 | 'network utilization' (keyword) | - | otel-metric, schedule, stale | fix: map metric names to OTel | Network ops (CSV owner) |
| 23 | AppD Checkout ART | AppDynamics (CSV) | critical | owner: Payments; route: payments-pagerduty | 1200 | 'response time' (keyword) | - | otel-metric, unit, stale | fix: map metric names to OTel; rescale the threshold | Payments (CSV owner) |
| 24 | AppD Checkout errors per minute | AppDynamics (CSV) | high | owner: Payments; route: payments-pagerduty | 37 | 'errors' (keyword) | - | otel-metric, schedule, magic, stale | fix: map metric names to OTel | Payments (CSV owner) |
| 25 | Exchange delivery queue | SolarWinds (CSV) | medium | owner: Messaging; route: msg-team@example.com | 250 | - | - | no-data, stale | keep: keep, but confirm the no-data behaviour; confirm it is still needed | Messaging (CSV owner) |

## Flags in detail

### No owner or route (6)

Nobody is clearly responsible. Either it notifies no one, or only a catch-all route sees it, and nobody can say whether it is still needed.

| # | Alert | Source | Detail |
|---|---|---|---|
| 3 | HostDown | Prometheus | no owner label; only the catch-all route default-email (email, catch-all) receives it |
| 9 | PaymentsPodRestarts | Prometheus | routes to blackhole (no integrations): it notifies no one |
| 11 | Payments queue depth | Grafana | no contact point on the rule and no team/owner label; routing depends on notification policies, which are not in this export |
| 13 | Legacy cron heartbeat | Grafana | no contact point on the rule and no team/owner label; routing depends on notification policies, which are not in this export |
| 17 | Nightly reconciliation did not complete | Datadog | no owner and no notification target (created by former.engineer@example.com) |
| 20 | UIM CPU usage | Nimsoft (CSV) | no owner and no notification target |

### Vendor-specific metric names (21)

These names change under OpenTelemetry semantic conventions (and often the attributes and units change with them). A rule copied as-is queries a series that no longer exists.

| # | Alert | Source | Detail |
|---|---|---|---|
| 1 | HostHighCPU | Prometheus | node_cpu_seconds_total -> system.cpu.time or system.cpu.utilization |
| 2 | DiskAlmostFull | Prometheus | node_filesystem_avail_bytes -> system.filesystem.usage or system.filesystem.utilization; node_filesystem_size_bytes -> system.filesystem.usage or system.filesystem.utilization |
| 3 | HostDown | Prometheus | up -> (no equivalent) |
| 4 | NodeMemoryPressure | Prometheus | node_memory_MemAvailable_bytes -> system.memory.usage or system.memory.utilization; node_memory_MemTotal_bytes -> system.memory.usage or system.memory.utilization |
| 5 | LowMemory | Prometheus | node_memory_MemAvailable_bytes -> system.memory.usage or system.memory.utilization; node_memory_MemTotal_bytes -> system.memory.usage or system.memory.utilization |
| 6 | CheckoutLatencyHigh | Prometheus | http_request_duration_seconds_bucket -> http.server.request.duration |
| 7 | CheckoutErrorRateBusinessHours | Prometheus | http_requests_total -> http.server.request.duration (histogram count) |
| 8 | PaymentsBatchMissing | Prometheus | up -> (no equivalent) |
| 9 | PaymentsPodRestarts | Prometheus | kube_pod_container_status_restarts_total -> k8s.container.restarts |
| 10 | API p95 latency | Grafana | http_server_duration_milliseconds_bucket -> http.server.request.duration |
| 12 | Disk /var almost full (Grafana copy) | Grafana | node_filesystem_avail_bytes -> system.filesystem.usage or system.filesystem.utilization; node_filesystem_size_bytes -> system.filesystem.usage or system.filesystem.utilization |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | system.cpu.user -> system.cpu.utilization |
| 15 | Disk in use /data | Datadog | system.disk.in_use -> system.filesystem.utilization |
| 16 | Checkout p99 latency (APM) | Datadog | trace.http.request -> http.server.request.duration (from spans) |
| 18 | UIM disk usage /opt | Nimsoft (CSV) | 'disk usage' (keyword) -> system.filesystem.utilization or system.filesystem.usage |
| 19 | UIM disk usage /var | Nimsoft (CSV) | 'disk usage' (keyword) -> system.filesystem.utilization or system.filesystem.usage |
| 20 | UIM CPU usage | Nimsoft (CSV) | 'cpu usage' (keyword) -> system.cpu.utilization |
| 21 | SolarWinds node down | SolarWinds (CSV) | 'reachability' (keyword) -> (no host metric: use a synthetic check) |
| 22 | SolarWinds interface utilization | SolarWinds (CSV) | 'network utilization' (keyword) -> system.network.io |
| 23 | AppD Checkout ART | AppDynamics (CSV) | 'response time' (keyword) -> http.server.request.duration |
| 24 | AppD Checkout errors per minute | AppDynamics (CSV) | 'errors' (keyword) -> http.server.request.duration (count, filtered by error.type) |

### Label keys that typically get renamed (12)

Filters and groupings on these keys match nothing once resource attributes follow OTel naming. Check how your backend translates them.

| # | Alert | Source | Detail |
|---|---|---|---|
| 1 | HostHighCPU | Prometheus | instance -> service.instance.id or host.name |
| 3 | HostDown | Prometheus | job -> service.name |
| 6 | CheckoutLatencyHigh | Prometheus | service -> service.name; env -> deployment.environment.name |
| 7 | CheckoutErrorRateBusinessHours | Prometheus | service -> service.name |
| 8 | PaymentsBatchMissing | Prometheus | job -> service.name |
| 9 | PaymentsPodRestarts | Prometheus | namespace -> k8s.namespace.name |
| 10 | API p95 latency | Grafana | env -> deployment.environment.name |
| 13 | Legacy cron heartbeat | Grafana | job -> service.name |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | host -> host.name; env -> deployment.environment.name; service -> service.name |
| 15 | Disk in use /data | Datadog | host -> host.name |
| 16 | Checkout p99 latency (APM) | Datadog | service -> service.name; env -> deployment.environment.name |
| 17 | Nightly reconciliation did not complete | Datadog | job -> service.name |

### Unit-sensitive threshold (9)

The number is only right in the unit it was written for. OTel uses seconds, bytes and 0-1 ratios; legacy tools often use milliseconds, megabytes and percent.

| # | Alert | Source | Detail |
|---|---|---|---|
| 1 | HostHighCPU | Prometheus | threshold 90 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.9); converts units inside the query (*100); keep the same conversion or rescale the threshold |
| 2 | DiskAlmostFull | Prometheus | threshold 7.5 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.075); converts units inside the query (*100); keep the same conversion or rescale the threshold |
| 10 | API p95 latency | Grafana | threshold 750 is in milliseconds; the OTel metric is in seconds (0.75 s) |
| 12 | Disk /var almost full (Grafana copy) | Grafana | threshold 7.5 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.075); converts units inside the query (*100); keep the same conversion or rescale the threshold |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | threshold 92 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.92) |
| 18 | UIM disk usage /opt | Nimsoft (CSV) | threshold 92 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.92) |
| 19 | UIM disk usage /var | Nimsoft (CSV) | threshold 92 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.92) |
| 20 | UIM CPU usage | Nimsoft (CSV) | threshold 90 is a percentage; OTel *.utilization metrics are 0-1 ratios (0.9) |
| 23 | AppD Checkout ART | AppDynamics (CSV) | threshold 1200 is in milliseconds; the OTel metric is in seconds (1.2 s) |

### No-data handling (18)

What happens when the data stops is exactly what changes during a migration: renamed metrics look like missing data.

| # | Alert | Source | Detail |
|---|---|---|---|
| 1 | HostHighCPU | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 2 | DiskAlmostFull | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 3 | HostDown | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 4 | NodeMemoryPressure | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 5 | LowMemory | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 6 | CheckoutLatencyHigh | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 7 | CheckoutErrorRateBusinessHours | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 8 | PaymentsBatchMissing | Prometheus | alerts when data stops (absent() guard). Expect it to fire during cutover gaps and whenever metric or label names change; plan silences for the parallel run and confirm the new rule still alerts on missing data |
| 9 | PaymentsPodRestarts | Prometheus | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 10 | API p95 latency | Grafana | treats no data as OK, so if the metric is renamed or stops arriving it goes quiet with no error. Ask why it was set this way |
| 11 | Payments queue depth | Grafana | alerts when data stops. Expect it to fire during cutover gaps and whenever metric or label names change; plan silences for the parallel run and confirm the new rule still alerts on missing data |
| 12 | Disk /var almost full (Grafana copy) | Grafana | alerts when data stops (raises a NoData alert). Expect it to fire during cutover gaps and whenever metric or label names change; plan silences for the parallel run and confirm the new rule still alerts on missing data |
| 13 | Legacy cron heartbeat | Grafana | keeps its last state when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 15 | Disk in use /data | Datadog | alerts when data stops. Expect it to fire during cutover gaps and whenever metric or label names change; plan silences for the parallel run and confirm the new rule still alerts on missing data |
| 16 | Checkout p99 latency (APM) | Datadog | goes quiet when its series disappears, and it references names that change under OTel: a copied rule would never fire. Add an absence or no-data check |
| 17 | Nightly reconciliation did not complete | Datadog | alerts when data stops. Expect it to fire during cutover gaps and whenever metric or label names change; plan silences for the parallel run and confirm the new rule still alerts on missing data |
| 25 | Exchange delivery queue | SolarWinds (CSV) | treats no data as OK, so if the metric is renamed or stops arriving it goes quiet with no error. Ask why it was set this way |

### Time window, schedule or suppression logic (10)

Business hours, mute timings and suppression rules live outside the query and are easy to drop. Each one encodes a decision that needs recording and rebuilding.

| # | Alert | Source | Detail |
|---|---|---|---|
| 1 | HostHighCPU | Prometheus | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York); suppressed while alertname="HostDown" is firing with the same instance (Alertmanager inhibit rule) |
| 2 | DiskAlmostFull | Prometheus | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York) |
| 4 | NodeMemoryPressure | Prometheus | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York); suppressed while alertname="HostDown" is firing with the same instance (Alertmanager inhibit rule) |
| 5 | LowMemory | Prometheus | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York); suppressed while alertname="HostDown" is firing with the same instance (Alertmanager inhibit rule) |
| 7 | CheckoutErrorRateBusinessHours | Prometheus | time-of-day logic in the query (hour()), evaluated in UTC |
| 12 | Disk /var almost full (Grafana copy) | Grafana | only notifies during Grafana time interval 'business-hours' |
| 16 | Checkout p99 latency (APM) | Datadog | message mentions a time window: "...is slow. Business hours: page the team; nights: Slack only..." |
| 17 | Nightly reconciliation did not complete | Datadog | custom evaluation schedule FREQ=DAILY;BYHOUR=6;BYMINUTE=0 America/New_York |
| 22 | SolarWinds interface utilization | SolarWinds (CSV) | schedule: Mon-Fri 07:00-19:00 |
| 24 | AppD Checkout errors per minute | AppDynamics (CSV) | schedule: Mon-Fri 08:00-18:00 America/New_York |

### Non-default (magic) threshold (11)

Somebody chose this number for a reason, often after an incident. Ask the owner why, and write the reason down before it is reset to a default.

| # | Alert | Source | Detail |
|---|---|---|---|
| 2 | DiskAlmostFull | Prometheus | threshold 7.5: ask the owner why 7.5, and record the reason |
| 5 | LowMemory | Prometheus | threshold 0.15: ask the owner why 0.15, and record the reason |
| 6 | CheckoutLatencyHigh | Prometheus | threshold 1.5: ask the owner why 1.5, and record the reason |
| 7 | CheckoutErrorRateBusinessHours | Prometheus | threshold 0.025; reason recorded: "2.5% is the card processor's SLA penalty line (INC-2291)" |
| 11 | Payments queue depth | Grafana | threshold 1180: ask the owner why 1180, and record the reason |
| 12 | Disk /var almost full (Grafana copy) | Grafana | threshold 7.5: ask the owner why 7.5, and record the reason |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | threshold 92: ask the owner why 92, and record the reason |
| 15 | Disk in use /data | Datadog | threshold 0.88: ask the owner why 0.88, and record the reason |
| 18 | UIM disk usage /opt | Nimsoft (CSV) | threshold 92: ask the owner why 92, and record the reason |
| 19 | UIM disk usage /var | Nimsoft (CSV) | threshold 92: ask the owner why 92, and record the reason |
| 24 | AppD Checkout errors per minute | AppDynamics (CSV) | threshold 37; reason recorded: "37 = 3x normal peak EPM after the 2020 Black Friday incident" |

### Duplicate or near-duplicate query (6)

Same or almost the same condition defined more than once. Migrate one and retire the rest, or merge them deliberately.

| # | Alert | Source | Detail |
|---|---|---|---|
| 2 | DiskAlmostFull | Prometheus | group D1: exact duplicate of 'Disk /var almost full (Grafana copy)' (Grafana) |
| 4 | NodeMemoryPressure | Prometheus | group D2: near-duplicate of 'LowMemory' (Prometheus) |
| 5 | LowMemory | Prometheus | group D2: near-duplicate of 'NodeMemoryPressure' (Prometheus) |
| 12 | Disk /var almost full (Grafana copy) | Grafana | group D1: exact duplicate of 'DiskAlmostFull' (Prometheus) |
| 18 | UIM disk usage /opt | Nimsoft (CSV) | group D3: near-duplicate of 'UIM disk usage /var' (Nimsoft (CSV)) |
| 19 | UIM disk usage /var | Nimsoft (CSV) | group D3: near-duplicate of 'UIM disk usage /opt' (Nimsoft (CSV)) |

### Very old or never modified (14)

Untouched for years. It may still be right, or it may watch something that no longer exists. Ask.

| # | Alert | Source | Detail |
|---|---|---|---|
| 10 | API p95 latency | Grafana | last modified 2024-02-10 (1025 days ago) |
| 11 | Payments queue depth | Grafana | last modified 2021-03-15 (2087 days ago) |
| 12 | Disk /var almost full (Grafana copy) | Grafana | last modified 2023-06-01 (1279 days ago) |
| 13 | Legacy cron heartbeat | Grafana | last modified 2020-01-20 (2507 days ago) |
| 14 | [P1] Web CPU high on {{host.name}} | Datadog | never modified since it was created on 2019-05-02 (2770 days ago) |
| 17 | Nightly reconciliation did not complete | Datadog | never modified since it was created on 2022-01-10 (1786 days ago) |
| 18 | UIM disk usage /opt | Nimsoft (CSV) | never modified since it was created on 2014-06-01 (4567 days ago) |
| 19 | UIM disk usage /var | Nimsoft (CSV) | last modified 2019-07-30 (2682 days ago) |
| 20 | UIM CPU usage | Nimsoft (CSV) | never modified since it was created on 2013-09-20 (4821 days ago) |
| 21 | SolarWinds node down | SolarWinds (CSV) | last modified 2024-11-02 (760 days ago) |
| 22 | SolarWinds interface utilization | SolarWinds (CSV) | never modified since it was created on 2017-04-04 (3529 days ago) |
| 23 | AppD Checkout ART | AppDynamics (CSV) | last modified 2023-03-12 (1361 days ago) |
| 24 | AppD Checkout errors per minute | AppDynamics (CSV) | last modified 2021-05-05 (2037 days ago) |
| 25 | Exchange delivery queue | SolarWinds (CSV) | never modified since it was created on 2016-08-08 (3768 days ago) |

### Disabled, paused or muted (1)

Not active today. Migrating it adds noise; dropping it is usually right, but confirm first.

| # | Alert | Source | Detail |
|---|---|---|---|
| 13 | Legacy cron heartbeat | Grafana | paused in Grafana (isPaused) |

## Duplicate groups

| Group | Kind | Alerts |
|---|---|---|
| D1 | exact | DiskAlmostFull (Prometheus); Disk /var almost full (Grafana copy) (Grafana) |
| D2 | near | NodeMemoryPressure (Prometheus); LowMemory (Prometheus) |
| D3 | near | UIM disk usage /opt (Nimsoft (CSV)); UIM disk usage /var (Nimsoft (CSV)) |

## Questions for owners

Your legacy monitoring is a requirements document. These answers are the requirements: record them next to the new rule (an annotation, a runbook line or a ticket) so the next migration doesn't have to rediscover them.

| Alert | Ask | About | Context |
|---|---|---|---|
| HostHighCPU | platform (label team) | schedule | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York); suppressed while alertname="HostDown" is firing with the same instance (Alertmanager inhibit rule) |
| DiskAlmostFull | platform (label team) | schedule | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York) |
| DiskAlmostFull | platform (label team) | magic | threshold 7.5: ask the owner why 7.5, and record the reason |
| HostDown | UNASSIGNED: find an owner | no-owner | no owner label; only the catch-all route default-email (email, catch-all) receives it |
| NodeMemoryPressure | platform (label team) | schedule | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York); suppressed while alertname="HostDown" is firing with the same instance (Alertmanager inhibit rule) |
| LowMemory | platform (label team) | schedule | muted during 'sunday-maintenance' (weekdays sunday 02:00-04:00 America/New_York); suppressed while alertname="HostDown" is firing with the same instance (Alertmanager inhibit rule) |
| LowMemory | platform (label team) | magic | threshold 0.15: ask the owner why 0.15, and record the reason |
| CheckoutLatencyHigh | payments (label team) | magic | threshold 1.5: ask the owner why 1.5, and record the reason |
| CheckoutErrorRateBusinessHours | payments (label team) | schedule | time-of-day logic in the query (hour()), evaluated in UTC |
| PaymentsPodRestarts | UNASSIGNED: find an owner | no-owner | routes to blackhole (no integrations): it notifies no one |
| API p95 latency | api (label team) | stale | last modified 2024-02-10 (1025 days ago) |
| Payments queue depth | UNASSIGNED: find an owner | no-owner | no contact point on the rule and no team/owner label; routing depends on notification policies, which are not in this export |
| Payments queue depth | UNASSIGNED: find an owner | magic | threshold 1180: ask the owner why 1180, and record the reason |
| Payments queue depth | UNASSIGNED: find an owner | stale | last modified 2021-03-15 (2087 days ago) |
| Disk /var almost full (Grafana copy) | platform (label team) | schedule | only notifies during Grafana time interval 'business-hours' |
| Disk /var almost full (Grafana copy) | platform (label team) | magic | threshold 7.5: ask the owner why 7.5, and record the reason |
| Disk /var almost full (Grafana copy) | platform (label team) | stale | last modified 2023-06-01 (1279 days ago) |
| Legacy cron heartbeat | UNASSIGNED: find an owner | no-owner | no contact point on the rule and no team/owner label; routing depends on notification policies, which are not in this export |
| Legacy cron heartbeat | UNASSIGNED: find an owner | stale | last modified 2020-01-20 (2507 days ago) |
| [P1] Web CPU high on {{host.name}} | web (tag team) | magic | threshold 92: ask the owner why 92, and record the reason |
| [P1] Web CPU high on {{host.name}} | web (tag team) | stale | never modified since it was created on 2019-05-02 (2770 days ago) |
| Disk in use /data | storage (tag team) | magic | threshold 0.88: ask the owner why 0.88, and record the reason |
| Checkout p99 latency (APM) | whoever receives @slack-payments-alerts | schedule | message mentions a time window: "...is slow. Business hours: page the team; nights: Slack only..." |
| Nightly reconciliation did not complete | former.engineer@example.com (creator; may have moved on) | no-owner | no owner and no notification target (created by former.engineer@example.com) |
| Nightly reconciliation did not complete | former.engineer@example.com (creator; may have moved on) | schedule | custom evaluation schedule FREQ=DAILY;BYHOUR=6;BYMINUTE=0 America/New_York |
| Nightly reconciliation did not complete | former.engineer@example.com (creator; may have moved on) | stale | never modified since it was created on 2022-01-10 (1786 days ago) |
| UIM disk usage /opt | Unix team (CSV owner) | magic | threshold 92: ask the owner why 92, and record the reason |
| UIM disk usage /opt | Unix team (CSV owner) | stale | never modified since it was created on 2014-06-01 (4567 days ago) |
| UIM disk usage /var | Unix team (CSV owner) | magic | threshold 92: ask the owner why 92, and record the reason |
| UIM disk usage /var | Unix team (CSV owner) | stale | last modified 2019-07-30 (2682 days ago) |
| UIM CPU usage | UNASSIGNED: find an owner | no-owner | no owner and no notification target |
| UIM CPU usage | UNASSIGNED: find an owner | stale | never modified since it was created on 2013-09-20 (4821 days ago) |
| SolarWinds node down | Network ops (CSV owner) | stale | last modified 2024-11-02 (760 days ago) |
| SolarWinds interface utilization | Network ops (CSV owner) | schedule | schedule: Mon-Fri 07:00-19:00 |
| SolarWinds interface utilization | Network ops (CSV owner) | stale | never modified since it was created on 2017-04-04 (3529 days ago) |
| AppD Checkout ART | Payments (CSV owner) | stale | last modified 2023-03-12 (1361 days ago) |
| AppD Checkout errors per minute | Payments (CSV owner) | schedule | schedule: Mon-Fri 08:00-18:00 America/New_York |
| AppD Checkout errors per minute | Payments (CSV owner) | stale | last modified 2021-05-05 (2037 days ago) |
| Exchange delivery queue | Messaging (CSV owner) | no-data | treats no data as OK, so if the metric is renamed or stops arriving it goes quiet with no error. Ask why it was set this way |
| Exchange delivery queue | Messaging (CSV owner) | stale | never modified since it was created on 2016-08-08 (3768 days ago) |

## OpenTelemetry naming reference used in this report

A small built-in table of common host, system and HTTP metrics. **It is not exhaustive**, and the OpenTelemetry semantic conventions keep evolving: verify each mapping against the semantic conventions version and the receivers (for example hostmetrics, kubeletstats, k8s_cluster) you actually deploy.

| Found in your alerts | Family | OTel equivalent | Note |
|---|---|---|---|
| node_cpu_seconds_total | Prometheus node_exporter | system.cpu.time [s] or system.cpu.utilization [1] | split by cpu.mode |
| node_filesystem_avail_bytes, node_filesystem_size_bytes | Prometheus node_exporter | system.filesystem.usage [By] or system.filesystem.utilization [1] | free/used/reserved split by the state attribute |
| up | Prometheus scrape | (no equivalent) | 'up' exists only for scraped targets; with OTLP push there is no up series, so use an absence or heartbeat check instead |
| node_memory_MemAvailable_bytes, node_memory_MemTotal_bytes | Prometheus node_exporter | system.memory.usage [By] or system.memory.utilization [1] | split by system.memory.state |
| http_request_duration_seconds_bucket | Prometheus client library | http.server.request.duration [s] | status code becomes http.response.status_code |
| http_requests_total | Prometheus client library | http.server.request.duration (histogram count) [s] | request counts come from the duration histogram's count |
| kube_pod_container_status_restarts_total | kube-state-metrics | k8s.container.restarts | k8s_cluster receiver |
| http_server_duration_milliseconds_bucket | OpenTelemetry (older HTTP semconv) | http.server.request.duration [s] | older OTel HTTP metric in milliseconds; current semantic conventions use seconds |
| system.cpu.user | Datadog Agent | system.cpu.utilization [1] | Datadog reports percent (0-100); OTel utilization is a 0-1 ratio split by cpu.mode |
| system.disk.in_use | Datadog Agent | system.filesystem.utilization [1] | - |
| trace.http.request | Datadog APM | http.server.request.duration (from spans) [s] | span-derived metric; under OTel it comes from span metrics or your backend, with different names and attributes |
| disk usage | legacy (keyword match) | system.filesystem.utilization [1] or system.filesystem.usage [By] | - |
| cpu usage | legacy (keyword match) | system.cpu.utilization [1] | - |
| reachability | legacy (keyword match) | (no host metric: use a synthetic check) | no hostmetrics equivalent; use a synthetic or uptime check |
| network utilization | legacy (keyword match) | system.network.io [By] | OTel reports bytes; utilization needs the link speed |
| response time | legacy (keyword match) | http.server.request.duration [s] | AppDynamics-style response times are in milliseconds |
| errors | legacy (keyword match) | http.server.request.duration (count, filtered by error.type) | per-minute counts become a rate over a window |

| Label key | Alerts using it | Typical OTel attribute | Note |
|---|---|---|---|
| env | 4 | deployment.environment.name | deployment.environment is the older, deprecated name |
| host | 2 | host.name | - |
| instance | 1 | service.instance.id or host.name | OTel-to-Prometheus exporters still emit 'instance' (from service.instance.id), with different values |
| job | 4 | service.name | OTel-to-Prometheus exporters set 'job' from service.namespace/service.name |
| namespace | 1 | k8s.namespace.name | - |
| service | 4 | service.name | - |

If the new backend is Prometheus-compatible, OTel names are translated again on the way in: dots become underscores, unit suffixes are added (`system.cpu.utilization` is typically `system_cpu_utilization_ratio`, `http.server.request.duration` becomes `http_server_request_duration_seconds`), `service.name` becomes `job`, `service.instance.id` becomes `instance`, and other resource attributes may only appear on `target_info` unless you promote them. Write the new rules against the names your backend actually stores.

## Methodology

1. **Read.** Each exported file is parsed locally: JSON with the Python standard library, YAML with a small built-in reader for the subset that rule files use. Recording rules are counted and skipped.
2. **Normalise.** Every alert definition becomes one row: name, source, severity (mapped onto critical/high/medium/low/info; bare numbers stay unknown because tools disagree on their order), owner and route, threshold, and the metric names and label keys referenced in its query.
3. **Route.** Prometheus rules are walked through the Alertmanager routing tree using each rule's static labels (honouring `continue`, mute and active time intervals, and inhibit rules). Grafana rules use the rule's contact point; Datadog monitors use the @-handles in the message; CSV rows use the owner and notify columns.
4. **Flag.** Ten heuristics, listed in the summary. Magic thresholds are numbers that are not round defaults (for example 92 or 7.5, but not 90 or 0.95). Duplicates are matched on the normalised query and threshold (exact) or on the same query shape or 90%+ text similarity within the same metric set (near). Staleness uses modification timestamps where the export has them.
5. **Suggest.** drop: disabled or muted, an exact duplicate of a better-owned copy, or old + unowned + low severity. fix: anything that breaks under OTel naming, units or no-data handling, has no owner, or has a near-duplicate to merge. keep: everything else, with any questions to record.
6. **Rank.** "Prove these first" sorts the alerts that are not dropped by severity, then by route (pager, other named route, catch-all or owner only, none).

## Limitations

- It reads definitions, not history. It cannot tell whether an alert ever fired or was acted on, which is the strongest keep/drop signal. Pull firing history from your current tool before you decide.
- The YAML reader handles the subset rule files use; anchors, aliases, tags and merge keys are refused. Convert such files to JSON first (for example `yq -o=json`, or `kubectl get prometheusrules -A -o json`).
- Alertmanager routing is evaluated with each rule's static labels only. Labels that come from the series at runtime (such as `instance` or `job`) are unknown, so matchers on them are treated as empty.
- Grafana notification policies and mute timing definitions are separate objects and are not in the rule export. Datadog downtimes are separate objects (`GET /api/v1/downtime`) and are not read.
- The OTel mapping table is deliberately small and not exhaustive. Legacy CSV rows are matched by keywords, which is approximate.
- Metric names and label keys are extracted with pattern matching, not a full PromQL or Datadog query parser. Unusual queries may be read incompletely.
- Prometheus rule files carry no timestamps. Use your Git history (for example `git log --follow`) to judge their age.
- Magic-threshold, duplicate and stale detection are heuristics. The owner decides.

---

Next step: take the "Prove these first" list into your parallel run, and get an answer from each owner for every question above before the old platform is switched off.

If you want an independent second pair of eyes before cutover, AspectIQ offers a fixed-scope Observability Cutover Check: https://aspectiqops.com/cutover-check
