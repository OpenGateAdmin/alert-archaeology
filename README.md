# alert-archaeology

A free, offline inventory of your alert definitions to run **before** a monitoring migration, whether you are moving to OpenTelemetry, to a new backend, or both. It reads exported alert rules from Prometheus and Alertmanager, Grafana, Datadog and a generic CSV (for legacy tools such as Nimsoft/UIM, SolarWinds and AppDynamics), puts them into one table, and flags what is likely to break or be lost if you copy them across as they are. It also suggests which alerts to prove end to end first.

- One Python file, standard library only (Python 3.9+). Nothing to install.
- Offline and read-only. It reads the files you name and writes the reports you ask for. It has no network code at all (see [Safety](#safety-read-only-by-design)).
- No credentials. You export the definitions; the tool never talks to your monitoring systems.
- Writes a Markdown report, plus JSON and CSV if you want them.

See [`sample-report.md`](sample-report.md) for a report built from the built-in demo data.

## Why

Your legacy monitoring is a requirements document. Every alert is a decision somebody once made and paid for: why the disk threshold is 92% and not 90%, why one check only pages during business hours, why another one is muted on Sunday nights, which team actually gets woken up. Almost none of that is written down anywhere except in the alert definitions themselves.

A copy-paste migration loses those decisions quietly. Metric names change under OpenTelemetry semantic conventions, label keys become resource attributes, percentages become 0-1 ratios and milliseconds become seconds, so a rule copied as-is either never fires or fires on the wrong number. Time windows, routing and suppression rules live outside the query and are easy to leave behind. The rules that matter most fail silently, because a renamed metric looks exactly like a quiet system.

The method this tool supports:

1. Export every alert definition, from every tool, into one inventory.
2. Classify each one keep, fix or drop, with a named owner who makes the call.
3. Record the reason behind every non-default value before it is reset to a default.
4. Map legacy metric names and labels onto OpenTelemetry semantic conventions (in the Collector, or in the rewritten rules).
5. Prove each surviving critical alert reaches a person during a parallel run, before the old platform is switched off.

The tool does the first step and drafts the rest. The owners decide.

## What it checks

| # | Flag | What gets flagged |
|---|---|---|
| 1 | No owner or route | No owner label or tag, and no route, or a route that only reaches a catch-all receiver, or a receiver with no integrations (a blackhole). Prometheus rules are resolved through your Alertmanager routing tree. |
| 2 | Vendor-specific metric names | Metric names that change under OTel semantic conventions (node_exporter, cAdvisor, kube-state-metrics, Prometheus client libraries, Micrometer, the Datadog Agent and APM), using a small built-in mapping table. Legacy CSV rows are matched by keyword ("disk usage", "response time", "node down"). The table is **not exhaustive**. |
| 3 | Label keys that get renamed | Filters and groupings on keys such as `host` (`host.name`), `service`/`app`/`job` (`service.name`), `env` (`deployment.environment.name`), `namespace`/`pod`/`container` (`k8s.*`), `region`/`zone` (`cloud.*`). |
| 4 | Unit-sensitive thresholds | Percent thresholds where the OTel metric is a 0-1 ratio, milliseconds where it is seconds, MB/GB where it is bytes, and unit conversions inside the query (`* 100`, `/ 1024`). Shows the rescaled value. |
| 5 | No-data handling | Rules that treat no data as OK, or go quiet or keep their last state when the series disappears, while referencing names that change. Rules that alert on no data are noted too: they will fire during cutover gaps. |
| 6 | Time windows and suppression | Business-hours logic in the query (`hour()`, `day_of_week()`), Alertmanager mute and active time intervals, inhibit rules, Grafana mute timings, Datadog custom schedules and muted scopes, and schedule columns in CSV exports. |
| 7 | Magic thresholds | Thresholds that are not round defaults (92, 7.5, 1180, not 90 or 0.95). Asks the owner why, and shows the reason when the export records one (a `threshold_reason` annotation or a `reason` column). |
| 8 | Duplicates | Exact duplicates (same normalised query and threshold, across tools) and near-duplicates (same query shape, or 90%+ similar within the same metric set). |
| 9 | Stale | Not modified for two years (configurable), or never modified since it was created. |
| 10 | Disabled | Paused in Grafana, muted for all scopes in Datadog, or marked disabled in the CSV. |

Each alert also gets:

- **Suggested (heuristic):** keep, fix or drop, with the reason. Clearly labelled as a suggestion.
- **Owner to confirm:** the owner label or tag, else whoever receives the route, else the creator ("may have moved on"), else UNASSIGNED.

And the report ends with:

- **Prove these first:** the 10 most critical alerts, ranked by severity and then by how directly the route reaches a person (pager first), with what to fix before testing and how to prove it in the parallel run.
- **Questions for owners:** every "ask" in one table, ready to send.
- **OpenTelemetry naming reference** for the names actually found, a methodology note and a limitations section.

## Try it without exporting anything

```bash
python alert_archaeology.py --demo
```

This runs on built-in fictional data for every input type (a Prometheus rule file, an Alertmanager config, Grafana rules, Datadog monitors and a legacy CSV) and writes `alert-archaeology.md`. Nothing is read from disk.

## Exporting your alert definitions

| Source | How to export | Flag |
|---|---|---|
| Prometheus rule files | Use the files from your repo as they are (YAML), or `kubectl get prometheusrules -A -o json`, or save `GET /api/v1/rules` from Prometheus | `--prometheus` |
| Alertmanager | Your `alertmanager.yml`, or save `GET /api/v2/status` (the config is inside it) | `--alertmanager` |
| Grafana | Save `GET /api/v1/provisioning/alert-rules` (or the alert rule export file) | `--grafana` |
| Datadog | Save `GET /api/v1/monitor` | `--datadog` |
| Nimsoft/UIM, SolarWinds, AppDynamics, anything else | A CSV with columns `name, query, threshold, severity, owner, notify, schedule` | `--csv` |

The CSV may also have `tool`, `unit`, `created`, `modified`, `no_data`, `enabled` and `reason` columns, and common header variants are recognised (for example `Alert Name`, `Condition`, `Priority`, `Team`). Use whatever export or report your legacy tool gives you and rename the columns; the `query` column can be free text.

**About YAML.** To stay dependency-free, the tool does not use PyYAML. It has a small built-in reader for the YAML subset that rule files and Alertmanager configs use in practice: mappings, lists, quoted and plain strings, `|` and `>` blocks, flow lists and maps, comments and multiple documents. It never constructs objects. Anchors, aliases, tags and merge keys (`&`, `*`, `!`, `<<`) are refused with a clear message; convert those files to JSON first, for example with `yq -o=json rules.yml > rules.json`. Every input also accepts JSON.

## Usage

```bash
# A rules directory, the Alertmanager config, and a legacy CSV
python alert_archaeology.py --prometheus rules/ --alertmanager alertmanager.yml --csv uim-export.csv

# Everything, with JSON and CSV output as well
python alert_archaeology.py \
  --prometheus rules/*.yml --alertmanager alertmanager.yml \
  --grafana grafana-alert-rules.json --datadog monitors.json \
  --csv uim.csv solarwinds.csv appd.csv \
  -o inventory.md --json --csv-out
```

On Windows PowerShell, put the command on one line or use a backtick for line continuation.

| Option | Default | Meaning |
|---|---|---|
| `--prometheus PATH...` | | Prometheus rule files, PrometheusRule JSON, or a `/api/v1/rules` response. Files, directories and globs. |
| `--alertmanager PATH` | | Alertmanager config used to resolve routes for Prometheus rules |
| `--grafana PATH...` | | Grafana alert rules JSON |
| `--datadog PATH...` | | Datadog monitors JSON |
| `--csv PATH...` | | Generic CSV |
| `--demo` | off | Use built-in fictional data instead of files |
| `-o`, `--output` | `alert-archaeology.md` | Markdown report path |
| `--json [PATH]` | off | Also write JSON (default path `alert-archaeology.json`) |
| `--csv-out [PATH]` | off | Also write the inventory as CSV (default path `alert-archaeology.csv`) |
| `--stale-days N` | 730 | Flag rules not modified for this many days |
| `--top N` | 10 | Size of the "Prove these first" list |
| `-q`, `--quiet` | off | No progress output |

Files that can't be read or parsed are skipped and listed in the report under "Files not read", so one bad file doesn't stop the inventory. A path that doesn't exist is an error (exit code 2).

## Safety: read-only by design

- The tool reads only the files you name and writes only the report files you ask for. It refuses to write a report over one of its input files.
- It contains no network code. It doesn't import `socket`, `urllib`, `http`, `ssl` or any other networking module; a unit test checks the source for this.
- It never connects to Prometheus, Alertmanager, Grafana, Datadog or any other system, and needs no API keys. You run the exports yourself with your own access.
- CSV output is guarded against spreadsheet formula injection (cells starting with `=`, `+`, `-` or `@` are prefixed with `'`).

## Privacy

Everything runs on your machine. The tool has no telemetry or analytics and doesn't phone home. The report contains alert names, queries, team names, routes and sometimes email addresses, so treat it as internal. Alertmanager receivers can contain secrets (API keys, webhook URLs); the tool reads only receiver names and integration types and never copies receiver settings into the report, but the input file itself still contains them.

## Limitations

- It reads definitions, not history. It can't tell whether an alert ever fired or was acted on, which is the strongest keep/drop signal. Pull firing history from your current tool before you decide.
- The OTel mapping table is deliberately small and not exhaustive, and the semantic conventions keep evolving. Verify each mapping against the conventions version and receivers you deploy.
- Metric names and label keys are extracted with pattern matching, not a full PromQL or Datadog query parser. Unusual queries may be read incompletely. Legacy CSV rows are matched by keyword.
- Alertmanager routing uses each rule's static labels only. Labels that come from the series at runtime are unknown.
- Grafana notification policies and mute timing definitions, and Datadog downtimes, are separate objects and are not read.
- Prometheus rule files carry no timestamps, so they are never flagged as stale. Use your Git history.
- The YAML reader handles a subset of YAML; see [About YAML](#exporting-your-alert-definitions).
- Every flag and suggestion is a heuristic. The owner decides.

## Running the tests

```bash
python -m unittest -v
```

The tests cover the YAML reader, every parser and input shape, Alertmanager routing, every flag (positive and negative), duplicates, suggestions, the prove-first ranking, the Markdown, JSON and CSV output, the CLI, and the no-network guarantee.

## After the inventory

Send the "Questions for owners" table to the owners and record every answer next to the new rule: an annotation, a runbook line or a ticket. Then take the "Prove these first" list into your parallel run, and prove each alert reaches a person on the new platform before the old one is switched off.

If you want an independent second pair of eyes, AspectIQ offers a fixed-scope [Observability Cutover Check](https://aspectiqops.com/cutover-check).

## Author and license

Built by **Stephen Ternes**, founder of [AspectIQ](https://aspectiqops.com). He has 20+ years in enterprise monitoring and observability, including the VA Enterprise Command Center (100,000+ endpoints), AppDynamics architecture at Cisco, and hundreds of Nimsoft deployments, and now focuses on OpenTelemetry migrations and AI Operations. [LinkedIn](https://www.linkedin.com/in/stephenternes) · [YouTube](https://www.youtube.com/@StephenTernes)

MIT licensed; see [LICENSE](LICENSE). Issues and pull requests welcome.

Not affiliated with or endorsed by any vendor named here. Prometheus, Alertmanager, Grafana, Datadog, OpenTelemetry, Nimsoft, DX Unified Infrastructure Management, SolarWinds, AppDynamics, Kubernetes, PagerDuty, Opsgenie, Slack and Microsoft Exchange are trademarks of their respective owners.
