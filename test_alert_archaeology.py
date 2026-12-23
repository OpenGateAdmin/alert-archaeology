"""Unit tests for alert_archaeology.py. Standard library only.

Run: python -m unittest -v
"""

from __future__ import annotations

import ast
import csv
import datetime as dt
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr

import alert_archaeology as aa

NOW = dt.datetime(2026, 12, 1, 9, 0, tzinfo=dt.timezone.utc)
HERE = os.path.dirname(os.path.abspath(__file__))


def demo_result():
    sources, am = aa.demo_sources()
    alerts, inputs, errors = aa.build_inventory(sources, am)
    return aa.run_checks(alerts, NOW), inputs, errors


def by_name(result, name):
    return next(a for a in result["alerts"] if a.name == name)


def alert(**kw):
    base = dict(name="A", source="csv", tool="CSV", file="x.csv")
    base.update(kw)
    return aa.Alert(**base)


def checked(*alerts):
    return aa.run_checks(list(alerts), NOW)


# --------------------------------------------------------------------------- #
# YAML subset reader
# --------------------------------------------------------------------------- #


class TestYamlSubset(unittest.TestCase):
    def one(self, text):
        docs = aa.parse_yaml_subset(text)
        self.assertEqual(len(docs), 1)
        return docs[0]

    def test_maps_sequences_and_scalars(self):
        d = self.one("a: 1\nb: 2.5\nc: true\nd: ~\ne: hello world\nf:\n  - x\n  - 'y'\n  - \"z\"\n")
        self.assertEqual(d, {"a": 1, "b": 2.5, "c": True, "d": None, "e": "hello world", "f": ["x", "y", "z"]})

    def test_compact_sequence_under_key_and_mapping_items(self):
        d = self.one("groups:\n- name: g\n  rules:\n  - alert: A\n    expr: up == 0\n")
        self.assertEqual(d["groups"][0]["rules"][0], {"alert": "A", "expr": "up == 0"})

    def test_comments_respect_quotes(self):
        d = self.one("channel: '#alerts'   # real comment\nurl: http://x/#frag\n# whole line\n")
        self.assertEqual(d, {"channel": "#alerts", "url": "http://x/#frag"})

    def test_quoted_escapes(self):
        d = self.one('a: "tab\\tquote\\"x\\u00e9"\nb: \'it\'\'s\'\n')
        self.assertEqual(d["a"], 'tab\tquote"xé')
        self.assertEqual(d["b"], "it's")

    def test_quoted_value_with_colon_and_braces(self):
        d = self.one('summary: "CPU {{ $labels.instance }}: high"\n')
        self.assertEqual(d["summary"], "CPU {{ $labels.instance }}: high")

    def test_literal_and_folded_blocks(self):
        d = self.one("a: |\n  line1\n    indented\n  line3\nb: >-\n  one\n  two\n\n  para\nc: done\n")
        self.assertEqual(d["a"], "line1\n  indented\nline3\n")
        self.assertEqual(d["b"], "one two\npara")
        self.assertEqual(d["c"], "done")

    def test_keep_chomping(self):
        d = self.one("a: |+\n  x\n\nb: 1\n")
        self.assertEqual(d["a"], "x\n\n")

    def test_multiline_plain_scalar(self):
        d = self.one("expr: rate(x[5m])\n  > 5\nnext: 1\n")
        self.assertEqual(d["expr"], "rate(x[5m]) > 5")

    def test_flow_collections(self):
        d = self.one("a: [1, 'two', {k: v}]\nb: {x: 1, y: [a, b]}\nc: [\n  p,\n  q\n]\n")
        self.assertEqual(d, {"a": [1, "two", {"k": "v"}], "b": {"x": 1, "y": ["a", "b"]}, "c": ["p", "q"]})

    def test_multiple_documents(self):
        docs = aa.parse_yaml_subset("---\na: 1\n---\nb: 2\n...\n")
        self.assertEqual(docs, [{"a": 1}, {"b": 2}])

    def test_strings_that_look_like_numbers_stay_typed(self):
        d = self.one("a: '42'\nb: 0x1F\nc: 1e3\nd: 02:00\n")
        self.assertEqual(d, {"a": "42", "b": 31, "c": 1000.0, "d": "02:00"})

    def test_anchor_alias_tag_and_merge_are_refused(self):
        for text in ("a: &x 1\nb: *x\n", "a: !!str 1\n", "base: {a: 1}\nx:\n  <<: 1\n"):
            with self.assertRaises(aa.YAMLSubsetError):
                aa.parse_yaml_subset(text)

    def test_error_mentions_json_conversion(self):
        with self.assertRaises(aa.YAMLSubsetError) as ctx:
            aa.parse_yaml_subset("a: &anchor 1\n")
        self.assertIn("JSON", str(ctx.exception))

    def test_bad_indentation_and_duplicates(self):
        with self.assertRaises(aa.YAMLSubsetError):
            aa.parse_yaml_subset("a: 1\n   b: 2\n")
        with self.assertRaises(aa.YAMLSubsetError):
            aa.parse_yaml_subset("a: 1\na: 2\n")
        with self.assertRaises(aa.YAMLSubsetError):
            aa.parse_yaml_subset("a: 'unterminated\n")

    def test_demo_yaml_parses(self):
        self.assertIn("groups", aa.parse_yaml_subset(aa.DEMO_PROMETHEUS)[0])
        self.assertIn("route", aa.parse_yaml_subset(aa.DEMO_ALERTMANAGER)[0])

    def test_parse_documents_prefers_json(self):
        self.assertEqual(aa.parse_documents('{"a": 1}', "x.yml"), [{"a": 1}])
        with self.assertRaises(aa.InputError):
            aa.parse_documents("{bad", "x.json")


# --------------------------------------------------------------------------- #
# Query helpers
# --------------------------------------------------------------------------- #


class TestQueryHelpers(unittest.TestCase):
    def test_promql_metrics_skip_functions_labels_and_durations(self):
        q = 'sum by (job) (rate(http_requests_total{code=~"5..", path="/a/b"}[5m])) / ignoring(code) up offset 1h'
        self.assertEqual(aa.promql_metrics(q), ["http_requests_total", "up"])

    def test_promql_label_keys(self):
        q = 'sum by (le, service) (rate(x_bucket{env="prod", job!="a"}[5m])) and on(instance) y'
        self.assertEqual(aa.promql_label_keys(q), ["env", "job", "le", "service", "instance"])

    def test_promql_threshold_lowest_depth(self):
        self.assertEqual(aa.promql_threshold('(x > 3) * 100 < 7.5'), ("< 7.5", 7.5))
        self.assertEqual(aa.promql_threshold('absent(up{job="a"})'), ("", None))
        self.assertEqual(aa.promql_threshold('x > bool 1e3'), ("> 1e3", 1000.0))

    def test_datadog_helpers(self):
        q = "avg(last_10m):avg:system.cpu.user{env:prod,!service:web} by {host,region} > 92"
        self.assertEqual(aa.dd_metrics(q), ["system.cpu.user"])
        self.assertEqual(aa.dd_label_keys(q), ["host", "region", "env", "service"])
        self.assertEqual(aa.dd_handles("ping @pagerduty-x and @ops@example.com."), ["pagerduty-x", "ops@example.com"])

    def test_severity_normalisation(self):
        for raw, want in (("P1", "critical"), ("Major", "high"), ("warning", "medium"), ("minor", "medium"),
                          ("low", "low"), ("info", "info"), ("3", "unknown"), (None, "unknown")):
            self.assertEqual(aa.normalize_severity(raw), want, raw)

    def test_parse_time(self):
        self.assertEqual(aa.parse_time("2024-01-02T03:04:05Z"), dt.datetime(2024, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc))
        self.assertEqual(aa.parse_time("2024-01-02T03:04:05.123+02:00").hour, 1)
        self.assertEqual(aa.parse_time("2024-01-02").day, 2)
        self.assertEqual(aa.parse_time(1700000000000), aa.parse_time(1700000000))
        self.assertIsNone(aa.parse_time("last tuesday"))
        self.assertIsNone(aa.parse_time(""))

    def test_conventional_values(self):
        for v in (90, 95, 0.9, 200, 1024, 4096, 0.001, 5000):
            self.assertTrue(aa.is_conventional(v), v)
        for v in (92, 7.5, 0.15, 1180, 37, 0.88, 1.5):
            self.assertFalse(aa.is_conventional(v), v)


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #


class TestPrometheusParser(unittest.TestCase):
    def test_rule_file(self):
        alerts, rec = aa.parse_prometheus(aa.parse_yaml_subset(aa.DEMO_PROMETHEUS), "r.yml")
        self.assertEqual(rec, 1)
        self.assertEqual(len(alerts), 9)
        a = next(x for x in alerts if x.name == "CheckoutErrorRateBusinessHours")
        self.assertEqual(a.threshold_value, 0.025)
        self.assertIn("SLA penalty", a.reason)
        self.assertEqual((a.owner, a.owner_basis), ("payments", "label team"))
        self.assertTrue(any("hour()" in s for s in a.schedule))
        b = next(x for x in alerts if x.name == "PaymentsBatchMissing")
        self.assertEqual(b.no_data, "alerting")

    def test_prometheusrule_crd_and_list(self):
        crd = {"apiVersion": "monitoring.coreos.com/v1", "kind": "PrometheusRule",
               "metadata": {"name": "r", "namespace": "mon"},
               "spec": {"groups": [{"name": "g", "rules": [{"alert": "X", "expr": "y > 1"}]}]}}
        alerts, _ = aa.parse_prometheus([{"items": [crd]}], "k.json")
        self.assertEqual(alerts[0].group, "mon/r: g")

    def test_rules_api_response(self):
        doc = {"status": "success", "data": {"groups": [{"name": "g", "rules": [
            {"type": "alerting", "name": "X", "query": "y > 1", "duration": 300, "labels": {}},
            {"type": "recording", "name": "r", "query": "sum(y)"}]}]}}
        alerts, rec = aa.parse_prometheus([doc], "api.json")
        self.assertEqual((alerts[0].name, alerts[0].for_, rec), ("X", "300s", 1))


class TestAlertmanager(unittest.TestCase):
    def setUp(self):
        self.cfg = aa.parse_alertmanager(aa.parse_yaml_subset(aa.DEMO_ALERTMANAGER), "am.yml")

    def test_routing_nested_and_catch_all(self):
        m = aa.am_resolve(self.cfg, {"team": "payments", "severity": "warning"})
        self.assertEqual(m[0]["receiver"], "payments-slack")
        m = aa.am_resolve(self.cfg, {"team": "payments", "severity": "critical"})
        self.assertEqual(m[0]["receiver"], "payments-pagerduty")
        m = aa.am_resolve(self.cfg, {"severity": "critical"})
        self.assertTrue(m[0]["catch_all"])

    def test_continue(self):
        cfg = aa.parse_alertmanager([{"route": {"receiver": "r0", "routes": [
            {"match": {"a": "1"}, "receiver": "r1", "continue": True},
            {"match_re": {"a": "1|2"}, "receiver": "r2"}]}, "receivers": [{"name": "r1"}, {"name": "r2"}]}], "x")
        self.assertEqual([m["receiver"] for m in aa.am_resolve(cfg, {"a": "1"})], ["r1", "r2"])

    def test_matcher_operators(self):
        ms = aa._am_matchers({"matchers": ['a!="x"', 'b=~"y.*"', "c!~z"]})
        self.assertEqual(ms, [("a", "!=", "x"), ("b", "=~", "y.*"), ("c", "!~", "z")])
        self.assertTrue(all(aa._matcher_ok(l, o, v, {"a": "q", "b": "yes", "c": "w"}) for l, o, v in ms))

    def test_blackhole_mute_and_inhibit(self):
        a = alert(name="P", source="prometheus", labels={"severity": "info"})
        aa.apply_alertmanager(a, self.cfg)
        self.assertTrue(a.route_blackhole)
        b = alert(name="H", source="prometheus", labels={"team": "platform", "severity": "warning"})
        aa.apply_alertmanager(b, self.cfg)
        self.assertEqual(b.route_kinds, ["pager"])
        self.assertTrue(any("sunday-maintenance" in s and "02:00-04:00" in s for s in b.schedule))
        self.assertTrue(any("inhibit" in s for s in b.schedule))

    def test_status_api_wrapper(self):
        cfg = aa.parse_alertmanager([{"config": {"original": "route:\n  receiver: x\nreceivers:\n- name: x\n"}}], "s")
        self.assertIn("x", cfg.receivers)

    def test_not_alertmanager(self):
        with self.assertRaises(aa.InputError):
            aa.parse_alertmanager([{"groups": []}], "x")


class TestGrafanaParser(unittest.TestCase):
    def test_provisioning_list(self):
        alerts = aa.parse_grafana([json.loads(aa.DEMO_GRAFANA)], "g.json")
        self.assertEqual(len(alerts), 4)
        api = alerts[0]
        self.assertEqual((api.threshold, api.threshold_value), ("> 750", 750.0))
        self.assertEqual(api.no_data, "ok")
        self.assertEqual(api.route, "contact point api-oncall-pagerduty")
        self.assertIn("pager", api.route_kinds)
        self.assertIn("http_server_duration_milliseconds_bucket", api.metrics)
        cron = alerts[3]
        self.assertFalse(cron.enabled)
        self.assertEqual(cron.no_data, "keep_last")
        nodata = alerts[2]
        self.assertEqual(nodata.no_data, "alerting")
        self.assertTrue(any("business-hours" in s for s in nodata.schedule))

    def test_export_format_and_math_and_range(self):
        doc = {"apiVersion": 1, "groups": [{"name": "grp", "folder": "f", "rules": [
            {"uid": "u", "title": "T", "condition": "B", "data": [
                {"refId": "A", "datasourceUid": "p", "model": {"expr": "x"}},
                {"refId": "B", "datasourceUid": "__expr__", "model": {"type": "math", "expression": "$A > 42"}}]},
            {"uid": "v", "title": "R", "condition": "B", "data": [
                {"refId": "B", "datasourceUid": "__expr__", "model": {"type": "threshold", "conditions": [
                    {"evaluator": {"type": "outside_range", "params": [1, 5]}}]}}]}]}]}
        alerts = aa.parse_grafana([doc], "e.json")
        self.assertEqual((alerts[0].group, alerts[0].threshold_value), ("f/grp", 42.0))
        self.assertEqual(alerts[1].threshold, "outside 1..5")


class TestDatadogParser(unittest.TestCase):
    def test_monitors(self):
        alerts = aa.parse_datadog([json.loads(aa.DEMO_DATADOG)], "d.json")
        cpu, disk, apm, recon = alerts
        self.assertEqual(cpu.severity_raw, "P1")
        self.assertEqual(cpu.threshold, "> 92 (warning 85)")
        self.assertEqual(cpu.owner, "web")
        self.assertIn("pager", cpu.route_kinds)
        self.assertEqual(cpu.label_keys, ["host", "env", "service"])
        self.assertEqual(disk.no_data, "alerting")
        self.assertIn("email", disk.route_kinds)
        self.assertEqual(apm.metrics, ["trace.http.request"])
        self.assertTrue(any("time window" in s for s in apm.schedule))
        self.assertEqual(recon.creator, "former.engineer@example.com")
        self.assertTrue(any("FREQ=DAILY" in s for s in recon.schedule))

    def test_silenced_all_is_disabled(self):
        m = {"name": "x", "query": "avg(last_5m):avg:a.b{*} > 1", "options": {"silenced": {"*": None}}}
        self.assertFalse(aa.parse_datadog([[m]], "d")[0].enabled)


class TestCsvParser(unittest.TestCase):
    def test_demo_csv(self):
        alerts = aa.parse_csv_text(aa.DEMO_CSV, "c.csv")
        self.assertEqual(len(alerts), 8)
        a = alerts[0]
        self.assertEqual((a.tool, a.threshold_value, a.unit_hint, a.owner), ("Nimsoft (CSV)", 92.0, "%", "Unix team"))
        self.assertEqual(a.legacy_terms, ["disk usage"])
        self.assertEqual(alerts[4].schedule, ["schedule: Mon-Fri 07:00-19:00"])
        self.assertEqual(alerts[7].no_data, "ok")
        self.assertIn("Black Friday", alerts[6].reason)

    def test_column_aliases_and_threshold_with_unit(self):
        text = "Alert Name,Condition,Limit,Priority,Team,Disabled\nX,cpu usage %,> 85 %,P2,ops,\n"
        a = aa.parse_csv_text(text, "c.csv")[0]
        self.assertEqual((a.name, a.threshold, a.unit_hint, a.severity_raw, a.owner), ("X", "> 85", "%", "P2", "ops"))

    def test_promql_in_csv(self):
        text = 'name,query\nX,"rate(node_network_receive_bytes_total{host=""a""}[5m]) > 1e6"\n'
        a = aa.parse_csv_text(text, "c.csv")[0]
        self.assertEqual(a.metrics, ["node_network_receive_bytes_total"])
        self.assertEqual(a.label_keys, ["host"])

    def test_missing_name_column(self):
        with self.assertRaises(aa.InputError):
            aa.parse_csv_text("foo,bar\n1,2\n", "c.csv")

    def test_disabled_column(self):
        a = aa.parse_csv_text("name,enabled\nX,false\n", "c.csv")[0]
        self.assertFalse(a.enabled)


class TestBuildInventory(unittest.TestCase):
    def test_errors_are_collected_not_fatal(self):
        alerts, inputs, errors = aa.build_inventory(
            [("prometheus", "bad.yml", "a: &x 1\n"), ("datadog", "empty.json", "[]"),
             ("csv", "ok.csv", "name\nX\n")], ("am.yml", "not: alertmanager\n"))
        self.assertEqual([a.name for a in alerts], ["X"])
        self.assertEqual(sorted(e["file"] for e in errors), ["am.yml", "bad.yml", "empty.json"])

    def test_demo_counts(self):
        result, inputs, errors = demo_result()
        self.assertEqual(errors, [])
        self.assertEqual(len(result["alerts"]), 25)
        self.assertEqual(len(inputs), 5)


# --------------------------------------------------------------------------- #
# Flags (positive and negative for each)
# --------------------------------------------------------------------------- #


class TestFlags(unittest.TestCase):
    def test_no_owner(self):
        r, _, _ = demo_result()
        self.assertIn("catch-all", by_name(r, "HostDown").flag("NO_OWNER").detail)
        self.assertIn("notifies no one", by_name(r, "PaymentsPodRestarts").flag("NO_OWNER").detail)
        self.assertIn("UIM CPU usage", [a.name for a in r["alerts"] if a.flag("NO_OWNER")])
        self.assertIsNone(by_name(r, "CheckoutLatencyHigh").flag("NO_OWNER"))
        r2 = checked(alert(name="P", source="prometheus"))
        self.assertIn("--alertmanager", r2["alerts"][0].flag("NO_OWNER").detail)

    def test_otel_metric(self):
        r, _, _ = demo_result()
        self.assertIn("system.cpu.utilization", by_name(r, "HostHighCPU").flag("OTEL_METRIC").detail)
        self.assertIn("keyword", by_name(r, "UIM CPU usage").flag("OTEL_METRIC").detail)
        self.assertIsNone(by_name(r, "Payments queue depth").flag("OTEL_METRIC"))

    def test_label_rename(self):
        r, _, _ = demo_result()
        d = by_name(r, "[P1] Web CPU high on {{host.name}}").flag("LABEL_RENAME").detail
        # Verify both host and env mappings use the updated name
        self.assertIn("host -> host.name", d)
        self.assertIn("env -> deployment.environment.name", d)
        # Ensure the environment key is also renamed correctly
        self.assertEqual(aa.LABEL_RENAMES["env"][0], "deployment.environment.name")
        self.assertEqual(aa.LABEL_RENAMES["environment"][0], "deployment.environment.name")
        # Verify the note mentions the deprecated name
        self.assertEqual(aa.LABEL_RENAMES["env"][1], "deployment.environment is the older, deprecated name")
        self.assertEqual(aa.LABEL_RENAMES["environment"][1], "deployment.environment is the older, deprecated name")
        self.assertIsNone(by_name(r, "DiskAlmostFull").flag("LABEL_RENAME"))

    def test_unit(self):
        r, _, _ = demo_result()
        self.assertIn("0.92", by_name(r, "[P1] Web CPU high on {{host.name}}").flag("UNIT").detail)
        self.assertIn("1.2 s", by_name(r, "AppD Checkout ART").flag("UNIT").detail)
        self.assertIn("0.75 s", by_name(r, "API p95 latency").flag("UNIT").detail)
        self.assertIn("*100", by_name(r, "DiskAlmostFull").flag("UNIT").detail)
        self.assertIsNone(by_name(r, "Disk in use /data").flag("UNIT"))  # already a ratio
        self.assertIsNone(by_name(r, "CheckoutLatencyHigh").flag("UNIT"))  # already seconds
        mb = checked(alert(query="avg(node_memory_MemAvailable_bytes) / 1024 / 1024 < 512",
                           metrics=["node_memory_MemAvailable_bytes"], threshold_value=512.0))
        self.assertIn("MB", mb["alerts"][0].flag("UNIT").detail)

    def test_no_data(self):
        r, _, _ = demo_result()
        self.assertEqual(by_name(r, "PaymentsBatchMissing").flag("NO_DATA").action, "info")
        self.assertEqual(by_name(r, "API p95 latency").flag("NO_DATA").action, "fix")  # OK + renamed metric
        self.assertEqual(by_name(r, "Exchange delivery queue").flag("NO_DATA").action, "ask")
        self.assertIn("would never fire", by_name(r, "HostHighCPU").flag("NO_DATA").detail)
        quiet = checked(alert(source="prometheus", query="my_app_queue > 3", no_data="silent"))
        self.assertIsNone(quiet["alerts"][0].flag("NO_DATA"))  # no renamed names: not raised

    def test_schedule(self):
        r, _, _ = demo_result()
        for name in ("CheckoutErrorRateBusinessHours", "Disk /var almost full (Grafana copy)",
                     "Checkout p99 latency (APM)", "Nightly reconciliation did not complete",
                     "SolarWinds interface utilization", "HostHighCPU"):
            self.assertEqual(by_name(r, name).flag("SCHEDULE").action, "ask", name)
        self.assertIsNone(by_name(r, "CheckoutLatencyHigh").flag("SCHEDULE"))
        self.assertIsNone(by_name(r, "UIM disk usage /opt").flag("SCHEDULE"))  # 24x7

    def test_magic_threshold(self):
        r, _, _ = demo_result()
        self.assertEqual(by_name(r, "UIM disk usage /opt").flag("MAGIC_THRESHOLD").action, "ask")
        f = by_name(r, "AppD Checkout errors per minute").flag("MAGIC_THRESHOLD")
        self.assertEqual(f.action, "info")
        self.assertIn("Black Friday", f.detail)
        self.assertIsNone(by_name(r, "HostHighCPU").flag("MAGIC_THRESHOLD"))  # 90 is a default

    def test_duplicates(self):
        r, _, _ = demo_result()
        copy = by_name(r, "Disk /var almost full (Grafana copy)")
        self.assertIn("exact duplicate", copy.flag("DUPLICATE").detail)
        self.assertEqual(copy.suggestion, "drop")
        self.assertEqual(by_name(r, "DiskAlmostFull").suggestion, "fix")  # the keeper
        low = by_name(r, "LowMemory").flag("DUPLICATE")
        self.assertIn("near-duplicate of 'NodeMemoryPressure'", low.detail)
        self.assertEqual(low.action, "fix")
        self.assertEqual(by_name(r, "UIM disk usage /opt").dup_group, by_name(r, "UIM disk usage /var").dup_group)
        self.assertIsNone(by_name(r, "HostDown").flag("DUPLICATE"))
        kinds = {g["kind"] for g in r["duplicates"]}
        self.assertEqual(kinds, {"exact", "near"})

    def test_division_is_not_a_path(self):
        self.assertEqual(aa.shape_query("a/b"), "a/b")
        self.assertEqual(aa.shape_query("disk /var/log"), "disk /@")

    def test_stale(self):
        r, _, _ = demo_result()
        self.assertIn("never modified", by_name(r, "Nightly reconciliation did not complete").flag("STALE").detail)
        self.assertIn("last modified 2021-03-15", by_name(r, "Payments queue depth").flag("STALE").detail)
        self.assertIsNone(by_name(r, "Disk in use /data").flag("STALE"))
        self.assertIsNone(by_name(r, "HostHighCPU").flag("STALE"))  # no timestamps in rule files
        fresh = checked(alert(created=NOW - dt.timedelta(days=30), modified=NOW - dt.timedelta(days=30)))
        self.assertIsNone(fresh["alerts"][0].flag("STALE"))

    def test_disabled(self):
        r, _, _ = demo_result()
        cron = by_name(r, "Legacy cron heartbeat")
        self.assertEqual(cron.flag("DISABLED").detail, "paused in Grafana (isPaused)")
        self.assertEqual(cron.suggestion, "drop")
        self.assertIsNone(by_name(r, "HostDown").flag("DISABLED"))

    def test_every_flag_appears_in_demo(self):
        r, _, _ = demo_result()
        for code in aa.FLAG_ORDER:
            self.assertGreater(r["flag_counts"][code], 0, code)


class TestSuggestionsAndRanking(unittest.TestCase):
    def test_suggestions(self):
        r, _, _ = demo_result()
        self.assertEqual(by_name(r, "Exchange delivery queue").suggestion, "keep")
        self.assertTrue(by_name(r, "Exchange delivery queue").suggestion_reason.startswith("keep, but"))
        self.assertEqual(by_name(r, "HostDown").suggestion, "fix")
        old = checked(alert(severity="low", created=dt.datetime(2015, 1, 1, tzinfo=dt.timezone.utc)))
        self.assertEqual(old["alerts"][0].suggestion, "drop")
        clean = checked(alert(owner="ops", owner_basis="CSV owner", route="ops-pager", threshold_value=90.0))
        self.assertEqual((clean["alerts"][0].suggestion, clean["alerts"][0].suggestion_reason),
                         ("keep", "no migration risk found by these checks"))

    def test_owner_to_confirm(self):
        r, _, _ = demo_result()
        self.assertEqual(by_name(r, "HostDown").owner_to_confirm, "UNASSIGNED: find an owner")
        self.assertIn("may have moved on", by_name(r, "Nightly reconciliation did not complete").owner_to_confirm)
        self.assertEqual(by_name(r, "Checkout p99 latency (APM)").owner_to_confirm,
                         "whoever receives @slack-payments-alerts")

    def test_prove_first_order(self):
        r, _, _ = demo_result()
        pf = r["prove_first"]
        self.assertEqual(len(pf), 10)
        self.assertTrue(all(p["severity"] == "critical" for p in pf))
        names = [p["name"] for p in pf]
        self.assertNotIn("Disk /var almost full (Grafana copy)", names)  # dropped
        self.assertLess(names.index("CheckoutLatencyHigh"), names.index("HostDown"))  # pager before catch-all
        self.assertIn("no-data alert fires", next(p for p in pf if p["name"] == "PaymentsBatchMissing")["how"])

    def test_top_limit(self):
        sources, am = aa.demo_sources()
        alerts, _, _ = aa.build_inventory(sources, am)
        self.assertEqual(len(aa.run_checks(alerts, NOW, top=3)["prove_first"]), 3)


# --------------------------------------------------------------------------- #
# Reports and CLI
# --------------------------------------------------------------------------- #


class TestReport(unittest.TestCase):
    def setUp(self):
        self.result, inputs, errors = demo_result()
        self.meta = {"now": NOW, "demo": True, "stale_days": 730, "inputs": inputs, "errors": errors}

    def test_markdown_sections(self):
        md = aa.render_markdown(self.result, self.meta)
        for heading in ("## Summary", "## Prove these first", "## Inventory", "## Flags in detail",
                        "## Duplicate groups", "## Questions for owners", "## Methodology", "## Limitations"):
            self.assertIn(heading, md)
        self.assertIn("Suggested (heuristic)", md)
        self.assertIn("Owner to confirm", md)
        self.assertIn("not exhaustive", md)
        self.assertIn("https://aspectiqops.com/cutover-check", md)
        self.assertIn("2026-12-01 09:00 UTC", md)
        self.assertNotIn("Files not read", md)

    def test_markdown_lists_files_not_read(self):
        meta = dict(self.meta, errors=[{"file": "x.yml", "reason": "bad | pipe"}])
        md = aa.render_markdown(self.result, meta)
        self.assertIn("## Files not read", md)
        self.assertIn("bad \\| pipe", md)

    def test_json(self):
        data = json.loads(aa.render_json(self.result, self.meta))
        self.assertEqual(data["summary"]["alerts"], 25)
        self.assertEqual(len(data["alerts"][0]["flags"][0]), 4)
        self.assertIn("heuristic", data["note"])

    def test_csv_and_injection_guard(self):
        a = alert(name="=HYPERLINK(\"x\")", query="+1", owner="@me")
        out = aa.render_csv(checked(a))
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[0], aa.CSV_COLUMNS)
        self.assertEqual(rows[1][1], "'=HYPERLINK(\"x\")")
        self.assertEqual(rows[1][7], "'@me")
        self.assertEqual(rows[1][-1], "'+1")


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_main(self, argv):
        err = io.StringIO()
        with redirect_stderr(err):
            code = aa.main(argv, now=NOW)
        return code, err.getvalue()

    def test_demo_writes_all_outputs(self):
        md, js, cs = (os.path.join(self.tmp, n) for n in ("r.md", "r.json", "r.csv"))
        code, _ = self.run_main(["--demo", "-o", md, "--json", js, "--csv-out", cs])
        self.assertEqual(code, 0)
        with open(md, encoding="utf-8") as fh:
            self.assertIn("# Alert Archaeology Report", fh.read())
        with open(js, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["summary"]["alerts"], 25)
        with open(cs, encoding="utf-8") as fh:
            self.assertEqual(len(list(csv.reader(fh))), 26)

    def test_reads_files_dirs_and_globs(self):
        src = os.path.join(self.tmp, "in")
        os.makedirs(os.path.join(src, "rules"))
        files = {"rules/a.yml": aa.DEMO_PROMETHEUS, "am.yml": aa.DEMO_ALERTMANAGER, "g.json": aa.DEMO_GRAFANA,
                 "d.json": aa.DEMO_DATADOG, "legacy.csv": aa.DEMO_CSV, "rules/broken.yaml": "a: *alias\n"}
        for rel, text in files.items():
            with open(os.path.join(src, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        out = os.path.join(self.tmp, "out.md")
        code, err = self.run_main(["--prometheus", os.path.join(src, "rules"),
                                   "--alertmanager", os.path.join(src, "am.yml"),
                                   "--grafana", os.path.join(src, "g.json"),
                                   "--datadog", os.path.join(src, "*.json").replace("*.json", "d.json"),
                                   "--csv", os.path.join(src, "*.csv"), "-o", out])
        self.assertEqual(code, 0)
        self.assertIn("broken.yaml", err)
        with open(out, encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("**Alert definitions:** 25 from 5 input file(s)", md)
        self.assertIn("## Files not read", md)

    def test_no_inputs_exits_2(self):
        code, err = self.run_main(["-o", os.path.join(self.tmp, "x.md")])
        self.assertEqual(code, 2)
        self.assertIn("--demo", err)

    def test_missing_input_exits_2(self):
        code, err = self.run_main(["--csv", os.path.join(self.tmp, "nope.csv")])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_refuses_to_overwrite_input(self):
        path = os.path.join(self.tmp, "in.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(aa.DEMO_CSV)
        code, err = self.run_main(["--csv", path, "-o", path])
        self.assertEqual(code, 2)
        self.assertIn("refusing", err)
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), aa.DEMO_CSV)

    def test_bad_numbers_exit_2(self):
        code, _ = self.run_main(["--demo", "--top", "0", "-o", os.path.join(self.tmp, "x.md")])
        self.assertEqual(code, 2)


class TestSafety(unittest.TestCase):
    def test_no_network_modules(self):
        with open(os.path.join(HERE, "alert_archaeology.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        banned = {"socket", "urllib", "http", "ssl", "requests", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                  "asyncio", "subprocess"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [n.name for n in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for n in names:
                self.assertNotIn(n.split(".")[0], banned, n)

    def test_name_is_stephen(self):
        for fn in ("alert_archaeology.py", "README.md"):
            path = os.path.join(HERE, fn)
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    self.assertNotRegex(fh.read(), r"\bSteve\b", fn)


if __name__ == "__main__":
    unittest.main()
