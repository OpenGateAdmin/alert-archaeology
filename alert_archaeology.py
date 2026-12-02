#!/usr/bin/env python3
"""
alert-archaeology -- inventory your alert definitions before a monitoring migration,
and flag what is likely to break or be lost.

Every legacy alert is a requirement somebody once paid for: a threshold chosen after an
incident, a business-hours window, a route to the one team that knows the system. When
you move to OpenTelemetry or a new backend, a copy-paste migration silently breaks or
drops much of that. This script reads exported alert definitions from Prometheus and
Alertmanager, Grafana, Datadog and a generic CSV (for legacy tools such as Nimsoft/UIM,
SolarWinds and AppDynamics), builds one inventory, and flags what needs an owner's
attention before cutover. It also picks the alerts to prove end to end first.

Safety: offline and read-only by design. It only reads the files you name and writes
the report files you ask for. It contains no network code at all (no socket, urllib or
http imports; a unit test enforces this), needs no credentials, and has no telemetry.

Standard library only. Python 3.9+.

Author: Stephen Ternes / AspectIQ (https://aspectiqops.com)
License: MIT
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import difflib
import glob
import io
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Tuple

__version__ = "0.1.0"

DEFAULT_OUTPUT = "alert-archaeology.md"
DEFAULT_JSON = "alert-archaeology.json"
DEFAULT_CSV = "alert-archaeology.csv"
DEFAULT_STALE_DAYS = 730
DEFAULT_TOP = 10
MAX_ROWS = 500

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
SEV_RANK = {s: n for n, s in enumerate(SEVERITIES)}

FOOTER = (
    "Next step: take the \"Prove these first\" list into your parallel run, and get an answer from each "
    "owner for every question above before the old platform is switched off.\n"
    "\n"
    "If you want an independent second pair of eyes before cutover, AspectIQ offers a fixed-scope "
    "Observability Cutover Check: https://aspectiqops.com/cutover-check"
)


class InputError(ValueError):
    """An input file could not be understood."""


# --------------------------------------------------------------------------- #
# Minimal YAML reader (a safe subset; no PyYAML dependency)
# --------------------------------------------------------------------------- #
#
# Supports what alert rule files and Alertmanager configs use in practice: block
# mappings and sequences, plain / single-quoted / double-quoted scalars, literal (|)
# and folded (>) block scalars with chomping indicators, multi-line plain scalars,
# single- and multi-line flow collections ([a, b], {a: b}), comments and multiple
# documents (---). It never constructs objects: values are only dicts, lists,
# strings, numbers, booleans and None. Anchors, aliases, tags and complex keys are
# refused with a clear error; convert such files to JSON first.


class YAMLSubsetError(InputError):
    """The YAML uses a feature outside the supported subset, or is malformed."""


_PLAIN_KEY = r"[^\s'\"\[\]{},#&*!|>%@`-][^#]*?|-[^\s#][^#]*?"
_KEY_RE = re.compile(r"""^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|(%s))\s*:(?=\s|$)""" % _PLAIN_KEY)
_QUOTE_START = set(" \t[{,:=~(")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "/": "/", " ": " ",
            "b": "\b", "f": "\f", "e": "\x1b", "a": "\x07", "v": "\v"}
_INT_RE = re.compile(r"[-+]?[0-9]+$")
_FLOAT_RE = re.compile(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")


def _strip_comment(s: str) -> str:
    """Remove a trailing '# comment', respecting quoted strings."""
    q = None
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if q == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                q = None
        elif q == "'":
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    i += 2
                    continue
                q = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in _QUOTE_START):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
        i += 1
    return s.rstrip()


def _read_quoted(s: str, start: int = 0) -> Optional[Tuple[str, int]]:
    """Parse a quoted scalar starting at s[start]. Returns (value, end) or None if unterminated."""
    q = s[start]
    out: List[str] = []
    i, n = start + 1, len(s)
    while i < n:
        ch = s[i]
        if q == '"':
            if ch == "\\" and i + 1 < n:
                nx = s[i + 1]
                try:
                    if nx == "x" and i + 3 < n:
                        out.append(chr(int(s[i + 2:i + 4], 16)))
                        i += 4
                        continue
                    if nx == "u" and i + 5 < n:
                        out.append(chr(int(s[i + 2:i + 6], 16)))
                        i += 6
                        continue
                except ValueError:
                    raise YAMLSubsetError("invalid escape sequence in %r" % s)
                out.append(_ESCAPES.get(nx, "\\" + nx))
                i += 2
                continue
            if ch == '"':
                return "".join(out), i + 1
        elif ch == "'":
            if i + 1 < n and s[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    return None


def _coerce(s: str) -> Any:
    """YAML 1.2 core-schema scalar resolution for plain (unquoted) scalars."""
    if s in ("", "~", "null", "Null", "NULL"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if _INT_RE.match(s):
        return int(s)
    if re.match(r"0x[0-9a-fA-F]+$", s):
        return int(s, 16)
    if _FLOAT_RE.match(s):
        return float(s)
    low = s.lower()
    if low in (".inf", "+.inf"):
        return float("inf")
    if low == "-.inf":
        return float("-inf")
    if low == ".nan":
        return float("nan")
    return s


def _flow_balanced(text: str) -> bool:
    depth, q, i = 0, None, 0
    while i < len(text):
        ch = text[i]
        if q:
            if q == '"' and ch == "\\":
                i += 2
                continue
            if ch == q:
                q = None
        elif ch in "\"'" and (i == 0 or text[i - 1] in _QUOTE_START):
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1
    return depth <= 0 and q is None


class _Flow:
    """Parser for flow collections: [a, "b"], {k: v}."""

    def __init__(self, text: str, line: int):
        self.s, self.p, self.line = text, 0, line

    def err(self, msg: str):
        raise YAMLSubsetError("line %d: %s" % (self.line, msg))

    def ws(self):
        while self.p < len(self.s) and self.s[self.p] in " \t\r\n":
            self.p += 1

    def peek(self) -> str:
        return self.s[self.p] if self.p < len(self.s) else ""

    def parse(self) -> Any:
        v = self.value(False)
        self.ws()
        rest = self.s[self.p:].strip()
        if rest and not rest.startswith("#"):
            self.err("unexpected text after flow collection: %r" % rest)
        return v

    def value(self, key: bool) -> Any:
        self.ws()
        c = self.peek()
        if c == "[":
            self.p += 1
            out: List[Any] = []
            while True:
                self.ws()
                if self.peek() == "]":
                    self.p += 1
                    return out
                out.append(self.value(False))
                self.ws()
                c = self.peek()
                if c == ",":
                    self.p += 1
                elif c == "]":
                    self.p += 1
                    return out
                else:
                    self.err("expected ',' or ']' in flow sequence")
        if c == "{":
            self.p += 1
            obj: Dict[str, Any] = {}
            while True:
                self.ws()
                if self.peek() == "}":
                    self.p += 1
                    return obj
                k = self.value(True)
                self.ws()
                v = None
                if self.peek() == ":":
                    self.p += 1
                    v = self.value(False)
                obj["" if k is None else str(k)] = v
                self.ws()
                c = self.peek()
                if c == ",":
                    self.p += 1
                elif c == "}":
                    self.p += 1
                    return obj
                else:
                    self.err("expected ',' or '}' in flow mapping")
        if c and c in "\"'":
            r = _read_quoted(self.s, self.p)
            if r is None:
                self.err("unterminated quoted string")
            self.p = r[1]
            return r[0]
        if c and c in "&*!":
            self.err("anchors, aliases and tags are not supported")
        start, q = self.p, None
        while self.p < len(self.s):
            ch = self.s[self.p]
            if q:
                if ch == q:
                    q = None
            elif ch in "\"'" and self.p > start:
                q = ch
            elif ch in ",]}":
                break
            elif key and ch == ":" and (self.p + 1 >= len(self.s) or self.s[self.p + 1] in " ,]}"):
                break
            self.p += 1
        return _coerce(self.s[start:self.p].strip())


class _YamlDoc:
    """Indentation-based parser for one YAML document."""

    def __init__(self, lines: List[str], first_no: int):
        self.L: List[List[Any]] = []
        for k, raw in enumerate(lines):
            body = raw.lstrip(" ")
            if body[:1] == "\t" and body.strip():
                raise YAMLSubsetError("line %d: tabs are not allowed for indentation" % (first_no + k))
            self.L.append([first_no + k, len(raw) - len(body), body, raw])
        self.i = 0

    @staticmethod
    def _blank(ln: List[Any]) -> bool:
        t = ln[2].strip()
        return not t or t.startswith("#")

    @staticmethod
    def _is_seq(text: str) -> bool:
        return text == "-" or text.startswith("- ")

    def _err(self, ln: List[Any], msg: str):
        raise YAMLSubsetError("line %d: %s" % (ln[0], msg))

    def _peek(self) -> Optional[List[Any]]:
        while self.i < len(self.L) and self._blank(self.L[self.i]):
            self.i += 1
        return self.L[self.i] if self.i < len(self.L) else None

    def document(self) -> Any:
        ln = self._peek()
        if ln is None:
            return None
        v = self._node()
        ln = self._peek()
        if ln is not None:
            self._err(ln, "unexpected content (check the indentation)")
        return v

    def _node(self) -> Any:
        ln = self._peek()
        text = _strip_comment(ln[2])
        if self._is_seq(text):
            return self._seq(ln[1])
        if _KEY_RE.match(text):
            return self._map(ln[1])
        self.i += 1
        return self._inline(text, ln, ln[1] - 1)

    def _map(self, indent: int) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        while True:
            ln = self._peek()
            if ln is None or ln[1] < indent:
                return out
            if ln[1] > indent:
                self._err(ln, "unexpected indentation")
            text = _strip_comment(ln[2])
            if self._is_seq(text):
                self._err(ln, "a list item is not allowed here (check the indentation)")
            m = _KEY_RE.match(text)
            if not m:
                self._err(ln, "expected 'key: value'")
            if m.group(1) is not None:
                key = _read_quoted('"%s"' % m.group(1))[0]  # type: ignore[index]
            elif m.group(2) is not None:
                key = m.group(2).replace("''", "'")
            else:
                key = m.group(3).strip()
            if key == "<<":
                self._err(ln, "merge keys (<<) are not supported; convert the file to JSON")
            if key in out:
                self._err(ln, "duplicate key %r" % key)
            rest = text[m.end():].strip()
            self.i += 1
            out[key] = self._value(rest, ln, indent)

    def _value(self, rest: str, ln: List[Any], indent: int) -> Any:
        if rest:
            return self._inline(rest, ln, indent)
        nxt = self._peek()
        if nxt is None:
            return None
        if nxt[1] > indent:
            return self._node()
        if nxt[1] == indent and self._is_seq(_strip_comment(nxt[2])):
            return self._seq(indent)
        return None

    def _seq(self, indent: int) -> List[Any]:
        out: List[Any] = []
        while True:
            ln = self._peek()
            if ln is None or ln[1] < indent:
                return out
            if ln[1] > indent:
                self._err(ln, "unexpected indentation")
            text = _strip_comment(ln[2])
            if not self._is_seq(text):
                return out
            rest = text[1:].lstrip(" ")
            if not rest:
                self.i += 1
                nxt = self._peek()
                out.append(self._node() if nxt is not None and nxt[1] > indent else None)
                continue
            col = indent + len(text) - len(rest)
            if self._is_seq(rest) or _KEY_RE.match(rest):
                ln[1], ln[2] = col, rest  # re-read this line as a nested node starting at `col`
                out.append(self._node())
            else:
                self.i += 1
                out.append(self._inline(rest, ln, indent))

    def _inline(self, rest: str, ln: List[Any], parent: int) -> Any:
        c = rest[0]
        if c in "&*!":
            self._err(ln, "anchors, aliases and tags (&, *, !) are not supported by the built-in YAML reader; "
                          "convert the file to JSON first (for example: yq -o=json file.yml > file.json)")
        if c in "|>":
            m = re.match(r"^([|>])([+-]?)([1-9]?)([+-]?)$", rest)
            if not m:
                self._err(ln, "unsupported block scalar header %r" % rest)
            return self._block(m.group(1), m.group(2) or m.group(4), int(m.group(3) or 0), parent)
        if c in "[{":
            text = rest
            while not _flow_balanced(text):
                if self.i >= len(self.L):
                    self._err(ln, "unterminated flow collection")
                text += " " + _strip_comment(self.L[self.i][2].strip())
                self.i += 1
            return _Flow(text, ln[0]).parse()
        if c in "\"'":
            text = rest
            r = _read_quoted(text)
            while r is None:
                if self.i >= len(self.L):
                    self._err(ln, "unterminated quoted string")
                nxt = self.L[self.i][2].strip()
                text += (" " + nxt) if nxt else "\n"
                self.i += 1
                r = _read_quoted(text)
            tail = _strip_comment(text[r[1]:]).strip()
            if tail:
                self._err(ln, "unexpected text after quoted string: %r" % tail)
            return r[0]
        parts = [rest]
        while self.i < len(self.L):
            nx = self.L[self.i]
            if self._blank(nx) or nx[1] <= parent:
                break
            cont = _strip_comment(nx[2].strip())
            if _KEY_RE.match(cont) or self._is_seq(cont):
                self._err(nx, "unexpected indentation (a plain value cannot continue with 'key:' or '- ')")
            parts.append(cont)
            self.i += 1
        return _coerce(" ".join(parts))

    def _block(self, style: str, chomp: str, explicit: int, parent: int) -> str:
        lines: List[str] = []
        bind = parent + explicit if explicit else None
        while self.i < len(self.L):
            _, ind, _, raw = self.L[self.i]
            if not raw.strip():
                lines.append("")
                self.i += 1
                continue
            if bind is None:
                if ind <= parent:
                    break
                bind = ind
            if ind < bind:
                break
            lines.append(raw[bind:])
            self.i += 1
        trailing = 0
        while lines and lines[-1] == "":
            lines.pop()
            trailing += 1
        if style == "|":
            body = "\n".join(lines)
        else:
            body = ""
            for t in lines:
                if t == "":
                    body += "\n"
                elif body and not body.endswith("\n"):
                    body += " " + t
                else:
                    body += t
        if chomp == "-":
            return body
        if chomp == "+":
            return body + "\n" * (trailing + (1 if body else 0))
        return body + "\n" if body else ""


def parse_yaml_subset(text: str) -> List[Any]:
    """Parse YAML text (supported subset) into a list of documents."""
    text = text.lstrip("﻿")
    docs: List[Tuple[int, List[str]]] = []
    cur: List[str] = []
    start = 1
    for no, line in enumerate(text.splitlines(), 1):
        s = line.rstrip()
        if s == "---" or s.startswith("--- ") or s == "...":
            extra = s[4:].strip() if s.startswith("--- ") else ""
            if extra and not extra.startswith("#"):
                raise YAMLSubsetError("line %d: content on the '---' line is not supported" % no)
            if cur:
                docs.append((start, cur))
            cur, start = [], no + 1
            continue
        if s.startswith("%") and not any(x.strip() for x in cur):
            cur.append("")  # directive: ignore, keep line numbers aligned
            continue
        cur.append(line.rstrip("\r"))
    if cur:
        docs.append((start, cur))
    out = []
    for first, lines in docs:
        v = _YamlDoc(lines, first).document()
        if v is not None:
            out.append(v)
    return out


def parse_documents(text: str, name: str) -> List[Any]:
    """JSON if it looks like JSON (or the file ends in .json), otherwise the YAML subset."""
    body = text.lstrip("﻿").strip()
    if name.lower().endswith(".json") or body[:1] in ("{", "["):
        try:
            return [json.loads(body)]
        except ValueError as exc:
            if name.lower().endswith(".json"):
                raise InputError("invalid JSON: %s" % exc)
    return parse_yaml_subset(text)


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass
class Flag:
    code: str
    detail: str
    action: str = "fix"  # fix | ask | info

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "flag": FLAG_INFO[self.code][0], "detail": self.detail, "action": self.action}


@dataclass
class Alert:
    name: str
    source: str  # prometheus | grafana | datadog | csv
    tool: str  # display name, e.g. "Prometheus" or "Nimsoft (CSV)"
    file: str
    group: str = ""
    query: str = ""
    threshold: str = ""
    threshold_value: Optional[float] = None
    unit_hint: str = ""
    severity: str = "unknown"
    severity_raw: str = ""
    owner: str = ""
    owner_basis: str = ""
    route: str = ""
    route_kinds: List[str] = field(default_factory=list)
    route_catch_all: bool = False
    route_blackhole: bool = False
    route_note: str = ""
    creator: str = ""
    for_: str = ""
    schedule: List[str] = field(default_factory=list)
    no_data: str = "unknown"  # alerting | ok | silent | keep_last | unknown
    no_data_note: str = ""
    created: Optional[dt.datetime] = None
    modified: Optional[dt.datetime] = None
    enabled: bool = True
    disabled_reason: str = ""
    reason: str = ""  # a recorded reason for the threshold, when the export has one
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    metrics: List[str] = field(default_factory=list)
    legacy_terms: List[str] = field(default_factory=list)
    label_keys: List[str] = field(default_factory=list)
    flags: List[Flag] = field(default_factory=list)
    suggestion: str = ""
    suggestion_reason: str = ""
    owner_to_confirm: str = ""
    dup_group: str = ""
    dup_drop: bool = False
    dup_keeper: str = ""

    def codes(self) -> List[str]:
        return [f.code for f in self.flags]

    def flag(self, code: str) -> Optional[Flag]:
        return next((f for f in self.flags if f.code == code), None)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name, "source": self.source, "tool": self.tool, "file": self.file, "group": self.group,
            "query": self.query, "threshold": self.threshold, "threshold_value": self.threshold_value,
            "severity": self.severity, "severity_raw": self.severity_raw, "owner": self.owner,
            "owner_basis": self.owner_basis, "route": self.route, "route_kinds": self.route_kinds,
            "for": self.for_, "schedule": self.schedule, "no_data": self.no_data,
            "created": _iso(self.created), "modified": _iso(self.modified), "enabled": self.enabled,
            "labels": self.labels, "metrics": self.metrics, "legacy_terms": self.legacy_terms,
            "label_keys": self.label_keys, "flags": [f.to_dict() for f in self.flags],
            "suggestion": self.suggestion, "suggestion_reason": self.suggestion_reason,
            "owner_to_confirm": self.owner_to_confirm, "duplicate_group": self.dup_group,
        }


def _iso(t: Optional[dt.datetime]) -> Optional[str]:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _date(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%d")


def _fmtnum(v: Any) -> str:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return str(v)
    if f.is_integer() and abs(f) < 1e15:
        return str(int(f))
    return ("%.6f" % f).rstrip("0").rstrip(".")


def _dedupe(items: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for x in items:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _strmap(d: Any) -> Dict[str, str]:
    if not isinstance(d, dict):
        return {}
    return {str(k): ("" if v is None else str(v)) for k, v in d.items()}


def parse_time(value: Any) -> Optional[dt.datetime]:
    """ISO 8601 strings, dates, or epoch seconds/milliseconds. Returns UTC-aware datetimes."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        x = float(value)
        if x > 1e12:
            x /= 1000.0
        try:
            return dt.datetime.fromtimestamp(x, dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", s):
        return parse_time(float(s))
    m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?)(\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2})?$", s)
    if not m:
        return None
    date, clock, _, tz = m.groups()
    clock = clock or "00:00:00"
    if len(clock) == 5:
        clock += ":00"
    try:
        t = dt.datetime.strptime(date + "T" + clock, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    tzinfo = dt.timezone.utc
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        tzinfo = dt.timezone(sign * dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[-2:])))
    return t.replace(tzinfo=tzinfo).astimezone(dt.timezone.utc)


# --------------------------------------------------------------------------- #
# Severity, owners and routes
# --------------------------------------------------------------------------- #

SEV_WORDS = {
    "critical": {"critical", "crit", "page", "pager", "p1", "sev1", "s1", "emergency", "fatal", "disaster",
                 "blocker", "urgent", "p0", "sev0"},
    "high": {"high", "major", "serious", "error", "p2", "sev2", "s2"},
    "medium": {"medium", "moderate", "minor", "warning", "warn", "p3", "sev3", "s3", "average"},
    "low": {"low", "notice", "p4", "sev4", "s4"},
    "info": {"info", "informational", "information", "none", "p5", "sev5", "s5", "debug", "ok"},
}


def normalize_severity(raw: Any) -> str:
    """Map vendor severity words onto critical/high/medium/low/info. Bare numbers stay unknown (ambiguous)."""
    if raw is None:
        return "unknown"
    s = re.sub(r"[\s_\-]", "", str(raw).strip().lower())
    for sev, words in SEV_WORDS.items():
        if s in words:
            return sev
    return "unknown"


OWNER_KEYS = ("owner", "team", "squad", "owning_team", "owner_team")
REASON_KEYS = ("threshold_reason", "reason", "rationale", "why")
PAGER_WORDS = ("pagerduty", "opsgenie", "victorops", "splunk-oncall", "oncall", "on-call", "pager", "incident.io",
               "incidentio", "xmatters", "squadcast", "jsm")
PAGER_INTEGRATIONS = {"pagerduty", "opsgenie", "victorops", "pushover", "sns"}
CHAT_INTEGRATIONS = {"slack", "msteams", "msteamsv2", "discord", "telegram", "webex", "googlechat", "mattermost"}


def _owner_from(a: Alert, *sources: Tuple[str, Dict[str, str]]) -> None:
    for basis, d in sources:
        for k in OWNER_KEYS:
            v = d.get(k)
            if v:
                a.owner, a.owner_basis = str(v), "%s %s" % (basis, k)
                return


def _reason_from(a: Alert, *dicts: Dict[str, str]) -> None:
    for d in dicts:
        for k in REASON_KEYS:
            if d.get(k):
                a.reason = str(d[k])
                return


def route_kinds_from_text(text: str) -> List[str]:
    low = text.lower()
    kinds = []
    if any(w in low for w in PAGER_WORDS):
        kinds.append("pager")
    if any(w in low for w in ("slack", "teams", "chat", "discord", "mattermost")):
        kinds.append("chat")
    if re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text):
        kinds.append("email")
    if "webhook" in low:
        kinds.append("webhook")
    return kinds


# --------------------------------------------------------------------------- #
# Query analysis: metrics, label keys, thresholds, schedules
# --------------------------------------------------------------------------- #

_PROM_KEYWORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "bool", "and", "or", "unless",
                  "offset", "inf", "nan", "atan2", "start", "end"}
_STR_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`')
_GROUPING_RE = re.compile(r"\b(by|without|on|ignoring|group_left|group_right)\s*\(([^()]*)\)")
_MATCHER_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*["\'`]')
_CMP_RE = re.compile(r"(>=|<=|==|!=|>|<)\s*(?:bool\s+)?(-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)(?![\w.])")
_PROM_TIME_RE = re.compile(r"\b(hour|minute|day_of_week|day_of_month|day_of_year|days_in_month|month|year)\s*\(")
_DD_METRIC_RE = re.compile(r"(?:^|[\s(:,])(?:avg|sum|min|max|count|p\d{1,3}(?:\.\d+)?|pct\d+)\s*:\s*([A-Za-z_][\w.]*)\s*\{")
_DD_SCOPE_RE = re.compile(r"\{([^{}]*)\}")
_DD_BY_RE = re.compile(r"\bby\s*\{([^{}]*)\}")
_DD_CMP_RE = re.compile(r"(>=|<=|==|>|<)\s*(-?\d+(?:\.\d+)?)\s*$")
_ANY_CMP_RE = re.compile(r"(>=|<=|==|>|<)\s*(-?\d+(?:\.\d+)?)")
_SCHEDULE_TEXT_RE = re.compile(
    r"business[\s-]*hours|office[\s-]*hours|working[\s-]*hours|after[\s-]*hours|weekdays?|weekends?|"
    r"\b(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*\s*(?:-|to|through)\s*(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*|"
    r"\b\d{1,2}:\d{2}\s*(?:-|to)\s*\d{1,2}:\d{2}|\bnights?\b|maintenance[\s-]*window", re.I)
ALWAYS_WORDS = {"", "24x7", "24/7", "always", "all", "any", "none", "-", "n/a", "na", "continuous", "all day"}


def promql_metrics(q: str) -> List[str]:
    """Metric names referenced by a PromQL expression (best effort, no full parser)."""
    names = [m.group(1) for m in re.finditer(r'__name__\s*=\s*"([^"]+)"', q)]
    s = _STR_RE.sub(" ", q)
    s = re.sub(r"\{[^{}]*\}", " ", s)
    s = re.sub(r"\[[^\[\]]*\]", " ", s)
    s = _GROUPING_RE.sub(" ", s)
    for m in re.finditer(r"[a-zA-Z_:][a-zA-Z0-9_:]*", s):
        name = m.group(0)
        if name.lower() in _PROM_KEYWORDS:
            continue
        st = m.start()
        if st > 0 and (s[st - 1].isdigit() or s[st - 1] == "."):
            continue  # durations (5m) and exponents (1e3)
        if s[m.end():].lstrip().startswith("("):
            continue  # a function or aggregation
        names.append(name)
    return _dedupe(names)


def promql_label_keys(q: str) -> List[str]:
    keys = [m.group(1) for m in _MATCHER_RE.finditer(q) if m.group(1) != "__name__"]
    for _, inner in _GROUPING_RE.findall(_STR_RE.sub('""', q)):
        keys += [k.strip() for k in inner.split(",") if re.fullmatch(r"\s*[a-zA-Z_][a-zA-Z0-9_]*\s*", k)]
    return _dedupe(keys)


def promql_threshold(q: str) -> Tuple[str, Optional[float]]:
    """The comparison against a number at the lowest nesting depth (earliest wins)."""
    s = _STR_RE.sub('""', q)
    depth_at, d = [], 0
    for ch in s:
        if ch in "([{":
            d += 1
        depth_at.append(d)
        if ch in ")]}":
            d -= 1
    best = None
    for m in _CMP_RE.finditer(s):
        key = (depth_at[m.start()], m.start())
        if best is None or key < best[0]:
            best = (key, m)
    if best is None:
        return "", None
    m = best[1]
    return "%s %s" % (m.group(1), m.group(2)), float(m.group(2))


def dd_metrics(q: str) -> List[str]:
    return _dedupe(m.group(1) for m in _DD_METRIC_RE.finditer(q))


def dd_label_keys(q: str) -> List[str]:
    keys: List[str] = []
    for m in _DD_BY_RE.finditer(q):
        keys += [k.strip() for k in m.group(1).split(",")]
    for m in _DD_SCOPE_RE.finditer(q):
        if q[:m.start()].rstrip().endswith("by"):
            continue
        for part in re.split(r",|\s+(?:AND|OR|and|or)\s+|\s+", m.group(1)):
            part = part.strip().lstrip("!-(").rstrip(")")
            if ":" in part:
                keys.append(part.split(":", 1)[0])
    return _dedupe(k for k in keys if k and k != "*")


def dd_handles(message: str) -> List[str]:
    hs = re.findall(r"(?<![\w@.])@([A-Za-z0-9_][A-Za-z0-9_.+\-]*(?:@[A-Za-z0-9.\-]+)?)", message)
    return _dedupe(h.rstrip(".") for h in hs)


# --------------------------------------------------------------------------- #
# OpenTelemetry naming reference (small, deliberately not exhaustive)
# --------------------------------------------------------------------------- #


class MapEntry(NamedTuple):
    pattern: str  # regex (full match) for metric names, or a label for legacy keyword entries
    family: str
    targets: Tuple[Tuple[str, str], ...]  # (OTel name, OTel unit: "1" ratio, "s", "By", "" unknown)
    src_unit: str
    note: str = ""


OTEL_METRIC_MAP: Tuple[MapEntry, ...] = (
    MapEntry(r"node_cpu_seconds_total", "Prometheus node_exporter",
             (("system.cpu.time", "s"), ("system.cpu.utilization", "1")), "s", "split by cpu.mode"),
    MapEntry(r"node_load(1|5|15)", "Prometheus node_exporter", (("system.cpu.load_average.1m/5m/15m", ""),), ""),
    MapEntry(r"node_memory_\w+_bytes", "Prometheus node_exporter",
             (("system.memory.usage", "By"), ("system.memory.utilization", "1")), "By",
             "split by system.memory.state"),
    MapEntry(r"node_filesystem_(avail|free|size)_bytes", "Prometheus node_exporter",
             (("system.filesystem.usage", "By"), ("system.filesystem.utilization", "1")), "By",
             "free/used/reserved split by the state attribute"),
    MapEntry(r"node_disk_(read|written)_bytes_total", "Prometheus node_exporter", (("system.disk.io", "By"),), "By",
             "split by disk.io.direction"),
    MapEntry(r"node_disk_io_time_seconds_total", "Prometheus node_exporter", (("system.disk.io_time", "s"),), "s"),
    MapEntry(r"node_network_(receive|transmit)_bytes_total", "Prometheus node_exporter",
             (("system.network.io", "By"),), "By", "split by network.io.direction"),
    MapEntry(r"node_network_(receive|transmit)_(errs|drop)_total", "Prometheus node_exporter",
             (("system.network.errors / system.network.dropped", ""),), ""),
    MapEntry(r"node_boot_time_seconds", "Prometheus node_exporter", (("system.uptime", "s"),), "s",
             "boot timestamp vs uptime duration: the expression changes"),
    MapEntry(r"process_cpu_seconds_total", "Prometheus client library", (("process.cpu.time", "s"),), "s"),
    MapEntry(r"process_resident_memory_bytes", "Prometheus client library", (("process.memory.usage", "By"),), "By"),
    MapEntry(r"http_request_duration_seconds(_bucket|_sum|_count)?", "Prometheus client library",
             (("http.server.request.duration", "s"),), "s", "status code becomes http.response.status_code"),
    MapEntry(r"http_server_requests_seconds(_bucket|_sum|_count|_max)?", "Micrometer",
             (("http.server.request.duration", "s"),), "s"),
    MapEntry(r"http_server_duration(_milliseconds)?(_bucket|_sum|_count)?", "OpenTelemetry (older HTTP semconv)",
             (("http.server.request.duration", "s"),), "ms",
             "older OTel HTTP metric in milliseconds; current semantic conventions use seconds"),
    MapEntry(r"http_requests_total", "Prometheus client library",
             (("http.server.request.duration (histogram count)", "s"),), "",
             "request counts come from the duration histogram's count"),
    MapEntry(r"up", "Prometheus scrape", (("(no equivalent)", ""),), "",
             "'up' exists only for scraped targets; with OTLP push there is no up series, so use an "
             "absence or heartbeat check instead"),
    MapEntry(r"container_cpu_usage_seconds_total", "cAdvisor", (("container.cpu.time", "s"),), "s",
             "kubeletstats receiver"),
    MapEntry(r"container_memory_working_set_bytes", "cAdvisor", (("container.memory.working_set", "By"),), "By",
             "kubeletstats receiver"),
    MapEntry(r"kube_pod_container_status_restarts_total", "kube-state-metrics", (("k8s.container.restarts", ""),), "",
             "k8s_cluster receiver"),
    MapEntry(r"jvm_memory_(used|bytes_used)_bytes", "JVM (Micrometer / jmx_exporter)", (("jvm.memory.used", "By"),),
             "By"),
    MapEntry(r"system\.cpu\.(user|system|idle|iowait|stolen|pct_usage)", "Datadog Agent",
             (("system.cpu.utilization", "1"),), "%",
             "Datadog reports percent (0-100); OTel utilization is a 0-1 ratio split by cpu.mode"),
    MapEntry(r"system\.load\.(1|5|15)", "Datadog Agent", (("system.cpu.load_average.1m/5m/15m", ""),), ""),
    MapEntry(r"system\.mem\.pct_usable", "Datadog Agent", (("system.memory.utilization", "1"),), "1",
             "Datadog measures usable (free) memory; OTel utilization measures used memory by state"),
    MapEntry(r"system\.mem\.(used|free|total|usable|cached)", "Datadog Agent", (("system.memory.usage", "By"),), "By"),
    MapEntry(r"system\.disk\.in_use", "Datadog Agent", (("system.filesystem.utilization", "1"),), "1"),
    MapEntry(r"system\.disk\.(free|used|total)", "Datadog Agent", (("system.filesystem.usage", "By"),), "By"),
    MapEntry(r"system\.net\.bytes_(rcvd|sent)", "Datadog Agent", (("system.network.io", "By"),), "By"),
    MapEntry(r"system\.uptime", "Datadog Agent", (("system.uptime", "s"),), "s"),
    MapEntry(r"trace\..+", "Datadog APM", (("http.server.request.duration (from spans)", "s"),), "s",
             "span-derived metric; under OTel it comes from span metrics or your backend, with different "
             "names and attributes"),
)

# Free-text keyword matches for legacy exports (CSV). Every regex in `match` must hit name+query.
LEGACY_KEYWORDS: Tuple[Tuple[Tuple[str, ...], MapEntry], ...] = (
    ((r"\b(disk|filesystem|file system|volume|partition|drive)\b", r"usage|used|util|full|%|percent|free|space"),
     MapEntry("disk usage", "legacy (keyword match)",
              (("system.filesystem.utilization", "1"), ("system.filesystem.usage", "By")), "%")),
    ((r"\bcpu\b", r"usage|util|%|percent|busy"),
     MapEntry("cpu usage", "legacy (keyword match)", (("system.cpu.utilization", "1"),), "%")),
    ((r"\b(memory|mem|ram)\b", r"usage|used|util|%|percent|free"),
     MapEntry("memory usage", "legacy (keyword match)",
              (("system.memory.utilization", "1"), ("system.memory.usage", "By")), "%")),
    ((r"load average|cpu load|\bload\s*avg",),
     MapEntry("load average", "legacy (keyword match)", (("system.cpu.load_average.1m/5m/15m", ""),), "")),
    ((r"response time|\bart\b|latency",),
     MapEntry("response time", "legacy (keyword match)", (("http.server.request.duration", "s"),), "ms",
              "AppDynamics-style response times are in milliseconds")),
    ((r"errors per minute|\bepm\b|error rate|error count",),
     MapEntry("errors", "legacy (keyword match)",
              (("http.server.request.duration (count, filtered by error.type)", ""),), "",
              "per-minute counts become a rate over a window")),
    ((r"calls per minute|\bcpm\b|throughput|requests per",),
     MapEntry("throughput", "legacy (keyword match)", (("http.server.request.duration (count)", ""),), "")),
    ((r"\b(interface|nic|network|bandwidth)\b", r"util|traffic|bps|throughput|%"),
     MapEntry("network utilization", "legacy (keyword match)", (("system.network.io", "By"),), "%",
              "OTel reports bytes; utilization needs the link speed")),
    ((r"\bping\b|\bicmp\b|node status|reachab|host down|node down|availability",),
     MapEntry("reachability", "legacy (keyword match)", (("(no host metric: use a synthetic check)", ""),), "",
              "no hostmetrics equivalent; use a synthetic or uptime check")),
    ((r"\b(process|service|daemon)\b", r"down|not running|stopped|count"),
     MapEntry("process state", "legacy (keyword match)", (("system.processes.count / process.*", ""),), "",
              "hostmetrics process scrapers")),
)

LABEL_RENAMES: Dict[str, Tuple[str, str]] = {
    "host": ("host.name", ""),
    "hostname": ("host.name", ""),
    "server": ("host.name", ""),
    "instance": ("service.instance.id or host.name",
                 "OTel-to-Prometheus exporters still emit 'instance' (from service.instance.id), with different values"),
    "job": ("service.name", "OTel-to-Prometheus exporters set 'job' from service.namespace/service.name"),
    "service": ("service.name", ""),
    "app": ("service.name", ""),
    "application": ("service.name", ""),
    "env": ("deployment.environment", "deployment.environment.name in newer semantic conventions"),
    "environment": ("deployment.environment", "deployment.environment.name in newer semantic conventions"),
    "namespace": ("k8s.namespace.name", ""),
    "pod": ("k8s.pod.name", ""),
    "container": ("k8s.container.name", ""),
    "cluster": ("k8s.cluster.name", ""),
    "node": ("k8s.node.name or host.name", ""),
    "region": ("cloud.region", ""),
    "zone": ("cloud.availability_zone", ""),
    "availability_zone": ("cloud.availability_zone", ""),
    "az": ("cloud.availability_zone", ""),
    "version": ("service.version", ""),
}


def legacy_terms_for(text: str) -> List[str]:
    out = []
    for regexes, entry in LEGACY_KEYWORDS:
        if all(re.search(r, text, re.I) for r in regexes):
            out.append(entry.pattern)
    return out


_LEGACY_BY_TERM = {e.pattern: e for _, e in LEGACY_KEYWORDS}


def otel_hits(a: Alert) -> List[Tuple[str, MapEntry]]:
    hits = []
    for m in a.metrics:
        for e in OTEL_METRIC_MAP:
            if re.fullmatch(e.pattern, m):
                hits.append((m, e))
                break
    if not hits:
        hits = [(t, _LEGACY_BY_TERM[t]) for t in a.legacy_terms if t in _LEGACY_BY_TERM]
    return hits


# --------------------------------------------------------------------------- #
# Alertmanager routing
# --------------------------------------------------------------------------- #


@dataclass
class AlertmanagerConfig:
    path: str
    route: Dict[str, Any]
    receivers: Dict[str, Dict[str, Any]]
    time_intervals: Dict[str, List[Any]]
    inhibit_rules: List[Dict[str, Any]]


def _am_matchers(obj: Dict[str, Any], prefix: str = "") -> List[Tuple[str, str, str]]:
    out: List[Tuple[str, str, str]] = []
    for k, v in (obj.get(prefix + "match") or {}).items():
        out.append((str(k), "=", "" if v is None else str(v)))
    for k, v in (obj.get(prefix + "match_re") or {}).items():
        out.append((str(k), "=~", "" if v is None else str(v)))
    raw = obj.get(prefix + "matchers") or []
    if isinstance(raw, str):
        raw = [raw]
    for s in raw:
        s = str(s).strip().strip("{}")
        for part in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", s):
            m = re.match(r'^\s*"?([^"=!~\s]+)"?\s*(=~|!~|!=|=)\s*(.*?)\s*$', part)
            if not m:
                continue
            val = m.group(3)
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                val = val[1:-1].replace('\\"', '"')
            out.append((m.group(1), m.group(2), val))
    return out


def _matcher_ok(label: str, op: str, val: str, labels: Dict[str, str]) -> bool:
    v = labels.get(label, "")
    try:
        if op == "=":
            return v == val
        if op == "!=":
            return v != val
        if op == "=~":
            return re.fullmatch(val, v) is not None
        if op == "!~":
            return re.fullmatch(val, v) is None
    except re.error:
        return False
    return False


def _fmt_matchers(ms: List[Tuple[str, str, str]]) -> str:
    return ", ".join('%s%s"%s"' % m for m in ms)


def am_resolve(cfg: AlertmanagerConfig, labels: Dict[str, str]) -> List[Dict[str, Any]]:
    """Walk the routing tree with an alert's static labels. Honours `continue`."""

    def walk(route: Dict[str, Any], receiver: str, trail: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        receiver = str(route.get("receiver") or receiver or "")
        found: List[Dict[str, Any]] = []
        for child in route.get("routes") or []:
            if not isinstance(child, dict):
                continue
            if all(_matcher_ok(l, o, v, labels) for l, o, v in _am_matchers(child)):
                found += walk(child, receiver, trail + [child])
                if not child.get("continue"):
                    break
        if found:
            return found
        mute = _dedupe(str(x) for r in trail for x in (r.get("mute_time_intervals") or []))
        active = _dedupe(str(x) for r in trail for x in (r.get("active_time_intervals") or []))
        return [{"receiver": receiver, "catch_all": not trail, "mute": mute, "active": active}]

    return walk(cfg.route or {}, "", [])


def am_receiver_integrations(cfg: AlertmanagerConfig, name: str) -> Optional[List[str]]:
    rcv = cfg.receivers.get(name)
    if rcv is None:
        return None
    return [k[:-8] for k, v in rcv.items() if k.endswith("_configs") and v]


def am_describe_interval(cfg: AlertmanagerConfig, name: str) -> str:
    specs = cfg.time_intervals.get(name)
    if specs is None:
        return "not defined in %s" % cfg.path
    parts = []
    for spec in specs:
        if not isinstance(spec, dict):
            continue
        bits = []
        for key in ("weekdays", "days_of_month", "months", "years"):
            if spec.get(key):
                bits.append("%s %s" % (key.replace("_", " "), ", ".join(str(x) for x in spec[key])))
        for t in spec.get("times") or []:
            if isinstance(t, dict):
                bits.append("%s-%s" % (t.get("start_time", "?"), t.get("end_time", "?")))
        if spec.get("location"):
            bits.append(str(spec["location"]))
        parts.append(" ".join(bits) or "always")
    return "; ".join(parts) or "empty"


def parse_alertmanager(docs: List[Any], path: str) -> AlertmanagerConfig:
    cfg = None
    for d in docs:
        if isinstance(d, dict) and isinstance(d.get("config"), dict) and isinstance(d["config"].get("original"), str):
            d = parse_yaml_subset(d["config"]["original"])[0]  # GET /api/v2/status
        if isinstance(d, dict) and "route" in d:
            cfg = d
            break
    if cfg is None:
        raise InputError("no 'route' found; is this an Alertmanager configuration?")
    receivers = {str(r.get("name")): r for r in cfg.get("receivers") or [] if isinstance(r, dict)}
    intervals: Dict[str, List[Any]] = {}
    for key in ("mute_time_intervals", "time_intervals"):
        for ti in cfg.get(key) or []:
            if isinstance(ti, dict):
                intervals[str(ti.get("name"))] = ti.get("time_intervals") or []
    inhibit = [r for r in cfg.get("inhibit_rules") or [] if isinstance(r, dict)]
    return AlertmanagerConfig(path, cfg.get("route") or {}, receivers, intervals, inhibit)


def apply_alertmanager(a: Alert, cfg: AlertmanagerConfig) -> None:
    matches = am_resolve(cfg, a.labels)
    descs, kinds, blackholes = [], [], []
    for m in matches:
        name = m["receiver"] or "(no receiver)"
        integ = am_receiver_integrations(cfg, name)
        if integ is None:
            descs.append("%s (receiver not defined)" % name)
            blackholes.append(True)
        elif not integ:
            descs.append("%s (no integrations)" % name)
            blackholes.append(True)
        else:
            descs.append("%s (%s%s)" % (name, ", ".join(integ), ", catch-all" if m["catch_all"] else ""))
            blackholes.append(False)
            for i in integ:
                kinds.append("pager" if i in PAGER_INTEGRATIONS else "chat" if i in CHAT_INTEGRATIONS else i)
        for iv in m["mute"]:
            a.schedule.append("muted during '%s' (%s)" % (iv, am_describe_interval(cfg, iv)))
        for iv in m["active"]:
            a.schedule.append("only notifies during '%s' (%s)" % (iv, am_describe_interval(cfg, iv)))
    a.route = "; ".join(descs)
    a.route_kinds = _dedupe(kinds)
    a.route_blackhole = all(blackholes)
    a.route_catch_all = all(m["catch_all"] for m in matches)
    for rule in cfg.inhibit_rules:
        target = _am_matchers(rule, "target_")
        if target and all(_matcher_ok(l, o, v, a.labels) for l, o, v in target):
            src = _fmt_matchers(_am_matchers(rule, "source_")) or "another alert"
            eq = rule.get("equal") or []
            a.schedule.append("suppressed while %s is firing%s (Alertmanager inhibit rule)"
                              % (src, " with the same %s" % ", ".join(str(e) for e in eq) if eq else ""))


# --------------------------------------------------------------------------- #
# Parsers: one per input type
# --------------------------------------------------------------------------- #


def _prom_groups(obj: Any, prefix: str = "") -> Iterator[Tuple[str, Dict[str, Any]]]:
    if isinstance(obj, list):
        for x in obj:
            yield from _prom_groups(x, prefix)
        return
    if not isinstance(obj, dict):
        return
    if isinstance(obj.get("items"), list):  # kubectl get prometheusrules -o json
        for x in obj["items"]:
            yield from _prom_groups(x, prefix)
        return
    if isinstance(obj.get("data"), dict) and "groups" in obj["data"]:  # GET /api/v1/rules
        yield from _prom_groups(obj["data"], prefix)
        return
    if isinstance(obj.get("spec"), dict) and "groups" in obj["spec"]:  # PrometheusRule resource
        md = obj.get("metadata") or {}
        p = "/".join(str(x) for x in (md.get("namespace"), md.get("name")) if x)
        yield from _prom_groups(obj["spec"], p)
        return
    for g in obj.get("groups") or []:
        if isinstance(g, dict):
            gn = str(g.get("name") or "")
            yield ("%s: %s" % (prefix, gn) if prefix else gn), g


def parse_prometheus(docs: List[Any], path: str, am: Optional[AlertmanagerConfig] = None) -> Tuple[List[Alert], int]:
    """Prometheus rule files (YAML or JSON), PrometheusRule resources, or a /api/v1/rules response."""
    alerts: List[Alert] = []
    recording = 0
    for gname, group in _prom_groups(docs):
        for rule in group.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            kind = rule.get("type")
            if "record" in rule or kind == "recording":
                recording += 1
                continue
            if "alert" not in rule and kind != "alerting":
                continue
            expr = str(rule.get("expr") or rule.get("query") or "").strip()
            a = Alert(name=str(rule.get("alert") or rule.get("name") or "(unnamed)"), source="prometheus",
                      tool="Prometheus", file=path, group=gname, query=expr,
                      labels=_strmap(rule.get("labels")), annotations=_strmap(rule.get("annotations")))
            dur = rule.get("for")
            if dur is None and isinstance(rule.get("duration"), (int, float)) and rule.get("duration"):
                dur = "%ss" % _fmtnum(rule["duration"])
            a.for_ = "" if dur is None else str(dur)
            a.threshold, a.threshold_value = promql_threshold(expr)
            a.metrics, a.label_keys = promql_metrics(expr), promql_label_keys(expr)
            a.severity_raw = a.labels.get("severity") or a.labels.get("priority") or ""
            _owner_from(a, ("label", a.labels), ("annotation", a.annotations))
            _reason_from(a, a.annotations)
            if re.search(r"\babsent(_over_time)?\s*\(", expr):
                a.no_data, a.no_data_note = "alerting", "absent() guard"
            else:
                a.no_data = "silent"
            fns = sorted(set(_PROM_TIME_RE.findall(expr)))
            if fns:
                a.schedule.append("time-of-day logic in the query (%s), evaluated in UTC"
                                  % ", ".join(f + "()" for f in fns))
            if am is not None:
                apply_alertmanager(a, am)
            alerts.append(a)
    return alerts, recording


_GRAFANA_OPS = {"gt": ">", "lt": "<", "gte": ">=", "lte": "<=", "eq": "==", "ne": "!=",
                "within_range": "within", "outside_range": "outside",
                "within_range_included": "within", "outside_range_included": "outside"}
_GRAFANA_EXPR_TYPES = {"threshold", "math", "reduce", "classic_conditions", "resample", "sql"}
_GRAFANA_NODATA = {"alerting": ("alerting", ""), "ok": ("ok", ""), "nodata": ("alerting", "raises a NoData alert"),
                   "keeplast": ("keep_last", "keeps its last state")}


def grafana_threshold(exprs: Dict[str, Dict[str, Any]], condition: Any) -> Tuple[str, Optional[float]]:
    order = ([exprs[condition]] if condition in exprs else []) + [m for k, m in exprs.items() if k != condition]
    for m in order:
        t = m.get("type")
        if t in ("threshold", "classic_conditions"):
            for c in m.get("conditions") or []:
                ev = (c or {}).get("evaluator") or {}
                params = ev.get("params") or []
                op = _GRAFANA_OPS.get(str(ev.get("type")), str(ev.get("type") or ""))
                if params:
                    if op in ("within", "outside") and len(params) >= 2:
                        return "%s %s..%s" % (op, _fmtnum(params[0]), _fmtnum(params[1])), None
                    try:
                        return "%s %s" % (op, _fmtnum(params[0])), float(params[0])
                    except (TypeError, ValueError):
                        continue
        if t == "math":
            mm = _ANY_CMP_RE.search(str(m.get("expression") or ""))
            if mm:
                return "%s %s" % (mm.group(1), mm.group(2)), float(mm.group(2))
    return "", None


def parse_grafana(docs: List[Any], path: str) -> List[Alert]:
    """Grafana alert rules: GET /api/v1/provisioning/alert-rules (list) or the /export format (groups)."""
    found: List[Tuple[Dict[str, Any], str, str]] = []

    def visit(obj: Any, folder: str = "", group: str = "") -> None:
        if isinstance(obj, list):
            for x in obj:
                visit(x, folder, group)
        elif isinstance(obj, dict):
            if isinstance(obj.get("groups"), list):
                for g in obj["groups"]:
                    if isinstance(g, dict):
                        visit(g.get("rules") or [], str(g.get("folder") or g.get("folderUid") or ""),
                              str(g.get("name") or ""))
            elif isinstance(obj.get("data"), list) and ("title" in obj or "uid" in obj):
                found.append((obj, folder, group))

    visit(docs)
    alerts = []
    for rule, folder, group in found:
        exprs: Dict[str, Dict[str, Any]] = {}
        queries: List[str] = []
        for d in rule.get("data") or []:
            if not isinstance(d, dict):
                continue
            model = d.get("model") or {}
            ds = str(d.get("datasourceUid") or "")
            if ds in ("__expr__", "-100") or model.get("type") in _GRAFANA_EXPR_TYPES:
                exprs[str(d.get("refId"))] = model
            else:
                q = model.get("expr") or model.get("query") or model.get("rawSql") or model.get("expression") or ""
                if q:
                    queries.append(str(q).strip())
        query = " ; ".join(queries)
        grp = "/".join(x for x in (folder or str(rule.get("folderUID") or ""),
                                   group or str(rule.get("ruleGroup") or "")) if x)
        a = Alert(name=str(rule.get("title") or rule.get("uid") or "(untitled)"), source="grafana", tool="Grafana",
                  file=path, group=grp, query=query, labels=_strmap(rule.get("labels")),
                  annotations=_strmap(rule.get("annotations")))
        a.threshold, a.threshold_value = grafana_threshold(exprs, str(rule.get("condition") or ""))
        a.metrics, a.label_keys = promql_metrics(query), promql_label_keys(query)
        a.for_ = str(rule.get("for") or "")
        a.severity_raw = a.labels.get("severity") or a.labels.get("priority") or ""
        _owner_from(a, ("label", a.labels), ("annotation", a.annotations))
        _reason_from(a, a.annotations)
        nd = str(rule.get("noDataState") or "").lower()
        a.no_data, a.no_data_note = _GRAFANA_NODATA.get(nd, ("unknown", ""))
        ns = rule.get("notification_settings") or {}
        if ns.get("receiver"):
            a.route = "contact point %s" % ns["receiver"]
            a.route_kinds = route_kinds_from_text(str(ns["receiver"]))
        else:
            a.route_note = "notification policies (not part of this export)"
        for iv in ns.get("mute_time_intervals") or []:
            a.schedule.append("muted during Grafana mute timing '%s'" % iv)
        for iv in ns.get("active_time_intervals") or []:
            a.schedule.append("only notifies during Grafana time interval '%s'" % iv)
        a.modified = parse_time(rule.get("updated"))
        if rule.get("isPaused"):
            a.enabled, a.disabled_reason = False, "paused in Grafana (isPaused)"
        alerts.append(a)
    return alerts


_DD_PRIORITY = {1: "P1", 2: "P2", 3: "P3", 4: "P4", 5: "P5"}


def parse_datadog(docs: List[Any], path: str) -> List[Alert]:
    """Datadog monitors: the JSON list from GET /api/v1/monitor (or a single monitor)."""
    mons: List[Dict[str, Any]] = []
    for d in docs:
        if isinstance(d, list):
            mons += [x for x in d if isinstance(x, dict)]
        elif isinstance(d, dict):
            if isinstance(d.get("monitors"), list):
                mons += [x for x in d["monitors"] if isinstance(x, dict)]
            elif "query" in d:
                mons.append(d)
    alerts = []
    for m in mons:
        q = str(m.get("query") or "").strip()
        opts = m.get("options") or {}
        a = Alert(name=str(m.get("name") or "monitor %s" % m.get("id")), source="datadog", tool="Datadog",
                  file=path, group=str(m.get("type") or ""), query=q)
        for t in m.get("tags") or []:
            k, _, v = str(t).partition(":")
            a.labels[k] = v
        a.metrics, a.label_keys = dd_metrics(q), dd_label_keys(q)
        mm = _DD_CMP_RE.search(q)
        if mm:
            a.threshold, a.threshold_value = "%s %s" % (mm.group(1), mm.group(2)), float(mm.group(2))
        th = opts.get("thresholds") or {}
        if th.get("critical") is not None:
            try:
                a.threshold_value = float(th["critical"])
                a.threshold = ("%s %s" % (mm.group(1) if mm else "", _fmtnum(th["critical"]))).strip()
            except (TypeError, ValueError):
                pass
        if th.get("warning") is not None and a.threshold:
            a.threshold += " (warning %s)" % _fmtnum(th["warning"])
        pr = m.get("priority")
        a.severity_raw = _DD_PRIORITY.get(pr, "") if isinstance(pr, int) else str(pr or "")
        a.severity_raw = a.severity_raw or a.labels.get("severity", "")
        msg = str(m.get("message") or "")
        handles = dd_handles(msg)
        if handles:
            a.route = " ".join("@" + h for h in handles)
            a.route_kinds = route_kinds_from_text(a.route)
        _owner_from(a, ("tag", a.labels))
        creator = m.get("creator") or {}
        a.creator = str(creator.get("email") or creator.get("handle") or creator.get("name") or "")
        a.no_data = "alerting" if opts.get("notify_no_data") else "silent"
        sched = opts.get("scheduling_options") or {}
        cs = sched.get("custom_schedule") or {}
        for r in cs.get("recurrences") or []:
            a.schedule.append("custom evaluation schedule %s %s" % (r.get("rrule", ""), r.get("timezone", "")))
        if sched.get("evaluation_window"):
            a.schedule.append("evaluation window %s" % json.dumps(sched["evaluation_window"], sort_keys=True))
        hit = _SCHEDULE_TEXT_RE.search(msg)
        if hit:
            a.schedule.append("message mentions a time window: \"%s\"" % _snippet(msg, hit.start()))
        silenced = opts.get("silenced") or {}
        if "*" in silenced:
            a.enabled, a.disabled_reason = False, "muted for all scopes (options.silenced)"
        elif silenced:
            a.schedule.append("muted for scopes: %s" % ", ".join(sorted(str(k) for k in silenced)))
        a.created, a.modified = parse_time(m.get("created")), parse_time(m.get("modified"))
        _reason_from(a, a.labels)
        alerts.append(a)
    return alerts


def _snippet(text: str, pos: int, width: int = 60) -> str:
    start = max(0, pos - 15)
    while 0 < start < pos and not text[start - 1].isspace():
        start += 1
    s = re.sub(r"\s+", " ", text[start:start + width]).strip()
    more = start + width < len(text)
    return ("..." if start else "") + (s.rstrip(".") if more else s) + ("..." if more else "")


CSV_ALIASES = {
    "name": ("name", "alert", "alert name", "alert_name", "title", "monitor", "rule"),
    "query": ("query", "expression", "expr", "condition", "metric", "check", "probe"),
    "threshold": ("threshold", "limit", "value", "critical threshold"),
    "severity": ("severity", "priority", "level", "sev"),
    "owner": ("owner", "team", "owning team", "owner team"),
    "notify": ("notify", "route", "notification", "recipients", "action", "actions", "contact"),
    "schedule": ("schedule", "time window", "active hours", "hours", "window"),
    "tool": ("tool", "source", "system", "platform"),
    "unit": ("unit", "units"),
    "created": ("created", "created at", "created_at", "date created"),
    "modified": ("modified", "updated", "last modified", "modified_at", "updated_at", "last_modified"),
    "no_data": ("no_data", "no data", "nodata", "missing data"),
    "enabled": ("enabled", "active", "state", "status"),
    "reason": ("reason", "threshold_reason", "rationale", "why"),
}
_UNIT_NORMAL = {"%": "%", "percent": "%", "pct": "%", "ms": "ms", "msec": "ms", "millisecond": "ms",
                "milliseconds": "ms", "s": "s", "sec": "s", "secs": "s", "second": "s", "seconds": "s", "kb": "KB",
                "mb": "MB", "gb": "GB", "kib": "KB", "mib": "MB", "gib": "GB", "b": "By", "by": "By",
                "bytes": "By", "byte": "By", "ratio": "1", "1": "1", "fraction": "1", "count": "count"}


def parse_csv_text(text: str, path: str) -> List[Alert]:
    """Generic CSV: name, query, threshold, severity, owner, notify, schedule (+ optional columns)."""
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    if not reader.fieldnames:
        raise InputError("empty CSV")
    colmap: Dict[str, str] = {}
    for col in reader.fieldnames:
        key = re.sub(r"\s+", " ", (col or "").strip().lower())
        for canon, aliases in CSV_ALIASES.items():
            if key in aliases and canon not in colmap:
                colmap[canon] = col
    if "name" not in colmap:
        raise InputError("CSV needs a 'name' column (found: %s)" % ", ".join(reader.fieldnames))
    alerts = []
    for row in reader:
        get = lambda k: str(row.get(colmap[k]) or "").strip() if k in colmap else ""  # noqa: E731
        name = get("name")
        if not name:
            continue
        tool = get("tool")
        a = Alert(name=name, source="csv", tool=("%s (CSV)" % tool) if tool else "CSV", file=path, query=get("query"))
        thr = get("threshold")
        m = re.match(r"^\s*(>=|<=|==|=|>|<)?\s*(-?\d+(?:\.\d+)?)\s*([a-zA-Z%/]*)\s*$", thr)
        if m:
            a.threshold = ("%s %s" % (m.group(1) or "", m.group(2))).strip()
            a.threshold_value = float(m.group(2))
            if m.group(3):
                a.unit_hint = m.group(3)
        elif thr:
            a.threshold = thr
        else:
            mm = _ANY_CMP_RE.search(a.query)
            if mm:
                a.threshold, a.threshold_value = "%s %s" % (mm.group(1), mm.group(2)), float(mm.group(2))
        a.unit_hint = get("unit") or a.unit_hint
        a.severity_raw = get("severity")
        if get("owner"):
            a.owner, a.owner_basis = get("owner"), "CSV owner"
        if get("notify"):
            a.route = get("notify")
            a.route_kinds = route_kinds_from_text(a.route)
        sched = get("schedule")
        if sched.lower() not in ALWAYS_WORDS:
            a.schedule.append("schedule: %s" % sched)
        elif _SCHEDULE_TEXT_RE.search(a.query):
            a.schedule.append("query mentions a time window")
        nd = get("no_data").lower()
        if nd in ("alert", "alerting", "page", "notify", "yes", "true"):
            a.no_data = "alerting"
        elif nd in ("ok", "ignore", "none", "no", "false", "resolve"):
            a.no_data = "ok"
        elif nd:
            a.no_data, a.no_data_note = "unknown", nd
        if get("enabled").lower() in ("false", "no", "disabled", "inactive", "0", "off", "paused"):
            a.enabled, a.disabled_reason = False, "marked %s in the export" % get("enabled")
        a.created, a.modified = parse_time(get("created")), parse_time(get("modified"))
        a.reason = get("reason")
        q = a.query
        if _DD_METRIC_RE.search(q):
            a.metrics, a.label_keys = dd_metrics(q), dd_label_keys(q)
        elif re.search(r"[a-zA-Z_][\w:]*\s*\{|\(\s*[a-zA-Z_][\w:]*\s*\[", q):
            a.metrics, a.label_keys = promql_metrics(q), promql_label_keys(q)
        else:
            a.metrics = _dedupe(re.findall(r"\b[a-zA-Z][a-zA-Z0-9]*(?:_[a-zA-Z0-9]+)+\b", q))
        a.legacy_terms = legacy_terms_for(name + " " + q)
        alerts.append(a)
    return alerts


# --------------------------------------------------------------------------- #
# Flags
# --------------------------------------------------------------------------- #

FLAG_ORDER = ("NO_OWNER", "OTEL_METRIC", "LABEL_RENAME", "UNIT", "NO_DATA", "SCHEDULE", "MAGIC_THRESHOLD",
              "DUPLICATE", "STALE", "DISABLED")
FLAG_INFO = {
    "NO_OWNER": ("No owner or route", "no-owner", "lost",
                 "Nobody is clearly responsible. Either it notifies no one, or only a catch-all route sees it, "
                 "and nobody can say whether it is still needed."),
    "OTEL_METRIC": ("Vendor-specific metric names", "otel-metric", "breaks",
                    "These names change under OpenTelemetry semantic conventions (and often the attributes and "
                    "units change with them). A rule copied as-is queries a series that no longer exists."),
    "LABEL_RENAME": ("Label keys that typically get renamed", "labels", "breaks",
                     "Filters and groupings on these keys match nothing once resource attributes follow OTel "
                     "naming. Check how your backend translates them."),
    "UNIT": ("Unit-sensitive threshold", "unit", "breaks",
             "The number is only right in the unit it was written for. OTel uses seconds, bytes and 0-1 ratios; "
             "legacy tools often use milliseconds, megabytes and percent."),
    "NO_DATA": ("No-data handling", "no-data", "breaks",
                "What happens when the data stops is exactly what changes during a migration: renamed metrics "
                "look like missing data."),
    "SCHEDULE": ("Time window, schedule or suppression logic", "schedule", "lost",
                 "Business hours, mute timings and suppression rules live outside the query and are easy to "
                 "drop. Each one encodes a decision that needs recording and rebuilding."),
    "MAGIC_THRESHOLD": ("Non-default (magic) threshold", "magic", "lost",
                        "Somebody chose this number for a reason, often after an incident. Ask the owner why, and "
                        "write the reason down before it is reset to a default."),
    "DUPLICATE": ("Duplicate or near-duplicate query", "duplicate", "clean-up",
                  "Same or almost the same condition defined more than once. Migrate one and retire the rest, or "
                  "merge them deliberately."),
    "STALE": ("Very old or never modified", "stale", "clean-up",
              "Untouched for years. It may still be right, or it may watch something that no longer exists. Ask."),
    "DISABLED": ("Disabled, paused or muted", "disabled", "clean-up",
                 "Not active today. Migrating it adds noise; dropping it is usually right, but confirm first."),
}
FIX_SHORT = {"NO_OWNER": "assign an owner and route", "OTEL_METRIC": "map metric names to OTel",
             "LABEL_RENAME": "rename label keys", "UNIT": "rescale the threshold",
             "NO_DATA": "add a no-data or absence check", "DUPLICATE": "merge with its near-duplicate"}
ASK_SHORT = {"MAGIC_THRESHOLD": "record why the threshold is what it is", "SCHEDULE": "record the time window",
             "NO_DATA": "confirm the no-data behaviour", "STALE": "confirm it is still needed"}

CONVENTIONAL_VALUES = {0, 1, 2, 3, 5, 10, 15, 20, 25, 30, 40, 50, 60, 70, 75, 80, 85, 90, 95, 98, 99, 99.5, 99.9,
                       100, 0.01, 0.05, 0.1, 0.2, 0.25, 0.3, 0.5, 0.75, 0.8, 0.85, 0.9, 0.95, 0.98, 0.99, 0.995,
                       0.999}


def is_conventional(v: float) -> bool:
    """Round numbers people pick by default. Anything else is probably a deliberate choice."""
    if v in CONVENTIONAL_VALUES:
        return True
    a = abs(v)
    if a >= 100 and a.is_integer() and int(a) % 50 == 0:
        return True
    if a >= 1024 and a.is_integer() and (int(a) & (int(a) - 1)) == 0:
        return True  # powers of two (bytes)
    digits = ("%.10g" % a).replace(".", "").replace("-", "").lstrip("0").rstrip("0")
    return len(digits) <= 1


def flag_no_owner(a: Alert) -> Optional[Flag]:
    if a.route_blackhole:
        return Flag("NO_OWNER", "routes to %s: it notifies no one" % a.route)
    if a.owner or (a.route and not a.route_catch_all):
        return None
    if a.route_catch_all:
        return Flag("NO_OWNER", "no owner label; only the catch-all route %s receives it" % a.route)
    if a.source == "prometheus":
        return Flag("NO_OWNER", "no owner label, and no Alertmanager config was supplied (--alertmanager) to "
                                "resolve its route")
    if a.source == "grafana":
        return Flag("NO_OWNER", "no contact point on the rule and no team/owner label; routing depends on "
                                "notification policies, which are not in this export")
    return Flag("NO_OWNER", "no owner and no notification target%s"
                % (" (created by %s)" % a.creator if a.creator else ""))


def flag_otel_metric(a: Alert, hits: List[Tuple[str, MapEntry]]) -> Optional[Flag]:
    if not hits:
        return None
    parts = []
    for name, e in hits:
        tgt = " or ".join(t for t, _ in e.targets)
        label = "'%s' (keyword)" % name if e.family.startswith("legacy") else name
        parts.append("%s -> %s" % (label, tgt))
    return Flag("OTEL_METRIC", "; ".join(_dedupe(parts)))


def flag_label_rename(a: Alert) -> Optional[Flag]:
    keys = [k for k in a.label_keys if k in LABEL_RENAMES]
    if not keys:
        return None
    return Flag("LABEL_RENAME", "; ".join("%s -> %s" % (k, LABEL_RENAMES[k][0]) for k in keys))


def source_unit(a: Alert, hits: List[Tuple[str, MapEntry]]) -> str:
    if a.unit_hint:
        return _UNIT_NORMAL.get(a.unit_hint.strip().lower(), a.unit_hint.strip())
    q = a.query
    if re.search(r"\*\s*100\b", q):
        return "%"
    if re.search(r"/\s*\(?\s*1024\s*\*\s*1024\s*\*\s*1024|/\s*1024\s*/\s*1024\s*/\s*1024|"
                 r"/\s*1073741824\b|/\s*1e9\b", q):
        return "GB"
    if re.search(r"/\s*\(?\s*1024\s*\*\s*1024|/\s*1024\s*/\s*1024|/\s*1048576\b|/\s*1e6\b", q):
        return "MB"
    text = " ".join((q, a.threshold))
    if re.search(r"%|percent", text, re.I):
        return "%"
    if re.search(r"\bms\b|\(ms\)|millisecond", text, re.I):
        return "ms"
    for m in a.metrics:
        if re.search(r"_(milliseconds|ms)(_bucket|_sum|_count)?$", m):
            return "ms"
        if re.search(r"_seconds(_total|_bucket|_sum|_count)?$", m):
            return "s"
        if re.search(r"_bytes(_total)?$", m):
            return "By"
        if m.endswith("_ratio"):
            return "1"
        if re.search(r"_(percent|pct)$", m):
            return "%"
    for _, e in hits:
        if e.src_unit:
            return e.src_unit
    return ""


def flag_unit(a: Alert, hits: List[Tuple[str, MapEntry]]) -> Optional[Flag]:
    src = source_unit(a, hits)
    targets = {u for _, e in hits for _, u in e.targets if u}
    tv = a.threshold_value
    issues = []
    if src == "%" and "1" in targets:
        issues.append("threshold%s is a percentage; OTel *.utilization metrics are 0-1 ratios%s"
                      % (" %s" % _fmtnum(tv) if tv is not None else "",
                         " (%s)" % _fmtnum(round(tv / 100.0, 6)) if tv is not None else ""))
    if src == "ms" and "s" in targets:
        issues.append("threshold%s is in milliseconds; the OTel metric is in seconds%s"
                      % (" %s" % _fmtnum(tv) if tv is not None else "",
                         " (%s s)" % _fmtnum(round(tv / 1000.0, 6)) if tv is not None else ""))
    if src in ("KB", "MB", "GB") and "By" in targets:
        issues.append("threshold is in %s; OTel reports bytes (and %s may mean powers of 10 or of 2: ask)"
                      % (src, src))
    conv = re.search(r"\*\s*100\b|/\s*100\b|/\s*1024\b|\*\s*1024\b|/\s*1000\b|\*\s*1000\b|/\s*1e[369]\b|"
                     r"/\s*1048576\b", a.query)
    if conv:
        issues.append("converts units inside the query (%s); keep the same conversion or rescale the threshold"
                      % re.sub(r"\s+", "", conv.group(0)))
    if not issues:
        return None
    return Flag("UNIT", "; ".join(issues))


def flag_no_data(a: Alert, names_change: bool) -> Optional[Flag]:
    note = " (%s)" % a.no_data_note if a.no_data_note else ""
    if a.no_data == "alerting":
        return Flag("NO_DATA", "alerts when data stops%s. Expect it to fire during cutover gaps and whenever metric "
                               "or label names change; plan silences for the parallel run and confirm the new rule "
                               "still alerts on missing data" % note, "info")
    if a.no_data == "ok":
        return Flag("NO_DATA", "treats no data as OK, so if the metric is renamed or stops arriving it goes quiet "
                               "with no error. Ask why it was set this way", "fix" if names_change else "ask")
    if a.no_data in ("silent", "keep_last") and names_change:
        how = "keeps its last state" if a.no_data == "keep_last" else "goes quiet"
        return Flag("NO_DATA", "%s when its series disappears, and it references names that change under OTel: "
                               "a copied rule would never fire. Add an absence or no-data check" % how)
    return None


def flag_schedule(a: Alert) -> Optional[Flag]:
    if not a.schedule:
        return None
    return Flag("SCHEDULE", "; ".join(_dedupe(a.schedule)), "ask")


def flag_magic_threshold(a: Alert) -> Optional[Flag]:
    if a.threshold_value is None or is_conventional(a.threshold_value):
        return None
    v = _fmtnum(a.threshold_value)
    if a.reason:
        return Flag("MAGIC_THRESHOLD", "threshold %s; reason recorded: \"%s\"" % (v, a.reason), "info")
    return Flag("MAGIC_THRESHOLD", "threshold %s: ask the owner why %s, and record the reason" % (v, v), "ask")


def flag_stale(a: Alert, now: dt.datetime, stale_days: int) -> Optional[Flag]:
    detail = ""
    if a.created and a.modified and abs((a.modified - a.created).total_seconds()) < 86400:
        age = (now - a.created).days
        if age >= 365:
            detail = "never modified since it was created on %s (%d days ago)" % (_date(a.created), age)
    elif a.modified:
        age = (now - a.modified).days
        if age >= stale_days:
            detail = "last modified %s (%d days ago)" % (_date(a.modified), age)
    elif a.created:
        age = (now - a.created).days
        if age >= stale_days:
            detail = "created %s (%d days ago); no modification date in the export" % (_date(a.created), age)
    if not detail:
        return None
    return Flag("STALE", detail, "ask")


def flag_disabled(a: Alert) -> Optional[Flag]:
    if a.enabled:
        return None
    return Flag("DISABLED", a.disabled_reason or "disabled", "info")


# --------------------------------------------------------------------------- #
# Duplicates, suggestions, ranking
# --------------------------------------------------------------------------- #


def canonical_query(a: Alert) -> str:
    q = re.sub(r"\s+", "", a.query.lower())
    t = re.sub(r"\s+", "", re.sub(r"\(warning[^)]*\)", "", a.threshold.lower()))
    if t and t not in q:
        q += t  # a threshold kept outside the query (Grafana, CSV) compares like one written inline
    return q


def shape_query(c: str) -> str:
    s = re.sub(r'"[^"]*"|\'[^\']*\'', '""', c)
    s = re.sub(r"(?<![\w)\]}])/[\w.\-]+(?:/[\w.\-]*)*", "/@", s)
    return re.sub(r"\d+(?:\.\d+)?", "#", s)


def _keeper_key(a: Alert, idx: int) -> Tuple[Any, ...]:
    return (not a.enabled, SEV_RANK.get(a.severity, 9), not a.owner, not a.route, idx)


def find_duplicates(alerts: List[Alert], ratio: float = 0.9) -> List[Dict[str, Any]]:
    """Exact duplicates (same normalised query and threshold) and near-duplicates (same shape or very similar)."""
    canon = [canonical_query(a) for a in alerts]
    shapes = [shape_query(c) for c in canon]
    parent = list(range(len(alerts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    buckets: Dict[Tuple[str, ...], List[int]] = {}
    for i, a in enumerate(alerts):
        if not a.query.strip():
            continue
        key = tuple(sorted(set(a.metrics))) or tuple(sorted(a.legacy_terms)) or ("~", shapes[i][:24])
        buckets.setdefault(key, []).append(i)
    for idxs in buckets.values():
        for x in range(len(idxs)):
            for y in range(x + 1, len(idxs)):
                i, j = idxs[x], idxs[y]
                same = canon[i] == canon[j] or shapes[i] == shapes[j]
                if not same and len(idxs) <= 300:
                    same = difflib.SequenceMatcher(None, canon[i], canon[j]).ratio() >= ratio
                if same:
                    parent[find(i)] = find(j)

    comps: Dict[int, List[int]] = {}
    for i in range(len(alerts)):
        comps.setdefault(find(i), []).append(i)
    groups = []
    for members in sorted((m for m in comps.values() if len(m) > 1), key=lambda m: m[0]):
        gid = "D%d" % (len(groups) + 1)
        exact_any = False
        for i in members:
            a = alerts[i]
            a.dup_group = gid
            same = [j for j in members if j != i and canon[j] == canon[i]]
            near = [j for j in members if j != i and canon[j] != canon[i]]
            parts = []
            if same:
                exact_any = True
                keeper = min([i] + same, key=lambda k: _keeper_key(alerts[k], k))
                if keeper != i:
                    a.dup_drop, a.dup_keeper = True, alerts[keeper].name
                parts.append("exact duplicate of %s" % ", ".join("'%s' (%s)" % (alerts[j].name, alerts[j].tool)
                                                                 for j in same))
            if near:
                parts.append("near-duplicate of %s" % ", ".join("'%s' (%s)" % (alerts[j].name, alerts[j].tool)
                                                                for j in near))
            action = "fix" if near and not a.dup_drop else "info"
            a.flags.append(Flag("DUPLICATE", "group %s: %s" % (gid, "; ".join(parts)), action))
        groups.append({"id": gid, "kind": "exact" if all(canon[j] == canon[members[0]] for j in members)
                       else ("mixed" if exact_any else "near"),
                       "alerts": ["%s (%s)" % (alerts[j].name, alerts[j].tool) for j in members]})
    return groups


def suggest(a: Alert) -> Tuple[str, str]:
    codes = set(a.codes())
    if "DISABLED" in codes:
        return "drop", "disabled or muted today; drop unless the owner says it still matters"
    if a.dup_drop:
        return "drop", "exact duplicate of '%s'; migrate that one" % a.dup_keeper
    if "STALE" in codes and "NO_OWNER" in codes and a.severity in ("low", "info", "unknown"):
        return "drop", "old, unowned and low severity; confirm nobody relies on it"
    fixes = _dedupe(FIX_SHORT[f.code] for f in a.flags if f.action == "fix" and f.code in FIX_SHORT)
    if fixes:
        return "fix", "; ".join(fixes)
    asks = _dedupe(ASK_SHORT[f.code] for f in a.flags if f.action == "ask" and f.code in ASK_SHORT)
    if asks:
        return "keep", "keep, but " + "; ".join(asks)
    return "keep", "no migration risk found by these checks"


def owner_guess(a: Alert) -> str:
    if a.owner:
        return "%s (%s)" % (a.owner, a.owner_basis)
    if a.route and not a.route_blackhole and not a.route_catch_all:
        return "whoever receives %s" % a.route
    if a.creator:
        return "%s (creator; may have moved on)" % a.creator
    return "UNASSIGNED: find an owner"


def _route_rank(a: Alert) -> int:
    if a.route_blackhole:
        return 4
    if "pager" in a.route_kinds:
        return 0
    if a.route and not a.route_catch_all:
        return 1
    if a.route:
        return 2
    return 3 if not a.owner else 2


def prove_first(alerts: List[Alert], limit: int = DEFAULT_TOP) -> List[Dict[str, Any]]:
    cands = [a for a in alerts if a.enabled and a.suggestion != "drop"]
    cands.sort(key=lambda a: (SEV_RANK.get(a.severity, 9), _route_rank(a), a.name.lower()))
    out = []
    for a in cands[:limit]:
        fixes = [FLAG_INFO[f.code][1] for f in a.flags if f.action == "fix"]
        route = a.route if a.route and not a.route_blackhole else ""
        if route:
            how = ("In the parallel run, trigger the condition on a test target (or a test copy with a lowered "
                   "threshold) and confirm %s reaches a person who can acknowledge" % route)
        else:
            how = "Assign an owner and a route first, then trigger it in the parallel run and confirm a person is paged"
        if a.no_data == "alerting":
            how += "; also stop the data once and confirm the no-data alert fires"
        out.append({"name": a.name, "tool": a.tool, "severity": a.severity, "route": route or "(none)",
                    "before": ("fix first: " + ", ".join(_dedupe(fixes))) if fixes else "ready to test",
                    "how": how})
    return out


def run_checks(alerts: List[Alert], now: dt.datetime, stale_days: int = DEFAULT_STALE_DAYS,
               top: int = DEFAULT_TOP) -> Dict[str, Any]:
    used_entries: Dict[str, Tuple[MapEntry, List[str]]] = {}
    used_labels: Dict[str, int] = {}
    for a in alerts:
        a.flags = []
        a.dup_group, a.dup_drop, a.dup_keeper = "", False, ""
        hits = otel_hits(a)
        for name, e in hits:
            used_entries.setdefault(e.pattern, (e, []))[1].append(name)
        for k in a.label_keys:
            if k in LABEL_RENAMES:
                used_labels[k] = used_labels.get(k, 0) + 1
        otel_f, label_f = flag_otel_metric(a, hits), flag_label_rename(a)
        for f in (flag_no_owner(a), otel_f, label_f, flag_unit(a, hits),
                  flag_no_data(a, bool(otel_f or label_f)), flag_schedule(a), flag_magic_threshold(a),
                  flag_stale(a, now, stale_days), flag_disabled(a)):
            if f is not None:
                a.flags.append(f)
    groups = find_duplicates(alerts)
    for a in alerts:
        a.flags.sort(key=lambda f: FLAG_ORDER.index(f.code))
        a.suggestion, a.suggestion_reason = suggest(a)
        a.owner_to_confirm = owner_guess(a)
    flag_counts = {c: sum(1 for a in alerts if c in a.codes()) for c in FLAG_ORDER}
    sugg = {s: sum(1 for a in alerts if a.suggestion == s) for s in ("keep", "fix", "drop")}
    by_tool: Dict[str, int] = {}
    for a in alerts:
        by_tool[a.tool] = by_tool.get(a.tool, 0) + 1
    sev = {s: sum(1 for a in alerts if a.severity == s) for s in SEVERITIES}
    return {"alerts": alerts, "duplicates": groups, "prove_first": prove_first(alerts, top),
            "flag_counts": flag_counts, "suggestion_counts": sugg, "by_tool": by_tool, "severity_counts": sev,
            "otel_reference": [(e, _dedupe(names)) for e, names in used_entries.values()],
            "label_reference": sorted(used_labels.items())}


# --------------------------------------------------------------------------- #
# Loading inputs
# --------------------------------------------------------------------------- #

INPUT_KINDS = {"prometheus": "Prometheus rules", "grafana": "Grafana alert rules", "datadog": "Datadog monitors",
               "csv": "Generic CSV"}
INPUT_EXTS = {"prometheus": (".yml", ".yaml", ".json"), "alertmanager": (".yml", ".yaml", ".json"),
              "grafana": (".json", ".yml", ".yaml"), "datadog": (".json",), "csv": (".csv",)}


def build_inventory(sources: Sequence[Tuple[str, str, str]],
                    alertmanager: Optional[Tuple[str, str]] = None) -> Tuple[List[Alert], List[Dict[str, Any]],
                                                                             List[Dict[str, str]]]:
    """sources: (kind, name, text). Returns (alerts, inputs read, files not read)."""
    alerts: List[Alert] = []
    inputs: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    am = None
    if alertmanager:
        name, text = alertmanager
        try:
            am = parse_alertmanager(parse_documents(text, name), name)
            inputs.append({"kind": "Alertmanager config", "file": name, "alerts": "-",
                           "note": "%d receivers, %d time intervals, %d inhibit rules (used for routing)"
                                   % (len(am.receivers), len(am.time_intervals), len(am.inhibit_rules))})
        except InputError as exc:
            errors.append({"file": name, "reason": str(exc)})
    for kind, name, text in sources:
        note = ""
        try:
            if kind == "csv":
                got = parse_csv_text(text, name)
            else:
                docs = parse_documents(text, name)
                if kind == "prometheus":
                    got, rec = parse_prometheus(docs, name, am)
                    note = "%d recording rule(s) skipped" % rec if rec else ""
                elif kind == "grafana":
                    got = parse_grafana(docs, name)
                elif kind == "datadog":
                    got = parse_datadog(docs, name)
                else:
                    raise InputError("unknown input kind %r" % kind)
        except (InputError, csv.Error) as exc:
            errors.append({"file": name, "reason": str(exc)})
            continue
        if not got:
            errors.append({"file": name, "reason": "no alert definitions recognised; is this the right input type "
                                                   "(%s)?" % INPUT_KINDS.get(kind, kind)})
            continue
        for a in got:
            a.severity = normalize_severity(a.severity_raw)
        inputs.append({"kind": INPUT_KINDS.get(kind, kind), "file": name, "alerts": len(got), "note": note})
        alerts += got
    return alerts, inputs, errors


def expand_paths(patterns: Sequence[str], exts: Tuple[str, ...]) -> Tuple[List[str], List[str]]:
    """Expand directories (recursively, by extension) and glob patterns. Returns (files, missing)."""
    files, missing = [], []
    for p in patterns:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs.sort()
                files += [os.path.join(root, n) for n in sorted(names) if n.lower().endswith(exts)]
        elif any(c in p for c in "*?["):
            hits = sorted(h for h in glob.glob(p, recursive=True) if os.path.isfile(h))
            if not hits:
                missing.append(p)
            files += hits
        elif os.path.isfile(p):
            files.append(p)
        else:
            missing.append(p)
    return files, missing


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        return fh.read()


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #


def _cell(v: Any) -> str:
    s = str(v if v is not None else "")
    return re.sub(r"\s+", " ", s.replace("|", "\\|")).strip() or "-"


def _table(columns: List[str], rows: List[List[Any]], max_rows: int = MAX_ROWS) -> List[str]:
    lines = ["| " + " | ".join(_cell(c) for c in columns) + " |",
             "|" + "|".join("---" for _ in columns) + "|"]
    for r in rows[:max_rows]:
        lines.append("| " + " | ".join(_cell(c) for c in r) + " |")
    if len(rows) > max_rows:
        lines.append("")
        lines.append("_...and %d more. Use --json or --csv-out for the full list._" % (len(rows) - max_rows))
    return lines


def _short_list(items: List[str], n: int = 3) -> str:
    if not items:
        return "-"
    s = ", ".join(items[:n])
    return s + (" +%d more" % (len(items) - n) if len(items) > n else "")


def _owner_route(a: Alert) -> str:
    bits = []
    if a.owner:
        bits.append("owner: %s" % a.owner)
    if a.route:
        bits.append("route: %s" % a.route)
    elif a.route_note:
        bits.append("route: %s" % a.route_note)
    return "; ".join(bits) or "none"


def render_markdown(result: Dict[str, Any], meta: Dict[str, Any]) -> str:
    alerts: List[Alert] = result["alerts"]
    now: dt.datetime = meta["now"]
    L: List[str] = []
    L.append("# Alert Archaeology Report")
    L.append("")
    L.append("- **Generated:** %s" % now.strftime("%Y-%m-%d %H:%M UTC"))
    L.append("- **Mode:** %s" % ("demo (built-in fictional data)" if meta.get("demo") else "offline, from exported files"))
    L.append("- **Alert definitions:** %d from %d input file(s)" % (len(alerts), len(meta.get("inputs") or [])))
    L.append("- **Stale after:** %d days without modification" % meta.get("stale_days", DEFAULT_STALE_DAYS))
    L.append("- **Tool:** alert-archaeology %s" % __version__)
    L.append("")
    L.append("> Built offline from exported files. The tool made no network calls and changed nothing in any "
             "monitoring system. Every flag and every keep/fix/drop suggestion is a heuristic starting point: "
             "confirm each one with the alert's owner.")
    L.append("")

    L.append("## Summary")
    L.append("")
    L += _table(["Input", "File", "Alerts", "Note"],
                [[i["kind"], i["file"], i["alerts"], i["note"]] for i in meta.get("inputs") or []])
    L.append("")
    if meta.get("errors"):
        L.append("Some files could not be used. See [Files not read](#files-not-read).")
        L.append("")
    sev = result["severity_counts"]
    L.append("**Severity (normalised):** " + ", ".join("%s %d" % (s, sev[s]) for s in SEVERITIES if sev[s]))
    L.append("")
    sc = result["suggestion_counts"]
    L.append("**Suggested (heuristic):** keep %d, fix %d, drop %d" % (sc["keep"], sc["fix"], sc["drop"]))
    L.append("")
    L += _table(["Flag", "Tag", "Alerts", "Risk", "Why it matters"],
                [[FLAG_INFO[c][0], FLAG_INFO[c][1], result["flag_counts"][c], FLAG_INFO[c][2], FLAG_INFO[c][3]]
                 for c in FLAG_ORDER])
    L.append("")
    L.append("Risk: **breaks** = a copied rule stops working or fires wrongly; **lost** = knowledge that disappears "
             "unless someone writes it down; **clean-up** = noise to retire rather than migrate.")
    L.append("")

    pf = result["prove_first"]
    L.append("## Prove these first")
    L.append("")
    L.append("The %d most critical alerts, ranked by severity and then by how directly the route reaches a person "
             "(pager first). Test each one end to end during the parallel run, before the old platform is "
             "switched off. Alerts suggested for drop are left out." % len(pf))
    L.append("")
    if pf:
        L += _table(["#", "Alert", "Source", "Severity", "Route", "Before you test", "How to prove it"],
                    [[n, p["name"], p["tool"], p["severity"], p["route"], p["before"], p["how"]]
                     for n, p in enumerate(pf, 1)])
    else:
        L.append("_No alerts to rank._")
    L.append("")

    L.append("## Inventory")
    L.append("")
    L.append("One row per alert definition. **Suggested** is a heuristic, not a decision; **Owner to confirm** is "
             "the best guess at who should make that decision. Flag tags are explained in the summary table.")
    L.append("")
    rows = []
    for n, a in enumerate(alerts, 1):
        metrics = _short_list(a.metrics) if a.metrics else (
            _short_list(["'%s' (keyword)" % t for t in a.legacy_terms]) if a.legacy_terms else "-")
        rows.append([n, a.name, a.tool, a.severity, _owner_route(a), a.threshold or "-", metrics,
                     _short_list(a.label_keys, 5), ", ".join(FLAG_INFO[c][1] for c in a.codes()) or "-",
                     "%s: %s" % (a.suggestion, a.suggestion_reason), a.owner_to_confirm])
    L += _table(["#", "Alert", "Source", "Severity", "Owner / route", "Threshold", "Metrics", "Label keys", "Flags",
                 "Suggested (heuristic)", "Owner to confirm"], rows)
    L.append("")

    L.append("## Flags in detail")
    L.append("")
    for code in FLAG_ORDER:
        hit = [(n, a, a.flag(code)) for n, a in enumerate(alerts, 1) if a.flag(code)]
        L.append("### %s (%d)" % (FLAG_INFO[code][0], len(hit)))
        L.append("")
        L.append(FLAG_INFO[code][3])
        L.append("")
        if hit:
            L += _table(["#", "Alert", "Source", "Detail"], [[n, a.name, a.tool, f.detail] for n, a, f in hit])
        else:
            L.append("_None found._")
        L.append("")

    if result["duplicates"]:
        L.append("## Duplicate groups")
        L.append("")
        L += _table(["Group", "Kind", "Alerts"], [[g["id"], g["kind"], "; ".join(g["alerts"])]
                                                 for g in result["duplicates"]])
        L.append("")

    qs = []
    for a in alerts:
        for f in a.flags:
            if f.action == "ask" or (f.code == "NO_OWNER"):
                qs.append([a.name, a.owner_to_confirm, FLAG_INFO[f.code][1], f.detail])
    L.append("## Questions for owners")
    L.append("")
    L.append("Your legacy monitoring is a requirements document. These answers are the requirements: record them "
             "next to the new rule (an annotation, a runbook line or a ticket) so the next migration doesn't have to "
             "rediscover them.")
    L.append("")
    if qs:
        L += _table(["Alert", "Ask", "About", "Context"], qs)
    else:
        L.append("_No open questions._")
    L.append("")

    L.append("## OpenTelemetry naming reference used in this report")
    L.append("")
    L.append("A small built-in table of common host, system and HTTP metrics. **It is not exhaustive**, and the "
             "OpenTelemetry semantic conventions keep evolving: verify each mapping against the semantic conventions "
             "version and the receivers (for example hostmetrics, kubeletstats, k8s_cluster) you actually deploy.")
    L.append("")
    if result["otel_reference"]:
        L += _table(["Found in your alerts", "Family", "OTel equivalent", "Note"],
                    [[", ".join(names), e.family, " or ".join("%s%s" % (t, " [%s]" % u if u else "")
                                                             for t, u in e.targets), e.note]
                     for e, names in result["otel_reference"]])
    else:
        L.append("_No mapped metric names were found._")
    L.append("")
    if result["label_reference"]:
        L += _table(["Label key", "Alerts using it", "Typical OTel attribute", "Note"],
                    [[k, n, LABEL_RENAMES[k][0], LABEL_RENAMES[k][1]] for k, n in result["label_reference"]])
        L.append("")
    L.append("If the new backend is Prometheus-compatible, OTel names are translated again on the way in: dots "
             "become underscores, unit suffixes are added (`system.cpu.utilization` is typically "
             "`system_cpu_utilization_ratio`, `http.server.request.duration` becomes "
             "`http_server_request_duration_seconds`), `service.name` becomes `job`, `service.instance.id` becomes "
             "`instance`, and other resource attributes may only appear on `target_info` unless you promote them. "
             "Write the new rules against the names your backend actually stores.")
    L.append("")

    L.append("## Methodology")
    L.append("")
    L.append("1. **Read.** Each exported file is parsed locally: JSON with the Python standard library, YAML with a "
             "small built-in reader for the subset that rule files use. Recording rules are counted and skipped.")
    L.append("2. **Normalise.** Every alert definition becomes one row: name, source, severity (mapped onto "
             "critical/high/medium/low/info; bare numbers stay unknown because tools disagree on their order), "
             "owner and route, threshold, and the metric names and label keys referenced in its query.")
    L.append("3. **Route.** Prometheus rules are walked through the Alertmanager routing tree using each rule's "
             "static labels (honouring `continue`, mute and active time intervals, and inhibit rules). Grafana "
             "rules use the rule's contact point; Datadog monitors use the @-handles in the message; CSV rows use "
             "the owner and notify columns.")
    L.append("4. **Flag.** Ten heuristics, listed in the summary. Magic thresholds are numbers that are not round "
             "defaults (for example 92 or 7.5, but not 90 or 0.95). Duplicates are matched on the normalised query "
             "and threshold (exact) or on the same query shape or 90%+ text similarity within the same metric set "
             "(near). Staleness uses modification timestamps where the export has them.")
    L.append("5. **Suggest.** drop: disabled or muted, an exact duplicate of a better-owned copy, or old + unowned "
             "+ low severity. fix: anything that breaks under OTel naming, units or no-data handling, has no owner, "
             "or has a near-duplicate to merge. keep: everything else, with any questions to record.")
    L.append("6. **Rank.** \"Prove these first\" sorts the alerts that are not dropped by severity, then by route "
             "(pager, other named route, catch-all or owner only, none).")
    L.append("")

    L.append("## Limitations")
    L.append("")
    L.append("- It reads definitions, not history. It cannot tell whether an alert ever fired or was acted on, "
             "which is the strongest keep/drop signal. Pull firing history from your current tool before you "
             "decide.")
    L.append("- The YAML reader handles the subset rule files use; anchors, aliases, tags and merge keys are refused. "
             "Convert such files to JSON first (for example `yq -o=json`, or `kubectl get prometheusrules -A -o "
             "json`).")
    L.append("- Alertmanager routing is evaluated with each rule's static labels only. Labels that come from the "
             "series at runtime (such as `instance` or `job`) are unknown, so matchers on them are treated as empty.")
    L.append("- Grafana notification policies and mute timing definitions are separate objects and are not in the "
             "rule export. Datadog downtimes are separate objects (`GET /api/v1/downtime`) and are not read.")
    L.append("- The OTel mapping table is deliberately small and not exhaustive. Legacy CSV rows are matched by "
             "keywords, which is approximate.")
    L.append("- Metric names and label keys are extracted with pattern matching, not a full PromQL or Datadog "
             "query parser. Unusual queries may be read incompletely.")
    L.append("- Prometheus rule files carry no timestamps. Use your Git history (for example `git log --follow`) "
             "to judge their age.")
    L.append("- Magic-threshold, duplicate and stale detection are heuristics. The owner decides.")
    L.append("")

    if meta.get("errors"):
        L.append("## Files not read")
        L.append("")
        L.append("These files were skipped, so the inventory above is incomplete.")
        L.append("")
        L += _table(["File", "Reason"], [[e["file"], e["reason"]] for e in meta["errors"]])
        L.append("")

    L.append("---")
    L.append("")
    L.append(FOOTER)
    L.append("")
    return "\n".join(L)


def render_json(result: Dict[str, Any], meta: Dict[str, Any]) -> str:
    out = {
        "tool": "alert-archaeology",
        "version": __version__,
        "generated_at": meta["now"].strftime("%Y-%m-%dT%H:%M:%SZ"),
        "demo": bool(meta.get("demo")),
        "inputs": meta.get("inputs") or [],
        "files_not_read": meta.get("errors") or [],
        "summary": {"alerts": len(result["alerts"]), "flags": result["flag_counts"],
                    "suggestions": result["suggestion_counts"], "severity": result["severity_counts"]},
        "prove_first": result["prove_first"],
        "duplicates": result["duplicates"],
        "alerts": [a.to_dict() for a in result["alerts"]],
        "note": "Suggestions are heuristic. Confirm each one with the alert's owner.",
    }
    return json.dumps(out, indent=2, default=str)


CSV_COLUMNS = ["#", "name", "source", "file", "group", "severity", "severity_raw", "owner", "route", "threshold",
               "metrics", "label_keys", "flags", "flag_details", "suggested", "suggestion_reason",
               "owner_to_confirm", "duplicate_group", "no_data", "schedule", "created", "modified", "query"]


def _csv_safe(v: Any) -> str:
    """Stop spreadsheet apps from treating a cell as a formula (CSV injection)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def render_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for n, a in enumerate(result["alerts"], 1):
        w.writerow([_csv_safe(x) for x in (
            n, a.name, a.tool, a.file, a.group, a.severity, a.severity_raw, a.owner, a.route, a.threshold,
            " ".join(a.metrics or ["~" + t for t in a.legacy_terms]), " ".join(a.label_keys),
            " ".join(FLAG_INFO[c][1] for c in a.codes()), " | ".join("%s: %s" % (f.code, f.detail) for f in a.flags),
            a.suggestion, a.suggestion_reason, a.owner_to_confirm, a.dup_group, a.no_data, " | ".join(a.schedule),
            _iso(a.created) or "", _iso(a.modified) or "", a.query)])
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# Demo data (entirely fictional)
# --------------------------------------------------------------------------- #

DEMO_PROMETHEUS = """\
# Fictional demo rules for alert-archaeology. Not from any real system.
groups:
  - name: node.rules
    rules:
      - record: instance:node_cpu_utilisation:rate5m
        expr: 1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m]))
      - alert: HostHighCPU
        expr: 100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100) > 90
        for: 10m
        labels:
          severity: warning
          team: platform
        annotations:
          summary: "CPU above 90% on {{ $labels.instance }}"  # a trailing comment
      - alert: DiskAlmostFull
        expr: (node_filesystem_avail_bytes{mountpoint="/var",fstype!="tmpfs"} / node_filesystem_size_bytes{mountpoint="/var",fstype!="tmpfs"}) * 100 < 7.5
        for: 15m
        labels:
          severity: critical
          team: platform
        annotations:
          summary: /var below 7.5% free on {{ $labels.instance }}
      - alert: HostDown
        expr: up{job="node"} == 0
        for: 5m
        labels:
          severity: critical
      - alert: NodeMemoryPressure
        expr: node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes < 0.1
        for: 10m
        labels: {severity: warning, team: platform}
      - alert: LowMemory
        expr: node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes < 0.15
        labels:
          severity: warning
          team: platform

  - name: checkout.rules
    rules:
      - alert: CheckoutLatencyHigh
        expr: |
          histogram_quantile(0.99,
            sum by (le, service) (rate(http_request_duration_seconds_bucket{service="checkout", env="prod"}[5m]))
          ) > 1.5
        for: 5m
        labels:
          severity: critical
          team: payments
        annotations:
          runbook_url: https://runbooks.example.com/checkout-latency
      - alert: CheckoutErrorRateBusinessHours
        expr: >-
          sum(rate(http_requests_total{service="checkout", code=~"5.."}[5m]))
          / sum(rate(http_requests_total{service="checkout"}[5m])) > 0.025
          and on() (hour() >= 13 and hour() < 23)
        labels:
          severity: critical
          team: payments
        annotations:
          threshold_reason: '2.5% is the card processor''s SLA penalty line (INC-2291)'
      - alert: PaymentsBatchMissing
        expr: absent(up{job="payments-batch"})
        for: 30m
        labels:
          severity: critical
          team: payments
      - alert: PaymentsPodRestarts
        expr: increase(kube_pod_container_status_restarts_total{namespace="payments"}[15m]) > 3
        labels:
          severity: info
"""

DEMO_ALERTMANAGER = """\
# Fictional demo Alertmanager config. Secrets are placeholders.
global:
  resolve_timeout: 5m
route:
  receiver: default-email
  group_by: ['alertname', 'team']
  routes:
    - matchers:
        - team="payments"
      receiver: payments-pagerduty
      routes:
        - matchers: ['severity=~"warning|info"']
          receiver: payments-slack
    - match:
        team: platform
      receiver: platform-opsgenie
      mute_time_intervals:
        - sunday-maintenance
    - matchers: ['severity="info"']
      receiver: blackhole
receivers:
  - name: default-email
    email_configs:
      - to: ops-all@example.com
  - name: payments-pagerduty
    pagerduty_configs:
      - routing_key: REDACTED
  - name: payments-slack
    slack_configs:
      - channel: '#payments-alerts'   # quoted, so the # is not a comment
  - name: platform-opsgenie
    opsgenie_configs:
      - api_key: REDACTED
  - name: blackhole
time_intervals:
  - name: sunday-maintenance
    time_intervals:
      - weekdays: ['sunday']
        times:
          - start_time: '02:00'
            end_time: '04:00'
        location: America/New_York
inhibit_rules:
  - source_matchers: ['alertname="HostDown"']
    target_matchers: ['severity="warning"']
    equal: ['instance']
"""


def _grafana_rule(uid: str, title: str, expr: str, op: str, value: float, **extra: Any) -> Dict[str, Any]:
    rule = {
        "uid": uid, "title": title, "ruleGroup": extra.pop("group", "default"),
        "folderUID": extra.pop("folder", "ops"), "condition": "C",
        "data": [
            {"refId": "A", "datasourceUid": "prom-main", "relativeTimeRange": {"from": 600, "to": 0},
             "model": {"refId": "A", "expr": expr}},
            {"refId": "B", "datasourceUid": "__expr__", "model": {"refId": "B", "type": "reduce",
                                                                  "expression": "A", "reducer": "last"}},
            {"refId": "C", "datasourceUid": "__expr__",
             "model": {"refId": "C", "type": "threshold", "expression": "B",
                       "conditions": [{"evaluator": {"type": op, "params": [value]}}]}},
        ],
        "execErrState": "Error", "for": "5m", "isPaused": False,
    }
    rule.update(extra)
    return rule


DEMO_GRAFANA = json.dumps([
    _grafana_rule("api-p95", "API p95 latency",
                  'histogram_quantile(0.95, sum by (le) (rate(http_server_duration_milliseconds_bucket'
                  '{service_name="api", env="prod"}[5m])))', "gt", 750, group="api", folder="api",
                  noDataState="OK", labels={"team": "api", "severity": "high"},
                  annotations={"summary": "API p95 over 750 ms"}, updated="2024-02-10T15:04:05Z",
                  notification_settings={"receiver": "api-oncall-pagerduty"}),
    _grafana_rule("q-payments", "Payments queue depth", 'sum(rabbitmq_queue_messages_ready{queue="payments"})',
                  "gt", 1180, group="payments", folder="payments", noDataState="Alerting",
                  labels={"severity": "critical"}, updated="2021-03-15T09:00:00Z"),
    _grafana_rule("disk-var-copy", "Disk /var almost full (Grafana copy)",
                  '(node_filesystem_avail_bytes{mountpoint="/var",fstype!="tmpfs"} / '
                  'node_filesystem_size_bytes{mountpoint="/var",fstype!="tmpfs"}) * 100',
                  "lt", 7.5, group="hosts", noDataState="NoData",
                  labels={"team": "platform", "severity": "warning"}, updated="2023-06-01T12:00:00Z",
                  notification_settings={"receiver": "platform-email", "active_time_intervals": ["business-hours"]}),
    _grafana_rule("legacy-cron", "Legacy cron heartbeat",
                  'time() - cron_last_run_timestamp_seconds{job="legacy-cron"}', "gt", 90000, group="hosts",
                  noDataState="KeepLast", labels={"severity": "warning"}, updated="2020-01-20T08:00:00Z",
                  isPaused=True),
], indent=2)

DEMO_DATADOG = json.dumps([
    {"id": 1001, "name": "[P1] Web CPU high on {{host.name}}", "type": "metric alert",
     "query": "avg(last_10m):avg:system.cpu.user{env:prod,service:web} by {host} > 92",
     "message": "CPU is high. {{#is_alert}}@pagerduty-web-oncall{{/is_alert}} @slack-web-alerts",
     "tags": ["team:web", "service:web"], "priority": 1,
     "options": {"thresholds": {"critical": 92, "warning": 85}, "notify_no_data": False},
     "creator": {"email": "web-lead@example.com"},
     "created": "2019-05-02T10:00:00.000000+00:00", "modified": "2019-05-02T10:00:00.000000+00:00"},
    {"id": 1002, "name": "Disk in use /data", "type": "metric alert",
     "query": "max(last_5m):max:system.disk.in_use{device:/dev/sdb1} by {host} > 0.88",
     "message": "Disk filling up. @ops-storage@example.com", "tags": ["team:storage"], "priority": 2,
     "options": {"thresholds": {"critical": 0.88}, "notify_no_data": True, "no_data_timeframe": 20},
     "created": "2022-09-01T09:00:00+00:00", "modified": "2025-08-14T16:30:00+00:00"},
    {"id": 1003, "name": "Checkout p99 latency (APM)", "type": "query alert",
     "query": "percentile(last_5m):p99:trace.http.request{service:checkout,env:prod} > 2",
     "message": "Checkout is slow. Business hours: page the team; nights: Slack only. @slack-payments-alerts",
     "tags": ["service:checkout"], "priority": None,
     "options": {"thresholds": {"critical": 2}, "notify_no_data": False},
     "created": "2023-04-04T12:00:00+00:00", "modified": "2025-01-20T12:00:00+00:00"},
    {"id": 1004, "name": "Nightly reconciliation did not complete", "type": "metric alert",
     "query": "sum(last_1h):sum:recon.jobs.completed{job:nightly}.as_count() < 1",
     "message": "Nightly recon missing. See runbook.", "tags": [], "priority": 2,
     "options": {"thresholds": {"critical": 1}, "notify_no_data": True,
                 "scheduling_options": {"custom_schedule": {"recurrences": [
                     {"rrule": "FREQ=DAILY;BYHOUR=6;BYMINUTE=0", "timezone": "America/New_York"}]}}},
     "creator": {"email": "former.engineer@example.com"},
     "created": "2022-01-10T08:00:00+00:00", "modified": "2022-01-10T08:00:00+00:00"},
], indent=2)

DEMO_CSV = """\
name,query,threshold,severity,owner,notify,schedule,tool,unit,created,modified,no_data,reason
UIM disk usage /opt,cdm: disk usage % /opt,92,critical,Unix team,unix-oncall@example.com,24x7,Nimsoft,%,2014-06-01,2014-06-01,,
UIM disk usage /var,cdm: disk usage % /var,92,critical,Unix team,unix-oncall@example.com,24x7,Nimsoft,%,2015-02-11,2019-07-30,,
UIM CPU usage,cdm: cpu usage % total,90,major,,,,Nimsoft,%,2013-09-20,2013-09-20,,
SolarWinds node down,Node status = Down (ICMP),,critical,Network ops,noc-pager,24x7,SolarWinds,,2017-04-04,2024-11-02,,
SolarWinds interface utilization,Interface % utilization > 85 for 15 minutes,85,warning,Network ops,noc-email@example.com,Mon-Fri 07:00-19:00,SolarWinds,%,2017-04-04,2017-04-04,,
AppD Checkout ART,Business Transaction Checkout - Average Response Time (ms),1200,critical,Payments,payments-pagerduty,24x7,AppDynamics,ms,2018-10-01,2023-03-12,,
AppD Checkout errors per minute,Business Transaction Checkout - Errors per Minute,37,high,Payments,payments-pagerduty,Mon-Fri 08:00-18:00 America/New_York,AppDynamics,count,2018-10-01,2021-05-05,,37 = 3x normal peak EPM after the 2020 Black Friday incident
Exchange delivery queue,perfmon: MSExchangeTransport Queues\\Aggregate Delivery Queue Length (All Queues),250,minor,Messaging,msg-team@example.com,,SolarWinds,count,2016-08-08,2016-08-08,ok,
"""


def demo_sources() -> Tuple[List[Tuple[str, str, str]], Tuple[str, str]]:
    return ([("prometheus", "demo/prometheus-rules.yml", DEMO_PROMETHEUS),
             ("grafana", "demo/grafana-alert-rules.json", DEMO_GRAFANA),
             ("datadog", "demo/datadog-monitors.json", DEMO_DATADOG),
             ("csv", "demo/legacy-alerts.csv", DEMO_CSV)],
            ("demo/alertmanager.yml", DEMO_ALERTMANAGER))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="alert_archaeology.py",
        description=("Inventory exported alert definitions before a monitoring migration and flag what is likely "
                     "to break or be lost. Offline and read-only: it only reads the files you name."),
    )
    p.add_argument("--prometheus", nargs="+", action="extend", default=[], metavar="PATH",
                   help="Prometheus rule files (YAML or JSON), PrometheusRule JSON from kubectl, or a "
                        "/api/v1/rules response. Directories and globs are expanded.")
    p.add_argument("--alertmanager", metavar="PATH",
                   help="Alertmanager config (YAML or JSON) used to resolve routes for Prometheus rules")
    p.add_argument("--grafana", nargs="+", action="extend", default=[], metavar="PATH",
                   help="Grafana alert rules JSON from GET /api/v1/provisioning/alert-rules (or the export format)")
    p.add_argument("--datadog", nargs="+", action="extend", default=[], metavar="PATH",
                   help="Datadog monitors JSON from GET /api/v1/monitor")
    p.add_argument("--csv", nargs="+", action="extend", default=[], metavar="PATH",
                   help="generic CSV: name, query, threshold, severity, owner, notify, schedule (+ optional columns)")
    p.add_argument("--demo", action="store_true", help="run on built-in fictional data; no input files needed")
    p.add_argument("-o", "--output", default=DEFAULT_OUTPUT, help="Markdown report path (default: %(default)s)")
    p.add_argument("--json", nargs="?", const=DEFAULT_JSON, default=None, metavar="PATH",
                   help="also write JSON (default path: %s)" % DEFAULT_JSON)
    p.add_argument("--csv-out", nargs="?", const=DEFAULT_CSV, default=None, metavar="PATH",
                   help="also write the inventory as CSV (default path: %s)" % DEFAULT_CSV)
    p.add_argument("--stale-days", type=int, default=DEFAULT_STALE_DAYS,
                   help="flag rules not modified for this many days (default: %(default)s)")
    p.add_argument("--top", type=int, default=DEFAULT_TOP, help="size of the 'Prove these first' list (default: 10)")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def _same_path(a: str, b: str) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def main(argv: Optional[List[str]] = None, now: Optional[dt.datetime] = None) -> int:
    args = build_parser().parse_args(argv)
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    log = (lambda m: None) if args.quiet else (lambda m: print(m, file=sys.stderr))

    if args.stale_days < 1 or args.top < 1:
        print("error: --stale-days and --top must be at least 1", file=sys.stderr)
        return 2

    sources: List[Tuple[str, str, str]] = []
    am_source: Optional[Tuple[str, str]] = None
    read_errors: List[Dict[str, str]] = []
    input_paths: List[str] = []
    if args.demo:
        log("Demo mode: using built-in fictional data. Nothing is read from disk.")
        sources, am_source = demo_sources()
    else:
        missing: List[str] = []
        plan: List[Tuple[str, str]] = []
        for kind in ("prometheus", "grafana", "datadog", "csv"):
            files, miss = expand_paths(getattr(args, kind), INPUT_EXTS[kind])
            plan += [(kind, f) for f in files]
            missing += miss
        if args.alertmanager and not os.path.isfile(args.alertmanager):
            missing.append(args.alertmanager)
        if missing:
            print("error: input not found: %s" % ", ".join(missing), file=sys.stderr)
            return 2
        if not plan:
            print("error: no input files. Pass --prometheus, --grafana, --datadog and/or --csv (see --help), or "
                  "try --demo.", file=sys.stderr)
            return 2
        input_paths = [f for _, f in plan] + ([args.alertmanager] if args.alertmanager else [])
        for outp in (args.output, args.json, args.csv_out):
            if outp and any(_same_path(outp, i) for i in input_paths):
                print("error: refusing to overwrite input file %s with a report" % outp, file=sys.stderr)
                return 2
        if args.alertmanager:
            try:
                am_source = (args.alertmanager, _read_text(args.alertmanager))
            except (OSError, UnicodeDecodeError) as exc:
                read_errors.append({"file": args.alertmanager, "reason": "could not read: %s" % exc})
        for kind, f in plan:
            try:
                sources.append((kind, f, _read_text(f)))
            except (OSError, UnicodeDecodeError) as exc:
                read_errors.append({"file": f, "reason": "could not read: %s" % exc})

    alerts, inputs, errors = build_inventory(sources, am_source)
    errors = read_errors + errors
    for e in errors:
        log("warning: skipped %s: %s" % (e["file"], e["reason"]))
    result = run_checks(alerts, now, args.stale_days, args.top)
    meta = {"now": now, "demo": args.demo, "stale_days": args.stale_days, "inputs": inputs, "errors": errors}
    with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_markdown(result, meta))
    log("Wrote %s" % args.output)
    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_json(result, meta))
        log("Wrote %s" % args.json)
    if args.csv_out:
        with open(args.csv_out, "w", encoding="utf-8", newline="") as fh:
            fh.write(render_csv(result))
        log("Wrote %s" % args.csv_out)
    sc = result["suggestion_counts"]
    log("%d alert definitions: keep %d, fix %d, drop %d (suggested). Files not read: %d."
        % (len(alerts), sc["keep"], sc["fix"], sc["drop"], len(errors)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
