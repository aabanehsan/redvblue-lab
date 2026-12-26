"""Log detector.

Reads an nginx access log (and optionally an sshd log) and a rule file, and prints `detection` events that
`rvb score` understands. Each rule names an ATT&CK technique and the service it
watches. A rule hit is linked to the `attack_step` event with the same
technique and target, so the blue team gets credit only for what the red team
really did.

The detector only reads files. It does not touch the network or the lab.

Rule file (JSON):

    {"rules": [{"id": "web-backup-read", "technique": "T1552.001", "target": "web",
                "description": "...", "match": {"method": ["GET"],
                "path_prefix": "/backup/", "status": [200]}}]}

`match` keys are all optional and all must hold: `method` (list), `status`
(list of ints), `path_equals`, `path_prefix`, `path_regex`, `user_agent_regex`.
A rule needs at least one of the path or user agent keys.

An sshd rule uses a single key instead, `message_regex`, matched against the
log message (the text after the timestamp). It cannot be mixed with the web
keys. The sshd log is the output of `docker compose logs --timestamps ssh`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Iterator

from .scoring import EventError

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
WEB_KEYS = {"method", "status", "path_equals", "path_prefix", "path_regex", "user_agent_regex"}
MATCH_KEYS = WEB_KEYS | {"message_regex"}
NEEDS_ONE_OF = {"path_equals", "path_prefix", "path_regex", "user_agent_regex"}
# ssh-1  | 2026-12-23T19:00:05.123456789Z Accepted password for student from 10.77.0.1 port 41234 ssh2
SSHD_LINE = re.compile(
    r"^(?:\S+\s+\|\s+)?(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\s+(?P<msg>.+)$"
)
# 10.77.0.3 - - [23/Dec/2026:19:50:21 +0000] "GET /backup/ HTTP/1.1" 200 312 "-" "ua"
LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
# A hit may be logged a moment before the emulator stamps its own step.
SLACK = 5.0


@dataclass
class Rule:
    id: str
    technique: str
    target: str
    description: str = ""
    method: tuple[str, ...] = ()
    status: tuple[int, ...] = ()
    path_equals: str | None = None
    path_prefix: str | None = None
    path_regex: re.Pattern | None = None
    user_agent_regex: re.Pattern | None = None
    message_regex: re.Pattern | None = None

    def matches(self, rec: dict) -> bool:
        if self.message_regex is not None:
            return rec.get("source") == "sshd" and bool(self.message_regex.search(rec["message"]))
        if rec.get("source", "nginx") != "nginx":
            return False
        if self.method and rec["method"] not in self.method:
            return False
        if self.status and rec["status"] not in self.status:
            return False
        path = rec["path"].split("?", 1)[0]
        if self.path_equals is not None and path != self.path_equals:
            return False
        if self.path_prefix is not None and not path.startswith(self.path_prefix):
            return False
        if self.path_regex is not None and not self.path_regex.search(path):
            return False
        if self.user_agent_regex is not None and not self.user_agent_regex.search(rec.get("ua") or ""):
            return False
        return True


def load_rules(data: object) -> list[Rule]:
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or not data["rules"]:
        raise EventError("rule file must be an object with a non-empty 'rules' list")
    rules, seen = [], set()
    for n, raw in enumerate(data["rules"], 1):
        if not isinstance(raw, dict):
            raise EventError(f"rule {n}: must be an object")
        extra = set(raw) - {"id", "technique", "target", "description", "match"}
        if extra:
            raise EventError(f"rule {n}: unknown keys: {', '.join(sorted(extra))}")
        rid = raw.get("id")
        if not isinstance(rid, str) or not rid:
            raise EventError(f"rule {n}: 'id' is required")
        if rid in seen:
            raise EventError(f"rule {rid}: duplicate id")
        seen.add(rid)
        if not isinstance(raw.get("technique"), str) or not TECHNIQUE.match(raw["technique"]):
            raise EventError(f"rule {rid}: technique must look like T1083 or T1552.001")
        if not isinstance(raw.get("target"), str) or not raw["target"]:
            raise EventError(f"rule {rid}: 'target' is required")
        m = raw.get("match")
        if not isinstance(m, dict) or not m:
            raise EventError(f"rule {rid}: 'match' is required")
        unknown = set(m) - MATCH_KEYS
        if unknown:
            raise EventError(f"rule {rid}: unknown match keys: {', '.join(sorted(unknown))}")
        if "message_regex" in m:
            if set(m) & WEB_KEYS:
                raise EventError(f"rule {rid}: message_regex cannot be combined with web match keys")
        elif not (set(m) & NEEDS_ONE_OF):
            raise EventError(f"rule {rid}: match needs a path or user agent condition, not only method or status")
        rule = Rule(rid, raw["technique"], raw["target"], str(raw.get("description", "")))
        if "method" in m:
            if not isinstance(m["method"], list) or not all(isinstance(x, str) for x in m["method"]):
                raise EventError(f"rule {rid}: method must be a list of strings")
            rule.method = tuple(x.upper() for x in m["method"])
        if "status" in m:
            ok = isinstance(m["status"], list) and all(isinstance(x, int) and not isinstance(x, bool) for x in m["status"])
            if not ok:
                raise EventError(f"rule {rid}: status must be a list of integers")
            rule.status = tuple(m["status"])
        for key in ("path_equals", "path_prefix"):
            if key in m:
                if not isinstance(m[key], str) or not m[key].startswith("/"):
                    raise EventError(f"rule {rid}: {key} must be a string starting with /")
                setattr(rule, key, m[key])
        for key in ("path_regex", "user_agent_regex", "message_regex"):
            if key in m:
                try:
                    setattr(rule, key, re.compile(m[key]))
                except (re.error, TypeError) as exc:
                    raise EventError(f"rule {rid}: bad {key}: {exc}") from exc
        rules.append(rule)
    return rules


def parse_start(value: str) -> float:
    """Round start as epoch seconds, from a number or an ISO 8601 time with an offset."""
    try:
        return float(value)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EventError(f"--round-start must be epoch seconds or ISO 8601, got {value!r}") from exc
    if dt.tzinfo is None:
        raise EventError("--round-start needs a time zone offset, for example 2026-12-23T19:00:00Z")
    return dt.timestamp()


def parse_log(lines: Iterable[str]) -> Iterator[dict]:
    """Yield records from an nginx combined access log. Lines that do not parse are skipped."""
    for raw in lines:
        m = LINE.match(raw.strip())
        if not m:
            continue
        try:
            when = datetime.strptime(m["time"], TIME_FORMAT).astimezone(timezone.utc).timestamp()
        except ValueError:
            continue
        yield {"source": "nginx", "when": when, "ip": m["ip"], "method": m["method"], "path": m["path"],
               "status": int(m["status"]), "ua": m["ua"] or ""}


def parse_sshd_log(lines: Iterable[str]) -> Iterator[dict]:
    """Yield records from timestamped sshd output. Lines that do not parse are skipped."""
    for raw in lines:
        m = SSHD_LINE.match(raw.strip())
        if not m:
            continue
        ts = re.sub(r"(\.\d{6})\d+", r"\1", m["ts"]).replace("Z", "+00:00")  # nanoseconds to microseconds
        try:
            when = datetime.fromisoformat(ts).timestamp()
        except ValueError:
            continue
        yield {"source": "sshd", "when": when, "message": m["msg"]}


@dataclass
class DetectReport:
    events: list[dict] = field(default_factory=list)
    undetected: list[str] = field(default_factory=list)
    unlinked_hits: int = 0


def detect(records: Iterable[dict], rules: list[Rule], steps: list[dict], round_start: float) -> DetectReport:
    """Link rule hits to attack steps and build `detection` events.

    A step is detected by the first unclaimed hit of a matching rule that is
    logged at or after the step's time, give or take SLACK seconds. Hits that
    no step claims are counted, not scored, so a stray request is not a false positive.
    """
    recs = sorted(records, key=lambda r: r["when"])
    hits: dict[str, list[tuple[float, int]]] = {r.id: [] for r in rules}
    for idx, rec in enumerate(recs):
        for rule in rules:
            if rule.matches(rec):
                hits[rule.id].append((rec["when"] - round_start, idx))
    claimed: set[int] = set()  # one log line detects one step
    report = DetectReport()
    for st in sorted((s for s in steps if s.get("success")), key=lambda s: s["ts"]):
        found = False
        for rule in rules:
            if rule.technique != st["technique"] or rule.target != st["target"]:
                continue
            for ts, idx in hits[rule.id]:
                if idx in claimed or ts < st["ts"] - SLACK:
                    continue
                claimed.add(idx)
                report.events.append({"ts": round(max(ts, 0.0), 1), "type": "detection",
                                      "attack_id": st["id"], "rule": rule.id})
                found = True
                break
            if found:
                break
        if not found:
            report.undetected.append(st["id"])
    matched = {idx for h in hits.values() for _, idx in h}
    report.unlinked_hits = len(matched - claimed)
    return report
