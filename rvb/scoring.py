"""Scoring engine.

Input is a stream of events (one JSON object per line) written by the range:
service health checks, red team attack steps, and blue team detections and
containments. Output is a score for each side plus a per-step breakdown.

Rules, all configurable through ScoreConfig:

Red
  * A successful attack step earns `step_points`, once per (technique, target).
    Repeating the same technique on the same target earns nothing.
  * A captured flag earns `flag_points`, once per flag id.

Blue
  * Every health check where a service is up earns `uptime_points`.
  * A detection linked to a successful attack step earns `detect_points` if it
    arrives within `detect_window` seconds of the step, else `late_detect_points`.
  * A containment linked to an attack step earns `contain_points` within
    `contain_window` seconds, else `late_contain_points`.
  * A successful step that was never detected costs `missed_penalty`.
  * A detection that points at no real attack step is a false positive and costs
    `false_positive_penalty`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Iterable

EVENT_TYPES = {
    "service_status",
    "attack_step",
    "detection",
    "containment",
    "flag",
}


class EventError(ValueError):
    """Raised when an event is malformed."""


@dataclass
class ScoreConfig:
    step_points: int = 10
    flag_points: int = 50
    uptime_points: int = 1
    detect_points: int = 10
    late_detect_points: int = 3
    detect_window: float = 300.0
    contain_points: int = 15
    late_contain_points: int = 5
    contain_window: float = 900.0
    missed_penalty: int = 5
    false_positive_penalty: int = 2

    @classmethod
    def from_dict(cls, data: dict) -> "ScoreConfig":
        known = set(cls.__dataclass_fields__)
        unknown = set(data) - known
        if unknown:
            raise EventError(f"unknown config keys: {', '.join(sorted(unknown))}")
        return cls(**data)


@dataclass
class ScoreEntry:
    side: str
    points: int
    reason: str
    ref: str = ""


@dataclass
class ScoreResult:
    red: int = 0
    blue: int = 0
    entries: list[ScoreEntry] = field(default_factory=list)
    steps_succeeded: int = 0
    steps_detected: int = 0
    steps_contained: int = 0
    false_positives: int = 0
    flags: int = 0
    uptime_checks: int = 0
    uptime_up: int = 0

    @property
    def availability(self) -> float:
        if not self.uptime_checks:
            return 1.0
        return self.uptime_up / self.uptime_checks

    def add(self, side: str, points: int, reason: str, ref: str = "") -> None:
        if side == "red":
            self.red += points
        else:
            self.blue += points
        self.entries.append(ScoreEntry(side, points, reason, ref))

    def to_dict(self) -> dict:
        return {
            "red": self.red,
            "blue": self.blue,
            "availability": round(self.availability, 4),
            "steps_succeeded": self.steps_succeeded,
            "steps_detected": self.steps_detected,
            "steps_contained": self.steps_contained,
            "false_positives": self.false_positives,
            "flags": self.flags,
            "entries": [asdict(e) for e in self.entries],
        }


def parse_events(lines: Iterable[str]) -> list[dict]:
    """Parse JSON Lines into validated events, sorted by timestamp."""
    events = []
    for n, raw in enumerate(lines, 1):
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise EventError(f"line {n}: invalid JSON ({exc.msg})") from exc
        events.append(_validate(ev, n))
    events.sort(key=lambda e: e["ts"])
    return events


def _validate(ev: object, n: int) -> dict:
    if not isinstance(ev, dict):
        raise EventError(f"line {n}: event must be an object")
    kind = ev.get("type")
    if kind not in EVENT_TYPES:
        raise EventError(f"line {n}: unknown event type {kind!r}")
    ts = ev.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        raise EventError(f"line {n}: 'ts' must be a number of seconds")
    required = {
        "service_status": ("service", "up"),
        "attack_step": ("id", "technique", "target", "success"),
        "detection": ("attack_id",),
        "containment": ("attack_id",),
        "flag": ("flag_id",),
    }[kind]
    for key in required:
        if key not in ev:
            raise EventError(f"line {n}: {kind} event is missing '{key}'")
    if kind == "service_status" and not isinstance(ev["up"], bool):
        raise EventError(f"line {n}: 'up' must be true or false")
    if kind == "attack_step" and not isinstance(ev["success"], bool):
        raise EventError(f"line {n}: 'success' must be true or false")
    return ev


def score(events: list[dict], config: ScoreConfig | None = None) -> ScoreResult:
    cfg = config or ScoreConfig()
    res = ScoreResult()
    steps: dict[str, dict] = {}
    seen_pairs: set[tuple[str, str]] = set()
    seen_flags: set[str] = set()
    detected: set[str] = set()
    contained: set[str] = set()

    for ev in sorted(events, key=lambda e: e["ts"]):
        kind = ev["type"]
        if kind == "service_status":
            res.uptime_checks += 1
            if ev["up"]:
                res.uptime_up += 1
                res.add("blue", cfg.uptime_points, "service up", ev["service"])
        elif kind == "attack_step":
            sid = ev["id"]
            if sid in steps:
                raise EventError(f"duplicate attack step id {sid!r}")
            steps[sid] = ev
            if not ev["success"]:
                continue
            res.steps_succeeded += 1
            pair = (ev["technique"], ev["target"])
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            res.add("red", cfg.step_points, f"{ev['technique']} on {ev['target']}", sid)
        elif kind == "flag":
            if ev["flag_id"] in seen_flags:
                continue
            seen_flags.add(ev["flag_id"])
            res.flags += 1
            res.add("red", cfg.flag_points, "flag captured", ev["flag_id"])
        elif kind == "detection":
            step = steps.get(ev["attack_id"])
            if step is None or not step["success"]:
                res.false_positives += 1
                res.add("blue", -cfg.false_positive_penalty, "false positive", ev["attack_id"])
            elif ev["attack_id"] not in detected:
                detected.add(ev["attack_id"])
                res.steps_detected += 1
                delay = ev["ts"] - step["ts"]
                if delay <= cfg.detect_window:
                    res.add("blue", cfg.detect_points, f"detected in {delay:g}s", ev["attack_id"])
                else:
                    res.add("blue", cfg.late_detect_points, f"late detection ({delay:g}s)", ev["attack_id"])
        elif kind == "containment":
            step = steps.get(ev["attack_id"])
            if step is None or not step["success"] or ev["attack_id"] in contained:
                continue
            contained.add(ev["attack_id"])
            res.steps_contained += 1
            delay = ev["ts"] - step["ts"]
            if delay <= cfg.contain_window:
                res.add("blue", cfg.contain_points, f"contained in {delay:g}s", ev["attack_id"])
            else:
                res.add("blue", cfg.late_contain_points, f"late containment ({delay:g}s)", ev["attack_id"])

    for sid, step in steps.items():
        if step["success"] and sid not in detected:
            res.add("blue", -cfg.missed_penalty, "attack never detected", sid)
    return res
