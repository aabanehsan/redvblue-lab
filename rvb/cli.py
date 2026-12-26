"""Command line entry point: `rvb score events.jsonl`."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .detect import detect, load_rules, parse_log, parse_sshd_log, parse_start
from .emulate import emulate, load_playbook
from .health import dump_events, load_manifest, watch
from .scoring import EventError, ScoreConfig, parse_events, score


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rvb", description="Red vs blue exercise tools")
    p.add_argument("--version", action="version", version=f"rvb {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score", help="score an exercise from a JSONL event log")
    s.add_argument("events", help="path to events.jsonl, or - for stdin")
    s.add_argument("-c", "--config", help="JSON file overriding point values")
    s.add_argument("--json", action="store_true", help="print machine-readable output")
    s.add_argument("-v", "--verbose", action="store_true", help="list every scoring entry")
    h = sub.add_parser("health", help="probe a scenario's services and print service_status events")
    h.add_argument("manifest", help="scenario manifest (JSON)")
    h.add_argument("-n", "--count", type=int, default=1, help="number of check rounds (default 1)")
    h.add_argument("-i", "--interval", type=float, default=10.0, help="seconds between rounds")
    h.add_argument("-o", "--out", help="append events to this file instead of stdout")
    e = sub.add_parser("emulate", help="run a benign, scripted playbook against the lab and print attack_step events")
    e.add_argument("manifest", help="scenario manifest (JSON)")
    e.add_argument("playbook", help="playbook of ATT&CK-tagged steps (JSON)")
    e.add_argument("-d", "--delay", type=float, default=0.0, help="seconds between steps (default 0)")
    e.add_argument("-o", "--out", help="append events to this file instead of stdout")
    d = sub.add_parser("detect", help="run detection rules over an nginx access log and print detection events")
    d.add_argument("rules", help="rule file (JSON)")
    d.add_argument("log", help="nginx access log (combined format)")
    d.add_argument("events", help="events.jsonl with the attack_step events to link detections to")
    d.add_argument("--sshd-log", help="timestamped sshd log (docker compose logs --timestamps ssh) for sshd rules")
    d.add_argument("--round-start", required=True, help="when the round began: epoch seconds or ISO 8601 with offset")
    d.add_argument("-o", "--out", help="append events to this file instead of stdout")
    return p


def render(res) -> str:
    out = [
        "rvb scoreboard",
        "--------------",
        f"  RED   {res.red:>5}   steps={res.steps_succeeded}  flags={res.flags}",
        f"  BLUE  {res.blue:>5}   detected={res.steps_detected}/{res.steps_succeeded}"
        f"  contained={res.steps_contained}/{res.steps_succeeded}"
        f"  false_positives={res.false_positives}",
        f"  availability {res.availability:.1%}",
    ]
    return "\n".join(out)


def run_health(args) -> int:
    try:
        if args.count < 1:
            raise EventError("--count must be at least 1")
        with open(args.manifest, encoding="utf-8") as fh:
            services = load_manifest(json.load(fh))
        text = dump_events(watch(services, args.count, args.interval))
        if args.out:
            with open(args.out, "a", encoding="utf-8") as fh:
                fh.write(text)
        else:
            print(text, end="")
    except (EventError, OSError, json.JSONDecodeError) as exc:
        print(f"rvb: error: {exc}", file=sys.stderr)
        return 2
    return 0


def run_emulate(args) -> int:
    try:
        if args.delay < 0:
            raise EventError("--delay cannot be negative")
        with open(args.manifest, encoding="utf-8") as fh:
            services = load_manifest(json.load(fh))
        with open(args.playbook, encoding="utf-8") as fh:
            steps = load_playbook(json.load(fh), services)
        text = dump_events(emulate(steps, services, args.delay))
        if args.out:
            with open(args.out, "a", encoding="utf-8") as fh:
                fh.write(text)
        else:
            print(text, end="")
    except (EventError, OSError, json.JSONDecodeError) as exc:
        print(f"rvb: error: {exc}", file=sys.stderr)
        return 2
    return 0


def run_detect(args) -> int:
    try:
        start = parse_start(args.round_start)
        with open(args.rules, encoding="utf-8") as fh:
            rules = load_rules(json.load(fh))
        with open(args.events, encoding="utf-8") as fh:
            steps = [e for e in parse_events(fh) if e["type"] == "attack_step"]
        with open(args.log, encoding="utf-8", errors="replace") as fh:
            records = list(parse_log(fh))
        if args.sshd_log:
            with open(args.sshd_log, encoding="utf-8", errors="replace") as fh:
                records += list(parse_sshd_log(fh))
        report = detect(records, rules, steps, start)
        text = dump_events(report.events)
        if args.out:
            with open(args.out, "a", encoding="utf-8") as fh:
                fh.write(text)
        else:
            print(text, end="")
        if report.undetected:
            print(f"rvb: no rule hit for steps: {', '.join(report.undetected)}", file=sys.stderr)
        if report.unlinked_hits:
            print(f"rvb: {report.unlinked_hits} rule hit(s) matched no attack step", file=sys.stderr)
    except (EventError, OSError, json.JSONDecodeError) as exc:
        print(f"rvb: error: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "health":
        return run_health(args)
    if args.cmd == "emulate":
        return run_emulate(args)
    if args.cmd == "detect":
        return run_detect(args)
    try:
        cfg = ScoreConfig()
        if args.config:
            with open(args.config, encoding="utf-8") as fh:
                cfg = ScoreConfig.from_dict(json.load(fh))
        src = sys.stdin if args.events == "-" else open(args.events, encoding="utf-8")
        with src:
            events = parse_events(src)
        res = score(events, cfg)
    except (EventError, OSError, json.JSONDecodeError) as exc:
        print(f"rvb: error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
        return 0
    print(render(res))
    if args.verbose:
        print()
        for e in res.entries:
            print(f"  {e.side:<4} {e.points:>+4}  {e.reason}  [{e.ref}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
