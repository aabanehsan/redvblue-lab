"""Command line entry point: `rvb score events.jsonl`."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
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
