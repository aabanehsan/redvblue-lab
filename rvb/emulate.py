"""Benign adversary emulator.

Runs a playbook of scripted steps against the services named in a scenario
manifest and writes `attack_step` events that `rvb score` understands.

Every step is a read-only probe: an HTTP GET or a TCP banner read. Nothing is
guessed, uploaded, exploited or written. The point is to produce realistic
telemetry for the blue team to detect, tagged with MITRE ATT&CK technique IDs.

Safety:
  * A playbook names services, never hosts. Addresses come from the manifest.
  * Every target must resolve to a private, loopback or link-local address
    (the same check the health checker uses) or the run stops before any
    packet is sent.
  * Only GET requests and banner reads exist. Bodies are capped at 64 KiB.
"""

from __future__ import annotations

import http.client
import re
import socket
import time
from dataclasses import dataclass
from typing import Callable, Iterator

from .health import Service, resolve_internal
from .scoring import EventError

ACTIONS = {"http_get", "tcp_banner"}
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_BODY = 64 * 1024


@dataclass
class Step:
    id: str
    technique: str
    target: str
    action: str
    name: str = ""
    path: str = "/"
    expect_status: int = 200
    expect_contains: str = ""
    timeout: float = 3.0


def load_playbook(data: dict, services: list[Service]) -> list[Step]:
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        raise EventError("playbook needs a 'steps' list")
    by_name = {s.name: s for s in services}
    known = set(Step.__dataclass_fields__)
    steps: list[Step] = []
    seen: set[str] = set()
    for i, raw in enumerate(data["steps"], 1):
        if not isinstance(raw, dict):
            raise EventError(f"step {i}: must be an object")
        for key in ("id", "technique", "target", "action"):
            if key not in raw:
                raise EventError(f"step {i}: missing '{key}'")
        extra = set(raw) - known
        if extra:
            # "host" and "port" land here on purpose: playbooks cannot pick targets.
            raise EventError(f"step {raw['id']!r}: unknown keys {', '.join(sorted(extra))}")
        st = Step(**raw)
        if st.id in seen:
            raise EventError(f"duplicate step id {st.id!r}")
        seen.add(st.id)
        if not TECHNIQUE_RE.match(st.technique):
            raise EventError(f"step {st.id!r}: technique must look like T1083 or T1552.001")
        if st.action not in ACTIONS:
            raise EventError(f"step {st.id!r}: action must be one of {sorted(ACTIONS)}")
        svc = by_name.get(st.target)
        if svc is None:
            raise EventError(f"step {st.id!r}: target {st.target!r} is not in the manifest")
        if st.action == "http_get" and svc.type != "http":
            raise EventError(f"step {st.id!r}: http_get needs an http service")
        if st.action == "http_get" and not st.path.startswith("/"):
            raise EventError(f"step {st.id!r}: path must start with '/'")
        steps.append(st)
    return steps


def _http_get(st: Step, svc: Service, addr: str) -> bool:
    conn = http.client.HTTPConnection(addr, svc.port, timeout=st.timeout)
    try:
        conn.request("GET", st.path, headers={"Host": svc.host, "User-Agent": "rvb-emulator/0.3"})
        resp = conn.getresponse()
        body = resp.read(MAX_BODY).decode("utf-8", "replace")
        return resp.status == st.expect_status and st.expect_contains in body
    finally:
        conn.close()


def _tcp_banner(st: Step, svc: Service, addr: str) -> bool:
    with socket.create_connection((addr, svc.port), timeout=st.timeout) as sock:
        sock.settimeout(st.timeout)
        banner = sock.recv(256).decode("utf-8", "replace")
    return st.expect_contains in banner


def run_step(st: Step, svc: Service) -> bool:
    """Run one step. Raises EventError if the target is not an internal address."""
    addr = resolve_internal(svc.host)
    try:
        fn = _http_get if st.action == "http_get" else _tcp_banner
        return fn(st, svc, addr)
    except (OSError, http.client.HTTPException):
        return False


def emulate(
    steps: list[Step],
    services: list[Service],
    delay: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
) -> Iterator[dict]:
    by_name = {s.name: s for s in services}
    # Check every target first so an unsafe manifest fails before the first step.
    for name in {st.target for st in steps}:
        resolve_internal(by_name[name].host)
    start = time.monotonic()
    for n, st in enumerate(steps):
        if n and delay:
            sleep(delay)
        ok = run_step(st, by_name[st.target])
        ev = {
            "ts": round(time.monotonic() - start, 1),
            "type": "attack_step",
            "id": st.id,
            "technique": st.technique,
            "target": st.target,
            "success": ok,
        }
        if st.name:
            ev["name"] = st.name
        yield ev
