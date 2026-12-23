"""Benign adversary emulator.

Runs a playbook of scripted steps against the services named in a scenario
manifest and writes `attack_step` events that `rvb score` understands.

Every step is a read-only probe: an HTTP GET, an HTTP GET that reads a flag,
a TCP banner read, or one SSH login with the lab credential written in the
playbook. Nothing is guessed, uploaded, exploited or written. The point is to
produce realistic telemetry for the blue team to detect, tagged with MITRE
ATT&CK technique IDs.

Safety:
  * A playbook names services, never hosts. Addresses come from the manifest.
  * Every target must resolve to a private, loopback or link-local address
    (the same check the health checker uses) or the run stops before any
    packet is sent.
  * Only GET requests, banner reads and single SSH logins exist. Bodies are
    capped at 64 KiB.
  * `ssh_login` makes exactly one password attempt with the credential named in
    the step, then disconnects. It runs no command, opens no channel, and has no
    way to take a list of passwords. It needs the optional `paramiko` package.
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

ACTIONS = {"http_get", "http_flag", "tcp_banner", "ssh_login"}
FLAG_RE = re.compile(r"RVB\{[A-Za-z0-9_-]{1,64}\}")
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_BODY = 64 * 1024
HTTP_ACTIONS = {"http_get", "http_flag"}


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
    username: str = ""
    password: str = ""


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
        if st.action in HTTP_ACTIONS and svc.type != "http":
            raise EventError(f"step {st.id!r}: {st.action} needs an http service")
        if st.action in HTTP_ACTIONS and not st.path.startswith("/"):
            raise EventError(f"step {st.id!r}: path must start with '/'")
        if st.action == "ssh_login":
            if svc.type != "tcp":
                raise EventError(f"step {st.id!r}: ssh_login needs a tcp service")
            for field in ("username", "password"):
                value = getattr(st, field)
                if not isinstance(value, str) or not value or len(value) > 64:
                    raise EventError(f"step {st.id!r}: ssh_login needs a single '{field}' string (1 to 64 characters)")
        elif st.username or st.password:
            raise EventError(f"step {st.id!r}: username and password are only for ssh_login")
        steps.append(st)
    return steps


def _http_fetch(st: Step, svc: Service, addr: str) -> tuple[bool, str]:
    conn = http.client.HTTPConnection(addr, svc.port, timeout=st.timeout)
    try:
        conn.request("GET", st.path, headers={"Host": svc.host, "User-Agent": "rvb-emulator/0.3"})
        resp = conn.getresponse()
        body = resp.read(MAX_BODY).decode("utf-8", "replace")
        return resp.status == st.expect_status and st.expect_contains in body, body
    finally:
        conn.close()


def _http_get(st: Step, svc: Service, addr: str) -> bool:
    return _http_fetch(st, svc, addr)[0]


def _tcp_banner(st: Step, svc: Service, addr: str) -> bool:
    with socket.create_connection((addr, svc.port), timeout=st.timeout) as sock:
        sock.settimeout(st.timeout)
        banner = sock.recv(256).decode("utf-8", "replace")
    return st.expect_contains in banner


def _ssh_login(st: Step, svc: Service, addr: str) -> bool:
    """One password login, then disconnect. No command is run and no channel is opened."""
    try:
        import paramiko
    except ImportError as exc:
        raise EventError("ssh_login needs paramiko: pip install 'redvblue-lab[ssh]'") from exc
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # lab host keys are regenerated on every build
    try:
        client.connect(
            addr,
            port=svc.port,
            username=st.username,
            password=st.password,
            timeout=st.timeout,
            banner_timeout=st.timeout,
            auth_timeout=st.timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        return True
    except (paramiko.SSHException, OSError):
        return False
    finally:
        client.close()


def run_step(st: Step, svc: Service) -> tuple[bool, str | None]:
    """Run one step and return (success, flag). Raises EventError if the target is not internal."""
    addr = resolve_internal(svc.host)
    try:
        if st.action == "tcp_banner":
            return _tcp_banner(st, svc, addr), None
        if st.action == "ssh_login":
            return _ssh_login(st, svc, addr), None
        ok, body = _http_fetch(st, svc, addr)
        if st.action == "http_flag":
            m = FLAG_RE.search(body)
            return ok and m is not None, (m.group(0) if m and ok else None)
        return ok, None
    except (OSError, http.client.HTTPException):
        return False, None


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
        ok, flag = run_step(st, by_name[st.target])
        ts = round(time.monotonic() - start, 1)
        ev = {
            "ts": ts,
            "type": "attack_step",
            "id": st.id,
            "technique": st.technique,
            "target": st.target,
            "success": ok,
        }
        if st.name:
            ev["name"] = st.name
        yield ev
        if flag:
            yield {"ts": ts, "type": "flag", "flag_id": flag, "step": st.id}
