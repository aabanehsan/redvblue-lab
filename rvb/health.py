"""Health checker.

Reads a scenario manifest, probes each service and produces `service_status`
events that `rvb score` understands.

Safety: the checker only talks to private, loopback or link-local addresses.
A manifest that names a public address is rejected before any packet is sent.
That keeps a typo in a manifest from turning the lab into a scanner.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import time
from dataclasses import dataclass
from typing import Iterable, Iterator

from .scoring import EventError

SERVICE_TYPES = {"tcp", "http"}


@dataclass
class Service:
    name: str
    type: str
    host: str
    port: int
    path: str = "/"
    expect_status: int = 200
    timeout: float = 2.0


def _is_internal(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def resolve_internal(host: str) -> str:
    """Resolve `host` and return an address, or raise if any answer is public."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EventError(f"cannot resolve {host!r}: {exc}") from exc
    addrs = [i[4][0].split("%")[0] for i in infos]
    if not addrs:
        raise EventError(f"cannot resolve {host!r}")
    for a in addrs:
        if not _is_internal(a):
            raise EventError(f"refusing to probe {host!r}: {a} is not a private address")
    return addrs[0]


def load_manifest(data: dict) -> list[Service]:
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise EventError("manifest needs a 'services' list")
    out: list[Service] = []
    seen: set[str] = set()
    for i, raw in enumerate(data["services"], 1):
        if not isinstance(raw, dict):
            raise EventError(f"service {i}: must be an object")
        for key in ("name", "type", "host", "port"):
            if key not in raw:
                raise EventError(f"service {i}: missing '{key}'")
        known = set(Service.__dataclass_fields__)
        extra = set(raw) - known
        if extra:
            raise EventError(f"service {raw['name']!r}: unknown keys {', '.join(sorted(extra))}")
        svc = Service(**raw)
        if svc.type not in SERVICE_TYPES:
            raise EventError(f"service {svc.name!r}: type must be one of {sorted(SERVICE_TYPES)}")
        if not isinstance(svc.port, int) or not 1 <= svc.port <= 65535:
            raise EventError(f"service {svc.name!r}: bad port {svc.port!r}")
        if svc.name in seen:
            raise EventError(f"duplicate service name {svc.name!r}")
        seen.add(svc.name)
        out.append(svc)
    return out


def check(svc: Service) -> bool:
    """Return True if the service answers. Raises EventError for unsafe targets."""
    addr = resolve_internal(svc.host)
    try:
        if svc.type == "tcp":
            with socket.create_connection((addr, svc.port), timeout=svc.timeout):
                return True
        conn = http.client.HTTPConnection(addr, svc.port, timeout=svc.timeout)
        try:
            conn.request("GET", svc.path, headers={"Host": svc.host})
            return conn.getresponse().status == svc.expect_status
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        return False


def run_round(services: Iterable[Service], ts: float) -> Iterator[dict]:
    for svc in services:
        yield {"ts": round(ts, 1), "type": "service_status", "service": svc.name, "up": check(svc)}


def dump_events(events: Iterable[dict]) -> str:
    return "".join(json.dumps(e, separators=(", ", ": ")) + "\n" for e in events)


def watch(services: list[Service], count: int, interval: float, sleep=time.sleep) -> Iterator[dict]:
    start = time.monotonic()
    for n in range(count):
        if n:
            sleep(interval)
        yield from run_round(services, time.monotonic() - start)
