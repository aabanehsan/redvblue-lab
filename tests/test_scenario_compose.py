"""Safety checks for scenario compose files.

These tests do not start Docker. They read each scenario's compose.yaml and
fail if the lab could be exposed beyond an internal network.
"""

import json
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

SCENARIOS = Path(__file__).resolve().parent.parent / "scenarios"
PACKS = sorted(p for p in SCENARIOS.iterdir() if (p / "compose.yaml").exists())


def load(pack: Path) -> dict:
    return yaml.safe_load((pack / "compose.yaml").read_text())


def test_at_least_one_pack():
    assert PACKS


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_every_network_is_internal(pack):
    nets = load(pack)["networks"]
    assert nets
    for name, cfg in nets.items():
        assert cfg.get("internal") is True, f"network {name!r} must be internal: true"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_no_published_ports_or_host_networking(pack):
    for name, svc in load(pack)["services"].items():
        assert "ports" not in svc, f"{name}: must not publish ports"
        assert svc.get("network_mode") not in ("host",), f"{name}: host networking"
        assert not svc.get("privileged"), f"{name}: privileged"
        assert not any("docker.sock" in str(v) for v in svc.get("volumes", [])), f"{name}: docker socket"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_services_attach_only_to_declared_networks(pack):
    data = load(pack)
    declared = set(data["networks"])
    for name, svc in data["services"].items():
        attached = svc.get("networks") or {}
        assert attached, f"{name}: must name a network, not use the default"
        assert set(attached) <= declared


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_manifest_addresses_match_compose(pack):
    manifest = json.loads((pack / "manifest.json").read_text())
    compose = load(pack)
    addrs = set()
    for svc in compose["services"].values():
        for cfg in (svc.get("networks") or {}).values():
            if cfg and cfg.get("ipv4_address"):
                addrs.add(cfg["ipv4_address"])
    for svc in manifest["services"]:
        assert svc["host"] in addrs, f"{svc['name']}: {svc['host']} not assigned in compose"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_build_contexts_exist(pack):
    for name, svc in load(pack)["services"].items():
        ctx = svc.get("build")
        if ctx:
            assert (pack / ctx / "Dockerfile").exists(), f"{name}: missing Dockerfile"
