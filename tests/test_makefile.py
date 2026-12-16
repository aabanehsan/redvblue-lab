"""The Makefile is the one-command entry point, so keep it from drifting into unsafe territory."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = (ROOT / "Makefile").read_text()


def test_documented_targets_exist():
    targets = set(re.findall(r"^([a-z]+):", MAKEFILE, flags=re.M))
    assert {"up", "down", "reset", "status", "health", "logs"} <= targets


def test_makefile_never_publishes_ports_or_uses_host_network():
    assert not re.search(r"(-p\s|--publish|--network[= ]host|--privileged)", MAKEFILE)


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_unknown_scenario_is_rejected():
    r = subprocess.run(
        ["make", "-C", str(ROOT), "check", "SCENARIO=does-not-exist"],
        capture_output=True,
        text=True,
    )
    assert r.returncode != 0
    assert "no such scenario" in r.stdout


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_known_scenario_passes_check():
    r = subprocess.run(["make", "-C", str(ROOT), "check"], capture_output=True, text=True)
    assert r.returncode == 0
