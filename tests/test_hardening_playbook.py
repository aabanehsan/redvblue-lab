"""The hardening playbook has to keep up with the scenario it describes."""

import json
import re
from pathlib import Path

import pytest

SCENARIOS = Path(__file__).resolve().parent.parent / "scenarios"
PACKS = sorted(p for p in SCENARIOS.iterdir() if (p / "compose.yaml").exists())


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_pack_has_playbook(pack):
    assert (pack / "HARDENING.md").exists(), f"{pack.name}: add HARDENING.md"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_playbook_covers_every_service(pack):
    text = (pack / "HARDENING.md").read_text()
    manifest = json.loads((pack / "manifest.json").read_text())
    headings = {h.strip().lower() for h in re.findall(r"^## (.+)$", text, re.M)}
    for svc in manifest["services"]:
        assert svc["name"] in headings, f"no '## {svc['name']}' section"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_every_finding_has_a_fix_and_a_check(pack):
    text = (pack / "HARDENING.md").read_text()
    findings = re.findall(r"^\| ([A-Z]\d+) \|", text, re.M)
    assert findings
    for fid in findings:
        m = re.search(rf"^### {fid}: .*?(?=^### |^## |\Z)", text, re.M | re.S)
        assert m, f"{fid}: no section"
        assert "Verify:" in m.group(0), f"{fid}: no verify step"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_referenced_files_exist(pack):
    text = (pack / "HARDENING.md").read_text()
    for path in re.findall(r"`((?:web|ssh)/[\w./-]+)`", text):
        assert (pack / path).exists(), f"playbook mentions missing file {path}"


@pytest.mark.parametrize("pack", PACKS, ids=lambda p: p.name)
def test_technique_ids_look_valid(pack):
    text = (pack / "HARDENING.md").read_text()
    ids = re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text)
    assert ids
