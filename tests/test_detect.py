import json
from pathlib import Path

import pytest

from rvb.cli import main
from rvb.detect import detect, load_rules, parse_log, parse_sshd_log, parse_start
from rvb.scoring import EventError, parse_events, score

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "scenarios/linux-basic/detections.json"
START = parse_start("2026-12-23T19:00:00Z")


def line(sec, path, status=200, method="GET", ua="python-requests"):
    return f'10.77.0.1 - - [23/Dec/2026:19:00:{sec:02d} +0000] "{method} {path} HTTP/1.1" {status} 120 "-" "{ua}"'


LOG = [
    line(1, "/"),
    line(3, "/backup/"),
    line(5, "/backup/app.conf.bak"),
    line(6, "/backup/app.conf.bak"),
]
STEPS = [
    {"ts": 2.9, "type": "attack_step", "id": "e2", "technique": "T1083", "target": "web", "success": True},
    {"ts": 4.9, "type": "attack_step", "id": "e3", "technique": "T1552.001", "target": "web", "success": True},
    {"ts": 5.9, "type": "attack_step", "id": "e4", "technique": "T1005", "target": "web", "success": True},
]


def rules():
    return load_rules(json.loads(RULES.read_text()))


def test_parse_log_reads_combined_format():
    (rec,) = list(parse_log([line(1, "/backup/?a=1", 404, "HEAD", "curl/8")]))
    assert (rec["method"], rec["path"], rec["status"], rec["ua"]) == ("HEAD", "/backup/?a=1", 404, "curl/8")
    assert rec["when"] == START + 1


def test_parse_log_skips_garbage():
    assert list(parse_log(["", "not a log line", "1.2.3.4 - - [bad time] \"GET / HTTP/1.1\" 200 1"])) == []


def test_each_step_is_linked_to_its_own_log_line():
    rep = detect(parse_log(LOG), rules(), STEPS, START)
    assert [(e["attack_id"], e["rule"]) for e in rep.events] == [
        ("e2", "web-backup-listing"),
        ("e3", "web-backup-file-read"),
        ("e4", "web-flag-file-read"),
    ]
    assert [e["ts"] for e in rep.events] == [3.0, 5.0, 6.0]
    assert rep.undetected == []
    assert rep.unlinked_hits == 0


def test_extra_hits_are_counted_not_scored():
    rep = detect(parse_log(LOG + [line(9, "/backup/app.conf.bak")]), rules(), STEPS, START)
    assert len(rep.events) == 3
    assert rep.unlinked_hits == 1


def test_step_without_a_rule_is_reported_undetected():
    steps = STEPS + [{"ts": 1, "type": "attack_step", "id": "e5", "technique": "T1078", "target": "ssh", "success": True}]
    rep = detect(parse_log(LOG), rules(), steps, START)
    assert rep.undetected == ["e5"]


def test_failed_steps_are_not_detected():
    steps = [{**STEPS[0], "success": False}]
    rep = detect(parse_log(LOG), rules(), steps, START)
    assert rep.events == [] and rep.undetected == []


def test_hit_before_the_step_does_not_count():
    steps = [{**STEPS[0], "ts": 60}]
    rep = detect(parse_log(LOG), rules(), steps, START)
    assert rep.events == [] and rep.undetected == ["e2"]


def test_wrong_status_does_not_match():
    rep = detect(parse_log([line(3, "/backup/", 404)]), rules(), STEPS[:1], START)
    assert rep.events == []


def test_detections_score_with_the_attack_steps():
    rep = detect(parse_log(LOG), rules(), STEPS, START)
    res = score(STEPS + rep.events)
    assert res.steps_detected == 3
    assert res.false_positives == 0


@pytest.mark.parametrize("patch,msg", [
    ({"technique": "1083"}, "technique must look like"),
    ({"match": {"method": ["GET"]}}, "needs a path or user agent"),
    ({"match": {"path_prefix": "backup"}}, "must be a string starting with /"),
    ({"match": {"path_regex": "("}}, "bad path_regex"),
    ({"match": {"status": ["200"], "path_prefix": "/"}}, "list of integers"),
    ({"match": {"shell": "x", "path_prefix": "/"}}, "unknown match keys"),
    ({"extra": 1}, "unknown keys"),
    ({"target": ""}, "'target' is required"),
])
def test_rule_validation(patch, msg):
    base = {"id": "r", "technique": "T1083", "target": "web", "match": {"path_prefix": "/"}}
    with pytest.raises(EventError, match=msg):
        load_rules({"rules": [{**base, **patch}]})


def test_duplicate_rule_ids_and_empty_files_rejected():
    r = {"id": "r", "technique": "T1083", "target": "web", "match": {"path_prefix": "/"}}
    with pytest.raises(EventError, match="duplicate"):
        load_rules({"rules": [r, r]})
    with pytest.raises(EventError, match="non-empty"):
        load_rules({"rules": []})


def test_round_start_formats():
    assert parse_start("1000") == 1000.0
    assert parse_start("2026-12-23T19:00:00Z") == parse_start("2026-12-23T13:00:00-06:00")
    with pytest.raises(EventError, match="time zone"):
        parse_start("2026-12-23T19:00:00")
    with pytest.raises(EventError, match="epoch seconds or ISO"):
        parse_start("yesterday")


def test_shipped_rules_match_the_playbook_and_manifest():
    pack = ROOT / "scenarios/linux-basic"
    services = {s["name"] for s in json.loads((pack / "manifest.json").read_text())["services"]}
    techniques = {s["technique"] for s in json.loads((pack / "playbook.json").read_text())["steps"]}
    for r in rules():
        assert r.target in services, f"{r.id}: unknown service {r.target}"
        assert r.technique in techniques, f"{r.id}: no playbook step uses {r.technique}"


def test_cli_end_to_end(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_text("\n".join(LOG + [line(9, "/backup/app.conf.bak")]) + "\n")
    ev = tmp_path / "events.jsonl"
    ev.write_text("".join(json.dumps(e) + "\n" for e in STEPS))
    out = tmp_path / "out.jsonl"
    rc = main(["detect", str(RULES), str(log), str(ev), "--round-start", "2026-12-23T19:00:00Z", "-o", str(out)])
    assert rc == 0
    assert "matched no attack step" in capsys.readouterr().err
    got = parse_events(out.read_text().splitlines())
    assert [e["attack_id"] for e in got] == ["e2", "e3", "e4"]


def test_cli_reports_bad_input(tmp_path, capsys):
    bad = tmp_path / "rules.json"
    bad.write_text("{}")
    rc = main(["detect", str(bad), str(bad), str(bad), "--round-start", "0"])
    assert rc == 2
    assert "rvb: error" in capsys.readouterr().err


def sshd(sec, msg, prefix="ssh-1  | "):
    return f"{prefix}2026-12-23T19:00:{sec:02d}.123456789Z {msg}"


SSH_STEPS = [
    {"ts": 0.9, "type": "attack_step", "id": "e1", "technique": "T1046", "target": "ssh", "success": True},
    {"ts": 9.9, "type": "attack_step", "id": "e5", "technique": "T1078", "target": "ssh", "success": True},
]
SSHD_LOG = [
    sshd(1, "Connection closed by 10.77.0.1 port 40001 [preauth]"),
    sshd(10, "Accepted password for student from 10.77.0.1 port 40002 ssh2"),
    sshd(11, "Received disconnect from 10.77.0.1 port 40002:11: disconnected by user"),
]


def test_parse_sshd_log_reads_compose_and_plain_lines():
    recs = list(parse_sshd_log([sshd(5, "Server listening on 0.0.0.0 port 22."), sshd(6, "x", prefix="")]))
    assert [r["when"] for r in recs] == [START + 5.123456, START + 6.123456]
    assert recs[0]["message"] == "Server listening on 0.0.0.0 port 22."
    assert recs[0]["source"] == "sshd"


def test_parse_sshd_log_skips_garbage():
    assert list(parse_sshd_log(["", "no timestamp here", "2026-99-99T00:00:00Z bad date"])) == []


def test_ssh_steps_are_detected_from_the_sshd_log():
    rep = detect(list(parse_sshd_log(SSHD_LOG)), rules(), SSH_STEPS, START)
    assert [(e["attack_id"], e["rule"]) for e in rep.events] == [
        ("e1", "ssh-preauth-probe"),
        ("e5", "ssh-password-login"),
    ]
    assert rep.undetected == [] and rep.unlinked_hits == 0


def test_failed_password_is_not_a_login_detection():
    log = [sshd(10, "Failed password for student from 10.77.0.1 port 40002 ssh2")]
    rep = detect(list(parse_sshd_log(log)), rules(), SSH_STEPS[1:], START)
    assert rep.events == [] and rep.undetected == ["e5"]


def test_web_and_sshd_records_do_not_cross_match():
    web = list(parse_log([line(3, "/backup/")]))
    ssh = list(parse_sshd_log([sshd(3, "GET /backup/ HTTP/1.1")]))
    by_id = {r.id: r for r in rules()}
    assert by_id["web-backup-listing"].matches(web[0]) and not by_id["web-backup-listing"].matches(ssh[0])
    assert not by_id["ssh-password-login"].matches(web[0])


def test_message_regex_cannot_mix_with_web_keys():
    base = {"id": "r", "technique": "T1078", "target": "ssh"}
    with pytest.raises(EventError, match="cannot be combined"):
        load_rules({"rules": [{**base, "match": {"message_regex": "x", "path_prefix": "/"}}]})
    with pytest.raises(EventError, match="bad message_regex"):
        load_rules({"rules": [{**base, "match": {"message_regex": "("}}]})


def test_cli_scores_web_and_ssh_detections_together(tmp_path):
    web = tmp_path / "access.log"
    web.write_text("\n".join(LOG) + "\n")
    ssh = tmp_path / "sshd.log"
    ssh.write_text("\n".join(SSHD_LOG) + "\n")
    ev = tmp_path / "events.jsonl"
    ev.write_text("".join(json.dumps(e) + "\n" for e in STEPS + SSH_STEPS))
    out = tmp_path / "out.jsonl"
    rc = main(["detect", str(RULES), str(web), str(ev), "--sshd-log", str(ssh),
               "--round-start", "2026-12-23T19:00:00Z", "-o", str(out)])
    assert rc == 0
    got = parse_events(out.read_text().splitlines())
    assert sorted(e["attack_id"] for e in got) == ["e1", "e2", "e3", "e4", "e5"]
