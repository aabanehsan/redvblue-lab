import json

import pytest

from rvb.cli import main
from rvb.scoring import EventError, ScoreConfig, parse_events, score


def ev(**kw):
    return kw


def step(ts, sid, tech="T1190", target="web", ok=True):
    return ev(ts=ts, type="attack_step", id=sid, technique=tech, target=target, success=ok)


def test_successful_step_scores_for_red_once_per_technique_and_target():
    res = score([step(1, "a"), step(2, "b")])
    assert res.red == 10
    assert res.steps_succeeded == 2


def test_failed_step_scores_nothing_and_needs_no_detection():
    res = score([step(1, "a", ok=False)])
    assert res.red == 0 and res.blue == 0


def test_same_technique_on_different_target_scores_again():
    res = score([step(1, "a", target="web"), step(2, "b", target="db")])
    assert res.red == 20


def test_flag_counts_once():
    flags = [ev(ts=1, type="flag", flag_id="f"), ev(ts=2, type="flag", flag_id="f")]
    res = score(flags)
    assert res.red == 50 and res.flags == 1


def test_uptime_points_and_availability():
    events = [
        ev(ts=1, type="service_status", service="web", up=True),
        ev(ts=2, type="service_status", service="web", up=False),
    ]
    res = score(events)
    assert res.blue == 1
    assert res.availability == 0.5


def test_fast_detection_beats_late_detection():
    fast = score([step(0, "a"), ev(ts=10, type="detection", attack_id="a")])
    late = score([step(0, "a"), ev(ts=999, type="detection", attack_id="a")])
    assert fast.blue == 10
    assert late.blue == 3


def test_undetected_step_costs_blue():
    res = score([step(0, "a")])
    assert res.blue == -5


def test_false_positive_penalty():
    res = score([ev(ts=1, type="detection", attack_id="ghost")])
    assert res.false_positives == 1
    assert res.blue == -2


def test_detection_of_failed_step_is_false_positive():
    res = score([step(0, "a", ok=False), ev(ts=5, type="detection", attack_id="a")])
    assert res.false_positives == 1


def test_duplicate_detection_scores_once():
    events = [step(0, "a")] + [ev(ts=t, type="detection", attack_id="a") for t in (1, 2)]
    assert score(events).blue == 10


def test_containment_window():
    quick = score([step(0, "a"), ev(ts=1, type="detection", attack_id="a"),
                   ev(ts=100, type="containment", attack_id="a")])
    slow = score([step(0, "a"), ev(ts=1, type="detection", attack_id="a"),
                  ev(ts=5000, type="containment", attack_id="a")])
    assert quick.blue == 10 + 15
    assert slow.blue == 10 + 5


def test_events_are_scored_in_time_order():
    # detection listed before its step in the list, but later in time
    res = score([ev(ts=10, type="detection", attack_id="a"), step(0, "a")])
    assert res.false_positives == 0 and res.blue == 10


def test_duplicate_step_id_rejected():
    with pytest.raises(EventError):
        score([step(0, "a"), step(1, "a")])


def test_custom_config():
    cfg = ScoreConfig(step_points=100, missed_penalty=0)
    res = score([step(0, "a")], cfg)
    assert res.red == 100 and res.blue == 0


def test_config_rejects_unknown_keys():
    with pytest.raises(EventError):
        ScoreConfig.from_dict({"bogus": 1})


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        '{"ts": 1, "type": "nope"}',
        '{"ts": "1", "type": "flag", "flag_id": "x"}',
        '{"ts": true, "type": "flag", "flag_id": "x"}',
        '{"ts": 1, "type": "flag"}',
        '{"ts": 1, "type": "service_status", "service": "w", "up": "yes"}',
        "[1, 2]",
    ],
)
def test_parse_rejects_bad_events(line):
    with pytest.raises(EventError):
        parse_events([line])


def test_parse_skips_blank_and_comment_lines():
    assert parse_events(["", "# note", '{"ts": 1, "type": "flag", "flag_id": "x"}']) != []


def test_cli_sample_file(capsys):
    assert main(["score", "examples/sample-events.jsonl", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["flags"] == 1
    assert data["false_positives"] == 1
    assert data["red"] == 10 + 10 + 50 + 0  # a3 repeats T1190 on web
    assert 0 < data["availability"] < 1


def test_cli_missing_file_returns_2(capsys):
    assert main(["score", "does-not-exist.jsonl"]) == 2
    assert "error" in capsys.readouterr().err
