import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from rvb.cli import main
from rvb.emulate import emulate, load_playbook
from rvb.health import load_manifest
from rvb.scoring import EventError, parse_events, score

ROOT = Path(__file__).resolve().parent.parent
PAGES = {"/backup/": b"<a href=app.conf.bak>app.conf.bak</a>", "/backup/app.conf.bak": b"service_password=x"}


class _H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *a):
        pass


@pytest.fixture()
def web_port():
    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture()
def banner_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.sendall(b"SSH-2.0-OpenSSH_9.7\r\n")
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


def manifest(web, ssh, host="127.0.0.1"):
    return {"services": [
        {"name": "web", "type": "http", "host": host, "port": web},
        {"name": "ssh", "type": "tcp", "host": host, "port": ssh},
    ]}


def test_shipped_playbook_matches_shipped_manifest():
    svcs = load_manifest(json.loads((ROOT / "scenarios/linux-basic/manifest.json").read_text()))
    steps = load_playbook(json.loads((ROOT / "scenarios/linux-basic/playbook.json").read_text()), svcs)
    assert [s.technique for s in steps] == ["T1046", "T1083", "T1552.001"]


def test_emulation_produces_scorable_events(web_port, banner_port):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = json.loads((ROOT / "scenarios/linux-basic/playbook.json").read_text())
    events = list(emulate(load_playbook(pb, svcs), svcs))
    assert [e["success"] for e in events] == [True, True, True]
    assert all(e["type"] == "attack_step" for e in events)
    res = score(parse_events(json.dumps(e) for e in events))
    assert res.steps_succeeded == 3
    assert res.red == 30


def test_failed_step_is_reported_not_raised(web_port, banner_port):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = {"steps": [{"id": "x", "technique": "T1083", "target": "web", "action": "http_get", "path": "/missing"}]}
    (ev,) = emulate(load_playbook(pb, svcs), svcs)
    assert ev["success"] is False


def test_public_target_is_refused_before_any_step():
    svcs = load_manifest(manifest(80, 22, host="8.8.8.8"))
    pb = {"steps": [{"id": "x", "technique": "T1046", "target": "ssh", "action": "tcp_banner"}]}
    with pytest.raises(EventError, match="not a private address"):
        list(emulate(load_playbook(pb, svcs), svcs))


def test_playbook_cannot_choose_hosts():
    svcs = load_manifest(manifest(80, 22))
    pb = {"steps": [{"id": "x", "technique": "T1046", "target": "ssh", "action": "tcp_banner", "host": "8.8.8.8"}]}
    with pytest.raises(EventError, match="unknown keys"):
        load_playbook(pb, svcs)


@pytest.mark.parametrize("patch,msg", [
    ({"technique": "1046"}, "technique must look like"),
    ({"action": "exploit"}, "action must be one of"),
    ({"target": "db"}, "not in the manifest"),
    ({"action": "http_get", "target": "ssh"}, "needs an http service"),
    ({"action": "http_get", "target": "web", "path": "evil"}, "must start with"),
])
def test_playbook_validation(patch, msg):
    svcs = load_manifest(manifest(80, 22))
    step = {"id": "x", "technique": "T1046", "target": "ssh", "action": "tcp_banner", **patch}
    with pytest.raises(EventError, match=msg):
        load_playbook({"steps": [step]}, svcs)


def test_duplicate_ids_rejected():
    svcs = load_manifest(manifest(80, 22))
    step = {"id": "x", "technique": "T1046", "target": "ssh", "action": "tcp_banner"}
    with pytest.raises(EventError, match="duplicate"):
        load_playbook({"steps": [step, step]}, svcs)


def test_delay_is_applied_between_steps(web_port, banner_port):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = json.loads((ROOT / "scenarios/linux-basic/playbook.json").read_text())
    slept = []
    list(emulate(load_playbook(pb, svcs), svcs, delay=2.5, sleep=slept.append))
    assert slept == [2.5, 2.5]


def test_cli_writes_events(web_port, banner_port, tmp_path, capsys):
    m = tmp_path / "m.json"
    m.write_text(json.dumps(manifest(web_port, banner_port)))
    pb = ROOT / "scenarios/linux-basic/playbook.json"
    assert main(["emulate", str(m), str(pb)]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 3 and json.loads(lines[0])["technique"] == "T1046"
    assert main(["emulate", str(m), str(tmp_path / "nope.json")]) == 2
