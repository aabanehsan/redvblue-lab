import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from rvb.cli import main
from rvb import emulate as emulate_mod
from rvb.emulate import emulate, load_playbook
from rvb.health import load_manifest
from rvb.scoring import EventError, parse_events, score

ROOT = Path(__file__).resolve().parent.parent
PAGES = {"/backup/": b"<a href=app.conf.bak>app.conf.bak</a>", "/backup/app.conf.bak": b"service_password=x\n# lab flag: RVB{web-backup-exposed}\n", "/plain": b"nothing here"}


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


@pytest.fixture()
def fake_ssh(monkeypatch):
    """Stand in for the SSH login so full-playbook tests need no SSH server."""
    calls = []

    def login(st, svc, addr):
        calls.append((st.username, svc.port, addr))
        return True

    monkeypatch.setattr(emulate_mod, "_ssh_login", login)
    return calls


def manifest(web, ssh, host="127.0.0.1"):
    return {"services": [
        {"name": "web", "type": "http", "host": host, "port": web},
        {"name": "ssh", "type": "tcp", "host": host, "port": ssh},
    ]}


def test_shipped_playbook_matches_shipped_manifest():
    svcs = load_manifest(json.loads((ROOT / "scenarios/linux-basic/manifest.json").read_text()))
    steps = load_playbook(json.loads((ROOT / "scenarios/linux-basic/playbook.json").read_text()), svcs)
    assert [s.technique for s in steps] == ["T1046", "T1083", "T1552.001", "T1005", "T1078"]


def test_emulation_produces_scorable_events(web_port, banner_port, fake_ssh):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = json.loads((ROOT / "scenarios/linux-basic/playbook.json").read_text())
    events = list(emulate(load_playbook(pb, svcs), svcs))
    steps = [e for e in events if e["type"] == "attack_step"]
    assert [e["success"] for e in steps] == [True, True, True, True, True]
    res = score(parse_events(json.dumps(e) for e in events))
    assert res.steps_succeeded == 5
    assert res.flags == 1
    assert res.red == 50 + 50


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


def test_delay_is_applied_between_steps(web_port, banner_port, fake_ssh):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = json.loads((ROOT / "scenarios/linux-basic/playbook.json").read_text())
    slept = []
    list(emulate(load_playbook(pb, svcs), svcs, delay=2.5, sleep=slept.append))
    assert slept == [2.5, 2.5, 2.5, 2.5]


def test_cli_writes_events(web_port, banner_port, tmp_path, capsys, fake_ssh):
    m = tmp_path / "m.json"
    m.write_text(json.dumps(manifest(web_port, banner_port)))
    pb = ROOT / "scenarios/linux-basic/playbook.json"
    assert main(["emulate", str(m), str(pb)]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 6 and json.loads(lines[0])["technique"] == "T1046"
    assert main(["emulate", str(m), str(tmp_path / "nope.json")]) == 2


def test_flag_step_emits_flag_event(web_port, banner_port):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = {"steps": [{"id": "f", "technique": "T1005", "target": "web", "action": "http_flag", "path": "/backup/app.conf.bak"}]}
    events = list(emulate(load_playbook(pb, svcs), svcs))
    assert [e["type"] for e in events] == ["attack_step", "flag"]
    assert events[1]["flag_id"] == "RVB{web-backup-exposed}"
    assert events[1]["step"] == "f"


def test_flag_step_without_a_flag_fails_quietly(web_port, banner_port):
    svcs = load_manifest(manifest(web_port, banner_port))
    pb = {"steps": [{"id": "f", "technique": "T1005", "target": "web", "action": "http_flag", "path": "/plain"}]}
    events = list(emulate(load_playbook(pb, svcs), svcs))
    assert len(events) == 1 and events[0]["success"] is False


def test_flag_step_needs_http_service():
    svcs = load_manifest(manifest(80, 22))
    pb = {"steps": [{"id": "f", "technique": "T1005", "target": "ssh", "action": "http_flag"}]}
    with pytest.raises(EventError, match="http_flag needs an http service"):
        load_playbook(pb, svcs)


def test_flag_step_on_public_target_is_refused():
    svcs = load_manifest(manifest(80, 22, host="8.8.8.8"))
    pb = {"steps": [{"id": "f", "technique": "T1005", "target": "web", "action": "http_flag"}]}
    with pytest.raises(EventError, match="not a private address"):
        list(emulate(load_playbook(pb, svcs), svcs))


SSH_STEP = {"id": "s", "technique": "T1078", "target": "ssh", "action": "ssh_login", "username": "student", "password": "student"}


def _ssh_server(accept_password):
    paramiko = pytest.importorskip("paramiko")

    class Server(paramiko.ServerInterface):
        def check_auth_password(self, username, password):
            ok = (username, password) == ("student", accept_password)
            return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password"

    key = paramiko.RSAKey.generate(2048)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)

    def serve():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            t = paramiko.Transport(conn)
            t.add_server_key(key)
            try:
                t.start_server(server=Server())
                t.accept(2)
            except Exception:
                pass
            finally:
                t.close()

    threading.Thread(target=serve, daemon=True).start()
    return sock


@pytest.fixture()
def ssh_port():
    sock = _ssh_server("student")
    yield sock.getsockname()[1]
    sock.close()


@pytest.fixture()
def strict_ssh_port():
    sock = _ssh_server("something-else")
    yield sock.getsockname()[1]
    sock.close()


def test_ssh_login_succeeds_with_the_lab_credential(web_port, ssh_port):
    svcs = load_manifest(manifest(web_port, ssh_port))
    (ev,) = emulate(load_playbook({"steps": [SSH_STEP]}, svcs), svcs)
    assert ev["type"] == "attack_step" and ev["technique"] == "T1078" and ev["success"] is True


def test_ssh_login_with_a_wrong_password_is_a_failed_step(web_port, strict_ssh_port):
    svcs = load_manifest(manifest(web_port, strict_ssh_port))
    (ev,) = emulate(load_playbook({"steps": [SSH_STEP]}, svcs), svcs)
    assert ev["success"] is False


def test_ssh_login_against_a_closed_port_fails_quietly(web_port):
    svcs = load_manifest(manifest(web_port, 1))
    (ev,) = emulate(load_playbook({"steps": [SSH_STEP]}, svcs), svcs)
    assert ev["success"] is False


def test_ssh_login_makes_one_attempt(web_port, monkeypatch):
    attempts = []

    class FakeClient:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, addr, **kw):
            attempts.append(kw)
            raise OSError("refused")

        def close(self):
            pass

    paramiko = pytest.importorskip("paramiko")
    monkeypatch.setattr(paramiko, "SSHClient", FakeClient)
    svcs = load_manifest(manifest(web_port, 22))
    list(emulate(load_playbook({"steps": [SSH_STEP]}, svcs), svcs))
    assert len(attempts) == 1
    assert attempts[0]["look_for_keys"] is False and attempts[0]["allow_agent"] is False


def test_ssh_login_on_public_target_is_refused():
    svcs = load_manifest(manifest(80, 22, host="8.8.8.8"))
    with pytest.raises(EventError, match="not a private address"):
        list(emulate(load_playbook({"steps": [SSH_STEP]}, svcs), svcs))


@pytest.mark.parametrize("patch,msg", [
    ({"target": "web"}, "ssh_login needs a tcp service"),
    ({"username": ""}, "needs a single 'username'"),
    ({"password": ""}, "needs a single 'password'"),
    ({"password": ["a", "b"]}, "needs a single 'password'"),
    ({"password": "x" * 65}, "needs a single 'password'"),
])
def test_ssh_login_validation(patch, msg):
    svcs = load_manifest(manifest(80, 22))
    with pytest.raises(EventError, match=msg):
        load_playbook({"steps": [{**SSH_STEP, **patch}]}, svcs)


def test_credentials_are_only_for_ssh_login():
    svcs = load_manifest(manifest(80, 22))
    step = {"id": "x", "technique": "T1046", "target": "ssh", "action": "tcp_banner", "password": "student"}
    with pytest.raises(EventError, match="only for ssh_login"):
        load_playbook({"steps": [step]}, svcs)


def test_missing_paramiko_gives_a_clear_error(web_port, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_paramiko(name, *a, **kw):
        if name == "paramiko":
            raise ImportError("no paramiko")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_paramiko)
    svcs = load_manifest(manifest(web_port, 22))
    with pytest.raises(EventError, match="needs paramiko"):
        list(emulate(load_playbook({"steps": [SSH_STEP]}, svcs), svcs))
