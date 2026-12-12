import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from rvb.cli import main
from rvb.health import Service, check, load_manifest, run_round
from rvb.scoring import EventError, parse_events


class _OK(BaseHTTPRequestHandler):
    def do_GET(self):
        code = 200 if self.path == "/" else 404
        self.send_response(code)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture()
def http_port():
    srv = HTTPServer(("127.0.0.1", 0), _OK)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_http_up_and_wrong_status(http_port):
    assert check(Service("web", "http", "127.0.0.1", http_port))
    assert not check(Service("web", "http", "127.0.0.1", http_port, path="/nope"))
    assert check(Service("web", "http", "127.0.0.1", http_port, path="/nope", expect_status=404))


def test_tcp_up_and_down(http_port):
    assert check(Service("t", "tcp", "127.0.0.1", http_port))
    assert not check(Service("t", "tcp", "127.0.0.1", free_port(), timeout=0.5))


def test_refuses_public_address():
    with pytest.raises(EventError, match="not a private address"):
        check(Service("x", "tcp", "8.8.8.8", 53))


def test_manifest_validation():
    with pytest.raises(EventError, match="services"):
        load_manifest({})
    with pytest.raises(EventError, match="missing 'port'"):
        load_manifest({"services": [{"name": "a", "type": "tcp", "host": "127.0.0.1"}]})
    with pytest.raises(EventError, match="type must be"):
        load_manifest({"services": [{"name": "a", "type": "udp", "host": "127.0.0.1", "port": 1}]})
    with pytest.raises(EventError, match="unknown keys"):
        load_manifest({"services": [{"name": "a", "type": "tcp", "host": "127.0.0.1", "port": 1, "x": 1}]})
    dup = {"name": "a", "type": "tcp", "host": "127.0.0.1", "port": 1}
    with pytest.raises(EventError, match="duplicate"):
        load_manifest({"services": [dup, dup]})


def test_events_feed_the_scorer(http_port):
    svcs = load_manifest({"services": [
        {"name": "web", "type": "http", "host": "127.0.0.1", "port": http_port},
        {"name": "ssh", "type": "tcp", "host": "127.0.0.1", "port": free_port(), "timeout": 0.5},
    ]})
    events = list(run_round(svcs, 5))
    assert [e["up"] for e in events] == [True, False]
    lines = [json.dumps(e) for e in events]
    assert len(parse_events(lines)) == 2


def test_cli_writes_file(tmp_path, http_port, capsys):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"services": [
        {"name": "web", "type": "http", "host": "127.0.0.1", "port": http_port}]}))
    out = tmp_path / "events.jsonl"
    assert main(["health", str(m), "-o", str(out)]) == 0
    assert main(["health", str(m), "-o", str(out)]) == 0
    assert len(out.read_text().splitlines()) == 2


def test_cli_rejects_public_target(tmp_path, capsys):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"services": [
        {"name": "x", "type": "tcp", "host": "8.8.8.8", "port": 53}]}))
    assert main(["health", str(m)]) == 2
    assert "not a private address" in capsys.readouterr().err


def test_shipped_manifest_loads():
    with open("scenarios/linux-basic/manifest.json") as fh:
        assert len(load_manifest(json.load(fh))) == 2
