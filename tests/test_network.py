import http.server
import socket
import threading

import pytest

from opskit import network
from opskit.model import FAIL, OK


@pytest.fixture
def server():
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_local_service_ok(server):
    res = network.run(f"127.0.0.1:{server}", network.load_allowlist(None))
    assert [f.check for f in res] == ["DNS", "TCP", "HTTP"]
    assert all(f.status == OK for f in res)


def test_wrong_port_is_refused():
    res = network.run(f"127.0.0.1:{free_port()}", network.load_allowlist(None))
    assert res[-1].check == "TCP" and res[-1].status == FAIL and "refused" in res[-1].detail


def test_unknown_name_fails_at_dns():
    allowed = {"does-not-exist.invalid"}
    [dns] = network.run("does-not-exist.invalid:443", allowed, timeout=5)
    assert dns.check == "DNS" and dns.status == FAIL


def test_target_outside_allowlist_is_refused_before_any_packet(monkeypatch):
    monkeypatch.setattr(network.socket, "getaddrinfo", lambda *a, **k: pytest.fail("resolved"))
    with pytest.raises(PermissionError):
        network.run("example.com:443", network.load_allowlist(None))


def test_allowlist_file_and_target_parsing(tmp_path):
    f = tmp_path / "allow.txt"
    f.write_text("# own endpoints\nValterZuliani.com  # site\n")
    assert "valterzuliani.com" in network.load_allowlist(f)
    for bad in ("nohost", "host:0", "host:99999", ":80"):
        with pytest.raises(ValueError):
            network.parse_target(bad)
