"""Unit tests for outbound_check.py and the /check-outbounds REST endpoint."""
import io
import json
import urllib.error
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import outbound_check
import rest_service


class _FakeProcess:
    def __init__(self, poll_value=None, on_write=None):
        self._poll_value = poll_value
        self.stdin = io.StringIO()
        self._orig_close = self.stdin.close
        self._written = None
        self._on_write = on_write
        self.terminated = False

        def _close():
            self._written = self.stdin.getvalue()
            if self._on_write:
                self._on_write(self._written)
            self._orig_close()

        self.stdin.close = _close

    def poll(self):
        return self._poll_value

    def terminate(self):
        self.terminated = True
        self._poll_value = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self._poll_value = -9


def test_validate_check_url():
    assert outbound_check.validate_check_url("https://cp.cloudflare.com/generate_204") == (
        "https://cp.cloudflare.com/generate_204"
    )
    assert outbound_check.validate_check_url("  http://example.com/ok ") == "http://example.com/ok"
    for bad in ("", "   ", "ftp://example.com", "file:///etc/passwd", "not-a-url", "http://"):
        with pytest.raises(ValueError):
            outbound_check.validate_check_url(bad)


def test_missing_and_unprobeable_outbounds_do_not_spawn_xray():
    outbounds = [
        {"tag": "block", "protocol": "blackhole"},
        {"tag": "dns-out", "protocol": "dns"},
    ]
    with patch("outbound_check.subprocess.Popen") as popen_mock:
        results = outbound_check.check_outbounds(
            outbounds=outbounds,
            target_tags=["block", "dns-out", "ghost"],
        )
    popen_mock.assert_not_called()
    assert [r["tag"] for r in results] == ["block", "dns-out", "ghost"]
    assert all(r["status"] == "error" for r in results)
    assert "blackhole" in results[0]["message"]
    assert "dns" in results[1]["message"]
    assert "not found" in results[2]["message"]


def test_check_outbounds_batches_into_single_xray_process():
    captured_configs = []
    fake_proc = _FakeProcess(on_write=lambda raw: captured_configs.append(json.loads(raw)))

    def _fake_probe(tag, port, url, timeout):
        if tag == "direct":
            return {"tag": tag, "status": "ok", "latency_ms": 12.3, "http_status": 204, "message": "HTTP 204"}
        return {"tag": tag, "status": "failed", "latency_ms": None, "http_status": None, "message": "Request timed out"}

    outbounds = [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "proxy-us", "protocol": "vless", "settings": {}},
    ]
    with patch("outbound_check.subprocess.Popen", return_value=fake_proc) as popen_mock, \
            patch("outbound_check._wait_for_ports", return_value=True), \
            patch("outbound_check._probe_via_http_proxy", side_effect=_fake_probe):
        results = outbound_check.check_outbounds(
            outbounds=outbounds,
            target_tags=["direct", "proxy-us"],
            check_url="https://example.com/health",
            timeout=4.0,
            dns={"servers": ["1.1.1.1"]},
        )

    assert popen_mock.call_count == 1
    assert fake_proc.terminated is True
    assert len(captured_configs) == 1
    cfg = captured_configs[0]
    assert len(cfg["inbounds"]) == 2
    assert all(ib["protocol"] == "http" and ib["listen"] == "127.0.0.1" for ib in cfg["inbounds"])
    assert cfg["outbounds"][0] == {"tag": "__probe_direct__", "protocol": "freedom"}
    assert [o["tag"] for o in cfg["outbounds"][1:]] == ["direct", "proxy-us"]
    assert cfg["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["probe-in-0"], "outboundTag": "direct"},
        {"type": "field", "inboundTag": ["probe-in-1"], "outboundTag": "proxy-us"},
    ]
    assert cfg["dns"] == {"servers": ["1.1.1.1"]}
    assert [r["tag"] for r in results] == ["direct", "proxy-us"]
    assert results[0]["status"] == "ok"
    assert results[1]["status"] == "failed"


def test_check_outbounds_reports_xray_startup_failure():
    fake_proc = _FakeProcess(poll_value=1)

    def _popen(*args, **kwargs):
        stdout = kwargs["stdout"]
        stdout.write("Xray 26.0.0\nFailed to start: invalid outbound config\n")
        stdout.flush()
        return fake_proc

    with patch("outbound_check.subprocess.Popen", side_effect=_popen), \
            patch("outbound_check._wait_for_ports", return_value=False):
        results = outbound_check.check_outbounds(
            outbounds=[{"tag": "broken", "protocol": "vless"}],
            target_tags=["broken"],
        )

    assert len(results) == 1
    assert results[0]["status"] == "error"
    assert "invalid outbound config" in results[0]["message"]


def test_probe_via_http_proxy_handles_ok_http_error_and_network_error():
    class _FakeResp:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake_opener = MagicMock()
    fake_opener.open.return_value = _FakeResp()
    with patch("outbound_check.urllib.request.build_opener", return_value=fake_opener):
        res = outbound_check._probe_via_http_proxy("direct", 31234, "https://example.com", 5.0)
    assert res["status"] == "ok"
    assert res["http_status"] == 204
    assert res["latency_ms"] is not None

    fake_opener.open.side_effect = urllib.error.HTTPError(
        "https://example.com", 403, "Forbidden", hdrs=None, fp=None
    )
    with patch("outbound_check.urllib.request.build_opener", return_value=fake_opener):
        res = outbound_check._probe_via_http_proxy("direct", 31234, "https://example.com", 5.0)
    assert res["status"] == "failed"
    assert res["http_status"] == 403
    assert "403" in res["message"]

    fake_opener.open.side_effect = urllib.error.URLError(TimeoutError("timed out"))
    with patch("outbound_check.urllib.request.build_opener", return_value=fake_opener):
        res = outbound_check._probe_via_http_proxy("direct", 31234, "https://example.com", 5.0)
    assert res["status"] == "failed"
    assert res["http_status"] is None
    assert "timed out" in res["message"].lower()


def test_rest_endpoint_session_gating_and_success(monkeypatch):
    client = TestClient(rest_service.app)
    svc = rest_service.service
    monkeypatch.setattr(svc, "connected", False)
    monkeypatch.setattr(svc, "session_id", None)

    # Wrong session_id rejected
    res = client.post("/check-outbounds", json={
        "session_id": str(uuid4()),
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "target_tags": ["direct"],
    })
    assert res.status_code == 403

    sid = client.post("/connect").json()["session_id"]
    expected = [{"tag": "direct", "status": "ok", "latency_ms": 15.0, "http_status": 204, "message": "HTTP 204"}]
    with patch("rest_service.outbound_check.check_outbounds", return_value=expected) as mock_fn:
        res = client.post("/check-outbounds", json={
            "session_id": sid,
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "target_tags": ["direct"],
            "check_url": "https://cp.cloudflare.com/generate_204",
            "probe_timeout": 5,
        })
    assert res.status_code == 200
    assert res.json() == {"results": expected}
    mock_fn.assert_called_once()
    assert mock_fn.call_args.kwargs["timeout"] == 5

    # Invalid URL -> 400
    res_bad = client.post("/check-outbounds", json={
        "session_id": sid,
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "target_tags": ["direct"],
        "check_url": "ftp://invalid",
    })
    assert res_bad.status_code == 400


def test_probe_never_bypasses_proxy_when_no_proxy_is_set(monkeypatch):
    import http.server
    import threading

    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    target_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # Reserve a closed port to act as a dead proxy
    dead_proxy_port = outbound_check._reserve_free_local_port()
    outbound_check._release_local_ports([dead_proxy_port])

    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setenv("NO_PROXY", "*")
    try:
        res = outbound_check._probe_via_http_proxy(
            "broken", dead_proxy_port, f"http://127.0.0.1:{target_port}/", 2.0
        )
        assert res["status"] == "failed"
    finally:
        server.shutdown()
        server.server_close()
