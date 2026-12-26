"""Regression tests for rest_service.py's HTTP surface.

REST is the default SERVICE_PROTOCOL, so this file is the main thing
standing between a fastapi/starlette/pydantic/uvicorn/websockets bump and
a silent behavior change in the node's actual control API: session-id
gating, config-JSON validation, the hot-reload-vs-full-restart branch, and
websocket log streaming.

Talks to the real module-level `rest_service.app` / `rest_service.service`
singleton (that's what main.py serves) rather than building a fresh app
per test, so the RequestValidationError handler registered on `app` at
import time is exercised too. `service.core` is swapped for a FakeCore
stand-in per test so nothing here ever shells out to a real Xray binary.
"""
import json
import logging
from collections import deque
from contextlib import contextmanager
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import rest_service
import routing_sync
import xray_hot_reload


class FakeCore:
    """Minimal stand-in for XRayCore — only the surface rest_service.py
    actually touches (.started, .config, .start/.stop/.restart, .get_logs())."""

    def __init__(self):
        self.started = False
        self.config = None
        self.logs = []

    def start(self, config):
        self.started = True
        self.config = config

    def stop(self):
        self.started = False

    def restart(self, config):
        self.started = True
        self.config = config

    @contextmanager
    def get_logs(self):
        yield deque(self.logs)


@pytest.fixture
def client():
    return TestClient(rest_service.app)


@pytest.fixture
def svc(monkeypatch):
    service = rest_service.service
    monkeypatch.setattr(service, "core", FakeCore())
    monkeypatch.setattr(service, "core_version", "test-version")
    service.connected = False
    service.session_id = None
    service.client_ip = None
    yield service
    service.connected = False
    service.session_id = None
    service.client_ip = None


def _connect(client) -> str:
    res = client.post("/connect")
    assert res.status_code == 200
    return res.json()["session_id"]


def test_base_reports_connected_started_and_version(client, svc):
    res = client.post("/")
    assert res.status_code == 200
    data = res.json()
    assert data == {
        "connected": False, "started": False, "core_version": "test-version",
        "xray_boot_id": None,
        # No real Xray binary in tests, so "sync-users" is not advertised.
        "features": ["keep-core", "ping-status", "gzip", "xray-repository", "json-config", "check-outbounds", "block-ips"],
    }


def test_routing_sync_logs_check_and_apply_outcomes(client, svc, monkeypatch, caplog):
    sid = _connect(client)
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", True)
    caplog.set_level(logging.DEBUG, logger="logger")
    svc.core.version = "26.9.9"
    svc.core.started = True
    svc.core.config = {
        "routing": {"rules": [{"outboundTag": "API"}]},
        "outbounds": [{"tag": "direct"}],
    }
    desired = {"rules": [{"ruleTag": "marzban-squad-1", "outboundTag": "direct"}]}
    hashes = {
        "session_id": sid,
        "desired_hash": routing_sync.digest(desired),
        "base_hash": routing_sync.digest({"rules": []}),
    }
    cli_error = xray_hot_reload.HotReloadError(
        "rpc error: code = DeadlineExceeded desc = private-rule-content"
    )
    run = Mock(side_effect=[cli_error, ""])
    monkeypatch.setattr(xray_hot_reload, "_run_xray_api", run)

    check = client.post("/sync-routing", json=hashes)
    failed = client.post("/sync-routing", json={**hashes, "routing": desired})
    applied = client.post("/sync-routing", json={**hashes, "routing": desired})
    confirmed = client.post("/sync-routing", json=hashes)

    assert check.status_code == 200 and check.json()["needs_config"]
    assert failed.status_code == 409
    assert applied.status_code == confirmed.status_code == 200
    assert applied.json()["applied_hash"] == confirmed.json()["applied_hash"] == hashes["desired_hash"]
    assert run.call_count == 2
    assert "stage=check outcome=needs_config lock_wait_ms=" in caplog.text
    assert "stage=apply outcome=apply_failed lock_wait_ms=" in caplog.text
    assert "outcome=failed duration_ms=" in caplog.text
    assert "timeout_s=15 grpc_status=DeadlineExceeded" in caplog.text
    assert "outcome=applied duration_ms=" in caplog.text
    assert "stage=check outcome=hash_acknowledged lock_wait_ms=" in caplog.text
    assert "private-rule-content" not in caplog.text


def test_first_connect_leaves_a_not_yet_running_core_untouched(client, svc):
    res = client.post("/connect")
    assert res.status_code == 200
    data = res.json()
    assert "session_id" in data
    assert data["connected"] is True


def test_second_connect_stops_an_already_running_core(client, svc):
    _connect(client)
    svc.core.started = True

    res = client.post("/connect")

    assert res.status_code == 200
    assert svc.core.started is False


def test_ping_with_wrong_session_id_is_rejected(client, svc):
    _connect(client)
    res = client.post("/ping", json={"session_id": str(uuid4())})
    assert res.status_code == 403


def test_ping_with_correct_session_id_succeeds(client, svc):
    sid = _connect(client)
    res = client.post("/ping", json={"session_id": sid})
    assert res.status_code == 200


def test_disconnect_clears_session_and_stops_core(client, svc):
    _connect(client)
    svc.core.started = True

    res = client.post("/disconnect")

    assert res.status_code == 200
    assert svc.core.started is False
    assert res.json()["connected"] is False


def test_start_success_starts_core_and_waits_until_ready(client, svc, monkeypatch):
    sid = _connect(client)
    monkeypatch.setattr(rest_service, "wait_until_ready", lambda core: True)
    config = json.dumps({"inbounds": [], "outbounds": []})

    res = client.post("/start", json={"session_id": sid, "config": config})

    assert res.status_code == 200
    assert svc.core.started is True


def test_start_with_invalid_config_json_returns_422(client, svc):
    sid = _connect(client)

    res = client.post("/start", json={"session_id": sid, "config": "not json"})

    assert res.status_code == 422
    assert "config" in res.json()["detail"]


def test_start_that_never_stays_up_returns_503(client, svc, monkeypatch):
    sid = _connect(client)
    monkeypatch.setattr(rest_service, "wait_until_ready", lambda core: False)
    config = json.dumps({"inbounds": [], "outbounds": []})

    res = client.post("/start", json={"session_id": sid, "config": config})

    assert res.status_code == 503


def test_restart_uses_hot_reload_and_skips_full_restart(client, svc, monkeypatch):
    sid = _connect(client)
    monkeypatch.setattr(xray_hot_reload, "hot_reload", lambda core, cfg, allow_pending=False: {
        "added": 1, "removed": 0, "unchanged": 2, "skipped_tags": [], "pending_users": {}})
    restart_calls = []
    monkeypatch.setattr(svc.core, "restart", lambda cfg: restart_calls.append(cfg))
    config = json.dumps({"inbounds": [], "outbounds": []})

    res = client.post("/restart", json={"session_id": sid, "config": config})

    assert res.status_code == 200
    assert restart_calls == []


def test_restart_falls_back_to_full_restart_when_hot_reload_declines(client, svc, monkeypatch):
    sid = _connect(client)
    monkeypatch.setattr(xray_hot_reload, "hot_reload", lambda core, cfg, allow_pending=False: None)
    monkeypatch.setattr(rest_service, "wait_until_ready", lambda core: True)
    config = json.dumps({"inbounds": [], "outbounds": []})

    res = client.post("/restart", json={"session_id": sid, "config": config})

    assert res.status_code == 200
    assert svc.core.started is True


def test_healthcheck_needs_no_session(client, svc):
    res = client.get("/healthcheck")
    assert res.status_code == 200
    assert res.json()["isAlive"] is True


def test_system_stats_requires_a_valid_session(client, svc):
    res = client.post("/system-stats", json={"session_id": str(uuid4())})
    assert res.status_code == 403


def test_system_stats_with_valid_session_returns_host_metrics(client, svc):
    sid = _connect(client)
    res = client.post("/system-stats", json={"session_id": sid})
    assert res.status_code == 200
    assert "cpu_count" in res.json()


def test_block_ip_returns_403_when_feature_disabled(client, svc, monkeypatch):
    monkeypatch.setattr(rest_service, "IP_BLOCK_ENABLED", False)
    sid = _connect(client)

    res = client.post("/block-ip", json={"session_id": sid, "ip": "203.0.113.9", "minutes": 5})

    assert res.status_code == 403


def test_add_inbound_requires_a_started_core(client, svc, monkeypatch):
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", True)
    sid = _connect(client)
    svc.core.started = False

    res = client.post("/add-inbound", json={"session_id": sid, "inbound": {"tag": "x"}})

    assert res.status_code == 503


def test_logs_websocket_rejects_session_mismatch(client, svc):
    _connect(client)

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/logs?session_id={uuid4()}"):
            pass


def test_logs_websocket_streams_buffered_lines(client, svc):
    svc.core.logs = ["hello xray"]
    sid = _connect(client)

    with client.websocket_connect(f"/logs?session_id={sid}") as ws:
        assert ws.receive_text() == "hello xray"


# --- keep_core session takeover, status-carrying ping, /sync-users, gzip ---

def test_second_connect_with_keep_core_takes_over_the_running_core(client, svc, monkeypatch):
    _connect(client)
    svc.core.started = True
    monkeypatch.setattr(xray_hot_reload, "can_keep_core", lambda core: True)

    res = client.post("/connect", json={"keep_core": True})

    assert res.status_code == 200
    assert res.json()["core_kept"] is True
    assert svc.core.started is True
    # A fresh session id is still issued: the old one must stop working.
    assert res.json()["session_id"] == str(svc.session_id)


def test_keep_core_is_ignored_when_the_core_cannot_be_reloaded_hot(client, svc, monkeypatch):
    _connect(client)
    svc.core.started = True
    monkeypatch.setattr(xray_hot_reload, "can_keep_core", lambda core: False)

    res = client.post("/connect", json={"keep_core": True})

    assert res.json()["core_kept"] is False
    assert svc.core.started is False


def test_keep_core_is_ignored_for_a_different_client_address(client, svc, monkeypatch):
    # The running config routes the Xray API to the previous client's IP.
    _connect(client)
    svc.core.started = True
    svc.client_ip = "203.0.113.7"
    monkeypatch.setattr(xray_hot_reload, "can_keep_core", lambda core: True)

    res = client.post("/connect", json={"keep_core": True})

    assert res.json()["core_kept"] is False
    assert svc.core.started is False


def test_connect_without_keep_core_keeps_the_old_stop_semantics(client, svc, monkeypatch):
    # An older panel sends no keep_core and relies on the core being stopped.
    _connect(client)
    svc.core.started = True
    monkeypatch.setattr(xray_hot_reload, "can_keep_core", lambda core: True)

    res = client.post("/connect", json={"session_id": None})

    assert res.json()["core_kept"] is False
    assert svc.core.started is False


def test_ping_reports_core_status(client, svc):
    sid = _connect(client)
    svc.core.started = True

    data = client.post("/ping", json={"session_id": sid}).json()

    assert data["started"] is True
    assert data["core_version"] == "test-version"
    assert "ping-status" in data["features"]


def test_sync_users_requires_a_valid_session(client, svc):
    _connect(client)
    res = client.post("/sync-users", json={"session_id": str(uuid4()), "clients": {}})
    assert res.status_code == 403


def test_sync_users_returns_the_reconcile_counters(client, svc, monkeypatch):
    sid = _connect(client)
    svc.core.started = True
    seen = {}

    def fake_sync(core, clients, allow_pending=False):
        seen["clients"] = clients
        return {"added": 2, "removed": 1, "unchanged": 5, "skipped_tags": ["gone"]}

    monkeypatch.setattr(xray_hot_reload, "sync_users", fake_sync)
    payload = {"a": [{"email": "1.u", "id": "x"}]}

    res = client.post("/sync-users", json={"session_id": sid, "clients": payload})

    assert res.status_code == 200
    assert seen["clients"] == payload
    data = res.json()
    assert (data["added"], data["removed"], data["unchanged"], data["skipped_tags"]) == (2, 1, 5, ["gone"])


def test_sync_users_is_501_when_hot_ops_are_unavailable(client, svc):
    # FakeCore is "started" but there is no usable Xray CLI in tests.
    sid = _connect(client)
    svc.core.started = True
    svc.core.config = {"inbounds": []}

    res = client.post("/sync-users", json={"session_id": sid, "clients": {}})

    assert res.status_code == 501


def test_sync_users_is_503_when_the_core_is_not_running(client, svc):
    sid = _connect(client)

    res = client.post("/sync-users", json={"session_id": sid, "clients": {}})

    assert res.status_code == 503


def test_sync_users_apply_failure_is_500_and_never_restarts(client, svc, monkeypatch):
    sid = _connect(client)
    svc.core.started = True
    restart_calls = []
    monkeypatch.setattr(svc.core, "restart", lambda cfg: restart_calls.append(cfg))

    def boom(core, clients, allow_pending=False):
        raise xray_hot_reload.HotReloadError("adu failed")

    monkeypatch.setattr(xray_hot_reload, "sync_users", boom)

    res = client.post("/sync-users", json={"session_id": sid, "clients": {}})

    assert res.status_code == 500
    assert restart_calls == []
    assert svc.core.started is True


def test_gzip_request_body_is_decompressed(client, svc, monkeypatch):
    import gzip
    sid = _connect(client)
    monkeypatch.setattr(rest_service, "wait_until_ready", lambda core: True)
    config = json.dumps({"inbounds": [], "outbounds": []})
    body = gzip.compress(json.dumps({"session_id": sid, "config": config}).encode())

    res = client.post("/start", content=body,
                      headers={"Content-Type": "application/json", "Content-Encoding": "gzip"})

    assert res.status_code == 200
    assert svc.core.started is True


def test_invalid_gzip_request_body_is_rejected(client, svc):
    _connect(client)

    res = client.post("/start", content=b"definitely not gzip",
                      headers={"Content-Type": "application/json", "Content-Encoding": "gzip"})

    assert res.status_code == 400
    assert svc.core.started is False


# --- allow_pending: users the node can't add itself are handed to the panel ---

def test_restart_reports_pending_users_only_to_a_caller_that_asked(client, svc, monkeypatch):
    sid = _connect(client)
    seen = []

    def fake_hot_reload(core, cfg, allow_pending=False):
        seen.append(allow_pending)
        return {"added": 0, "removed": 0, "unchanged": 0, "skipped_tags": [],
                "pending_users": {"hy": ["1.a"]} if allow_pending else {}}

    monkeypatch.setattr(xray_hot_reload, "hot_reload", fake_hot_reload)
    config = json.dumps({"inbounds": [], "outbounds": []})

    plain = client.post("/restart", json={"session_id": sid, "config": config}).json()
    asked = client.post("/restart", json={"session_id": sid, "config": config, "allow_pending": True}).json()

    assert seen == [False, True]
    assert plain["pending_users"] == {} and plain["hot_reloaded"] is True
    assert asked["pending_users"] == {"hy": ["1.a"]}


def test_full_restart_answer_carries_no_pending_users(client, svc, monkeypatch):
    # After a real restart Xray has every user of the config; nothing to push.
    sid = _connect(client)
    monkeypatch.setattr(xray_hot_reload, "hot_reload", lambda core, cfg, allow_pending=False: None)
    monkeypatch.setattr(rest_service, "wait_until_ready", lambda core: True)
    config = json.dumps({"inbounds": [], "outbounds": []})

    data = client.post("/restart", json={"session_id": sid, "config": config, "allow_pending": True}).json()

    assert "pending_users" not in data and "hot_reloaded" not in data


def test_sync_users_passes_allow_pending_through(client, svc, monkeypatch):
    sid = _connect(client)
    svc.core.started = True
    seen = []

    def fake_sync(core, clients, allow_pending=False):
        seen.append(allow_pending)
        return {"added": 0, "removed": 0, "unchanged": 0, "skipped_tags": [], "pending_users": {"hy": ["2.b"]}}

    monkeypatch.setattr(xray_hot_reload, "sync_users", fake_sync)

    client.post("/sync-users", json={"session_id": sid, "clients": {}})
    data = client.post("/sync-users", json={"session_id": sid, "clients": {}, "allow_pending": True}).json()

    assert seen == [False, True]
    assert data["pending_users"] == {"hy": ["2.b"]}


def test_start_and_restart_accept_dict_config(client, svc, monkeypatch):
    sid = _connect(client)
    monkeypatch.setattr(rest_service, "wait_until_ready", lambda core: True)
    raw = {"inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443}], "outbounds": []}

    res_start = client.post("/start", json={"session_id": sid, "config": raw})
    assert res_start.status_code == 200
    assert svc.core.started is True
    assert svc.core.config["inbounds"][0]["tag"] == "API_INBOUND"
    assert "json-config" in res_start.json()["features"]

    monkeypatch.setattr(xray_hot_reload, "hot_reload", lambda core, cfg, allow_pending=False: None)
    res_restart = client.post("/restart", json={"session_id": sid, "config": raw})
    assert res_restart.status_code == 200
    assert svc.core.config["inbounds"][0]["tag"] == "API_INBOUND"


def test_lightweight_routes_are_async_and_features_is_cached(svc, monkeypatch):
    import inspect

    assert inspect.iscoroutinefunction(svc.base)
    assert inspect.iscoroutinefunction(svc.ping)
    assert inspect.iscoroutinefunction(svc.healthcheck)

    calls = []

    def fake_probe(version):
        calls.append(version)
        return version == "26.9.9"

    monkeypatch.setattr(xray_hot_reload, "_cli_supports_user_ops", fake_probe)
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", True)
    svc.core.version = "26.9.9"

    f1 = svc.features
    f2 = svc.features
    assert "sync-users" in f1 and "sync-routing" in f1 and "json-config" in f1
    assert f1 == f2
    assert calls == ["26.9.9"]  # second access served from cache

    # Changing version invalidates cache
    svc.core.version = "25.1.0"
    f3 = svc.features
    assert "sync-users" not in f3 and "sync-routing" not in f3
    assert calls == ["26.9.9", "25.1.0"]

    # Disabling hot reload invalidates cache
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", False)
    assert "sync-users" not in svc.features


def test_sync_routing_read_only_poll_does_not_block_on_core_lock_and_cache_invalidates(client, svc, monkeypatch):
    import threading

    sid = _connect(client)
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", True)
    svc.core.version = "26.9.9"
    svc.core.started = True
    svc.core.config = {
        "routing": {"rules": [{"outboundTag": "API"}]},
        "outbounds": [{"tag": "direct"}],
    }
    base_hash = routing_sync.digest({"rules": []})
    desired = {"rules": [{"ruleTag": "marzban-squad-1", "outboundTag": "direct"}]}
    desired_hash = routing_sync.digest(desired)

    # Hold core_lock on another thread (simulating a long-running sync_users)
    acquired = threading.Event()
    release = threading.Event()

    def hold_lock():
        with xray_hot_reload.core_lock:
            acquired.set()
            release.wait(timeout=5.0)

    t = threading.Thread(target=hold_lock, daemon=True)
    t.start()
    assert acquired.wait(timeout=2.0)
    try:
        # Invalid session must be rejected immediately without blocking on core_lock
        bad = client.post("/sync-routing", json={
            "session_id": str(uuid4()), "desired_hash": base_hash, "base_hash": base_hash,
        })
        assert bad.status_code == 403

        # Read-only poll (routing=None) must complete without waiting for core_lock
        res1 = client.post("/sync-routing", json={
            "session_id": sid, "desired_hash": base_hash, "base_hash": base_hash,
        })
        assert res1.status_code == 200
        assert res1.json()["needs_config"] is False
        assert res1.json()["applied_hash"] == base_hash

        # Second poll uses cached hashes without calling routing_sync.digest
        with monkeypatch.context() as m:
            m.setattr(routing_sync, "digest", lambda v: (_ for _ in ()).throw(AssertionError("cache miss")))
            res2 = client.post("/sync-routing", json={
                "session_id": sid, "desired_hash": base_hash, "base_hash": base_hash,
            })
            assert res2.status_code == 200
            assert res2.json()["needs_config"] is False
    finally:
        release.set()
        t.join(timeout=2.0)

    monkeypatch.setattr(xray_hot_reload, "_run_xray_api", lambda *a, **kw: "")

    # Apply new routing -> cache updates to new desired_hash
    applied = client.post("/sync-routing", json={
        "session_id": sid, "desired_hash": desired_hash, "base_hash": base_hash, "routing": desired,
    })
    assert applied.status_code == 200
    assert applied.json()["applied_hash"] == desired_hash

    check_after_apply = client.post("/sync-routing", json={
        "session_id": sid, "desired_hash": desired_hash, "base_hash": base_hash,
    })
    assert check_after_apply.status_code == 200
    assert check_after_apply.json()["needs_config"] is False

    # Replacing core.config with a new routing dict invalidates cache
    svc.core.config = {
        "routing": {"rules": [{"outboundTag": "API"}]},
        "outbounds": [{"tag": "direct"}],
    }
    check_after_replace = client.post("/sync-routing", json={
        "session_id": sid, "desired_hash": desired_hash, "base_hash": base_hash,
    })
    assert check_after_replace.status_code == 200
    assert check_after_replace.json()["needs_config"] is True


def test_gzip_middleware_offloads_large_body_and_releases_buffer(monkeypatch):
    import asyncio
    import gzip
    import os

    raw_payload = os.urandom(96 * 1024)  # incompressible -> compressed > 64 KB
    compressed = gzip.compress(raw_payload)
    assert len(compressed) > rest_service._GZIP_THREAD_THRESHOLD

    offloaded = []
    real_run_sync = rest_service.anyio.to_thread.run_sync

    async def spy_run_sync(fn, *args, **kwargs):
        offloaded.append(fn)
        return await real_run_sync(fn, *args, **kwargs)

    monkeypatch.setattr(rest_service.anyio.to_thread, "run_sync", spy_run_sync)

    captured = {}

    async def downstream_app(scope, receive, send):
        msg1 = await receive()
        captured["first"] = msg1["body"]
        # Inspect closure cell for `body`: it should already be cleared to b""
        closure_vals = [cell.cell_contents for cell in (receive.__closure__ or ())]
        captured["retained_large_body"] = any(v == raw_payload for v in closure_vals)
        msg2 = await receive()
        captured["second"] = msg2

    middleware = rest_service.GzipRequestMiddleware(downstream_app)
    messages = iter([
        {"type": "http.request", "body": compressed[:40000], "more_body": True},
        {"type": "http.request", "body": compressed[40000:], "more_body": False},
        {"type": "http.disconnect"},
    ])

    async def receive():
        return next(messages)

    async def send(msg):
        pass

    scope = {
        "type": "http",
        "headers": [(b"content-encoding", b"gzip")],
    }
    asyncio.run(middleware(scope, receive, send))

    assert offloaded == [rest_service._decompress_gzip]
    assert captured["first"] == raw_payload
    assert captured["retained_large_body"] is False
    assert captured["second"] == {"type": "http.disconnect"}


def test_sync_routing_poll_waits_for_full_restart_and_sees_new_config(client, svc, monkeypatch):
    import threading

    sid = _connect(client)
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", True)
    svc.core.version = "26.9.9"
    svc.core.started = True

    old_routing = {"rules": [{"ruleTag": "marzban-squad-1", "outboundTag": "direct"}]}
    svc.core.config = {
        "inbounds": [],
        "outbounds": [{"tag": "direct"}],
        "routing": {"rules": [{"outboundTag": "API"}, *old_routing["rules"]]},
    }
    old_hash = routing_sync.digest(old_routing)
    base_hash = routing_sync.digest({"rules": []})

    in_wait = threading.Event()
    finish_wait = threading.Event()

    def blocking_wait(core):
        in_wait.set()
        finish_wait.wait(timeout=5.0)
        return True

    monkeypatch.setattr(xray_hot_reload, "hot_reload", lambda *a, **kw: None)
    monkeypatch.setattr(rest_service, "wait_until_ready", blocking_wait)

    # Full restart switches routing back to empty base (no squad rules)
    new_raw = {
        "inbounds": [],
        "outbounds": [{"tag": "direct"}],
        "routing": {"rules": []},
    }
    restart_result = {}

    def run_restart():
        restart_result["res"] = client.post("/restart", json={"session_id": sid, "config": new_raw})

    t_restart = threading.Thread(target=run_restart, daemon=True)
    t_restart.start()
    assert in_wait.wait(timeout=2.0)

    poll_result = {}
    poll_done = threading.Event()

    def run_poll():
        poll_result["res"] = client.post("/sync-routing", json={
            "session_id": sid, "desired_hash": old_hash, "base_hash": base_hash,
        })
        poll_done.set()

    t_poll = threading.Thread(target=run_poll, daemon=True)
    t_poll.start()

    # Poll must NOT return early with stale needs_config=False while restart is in wait_until_ready
    assert not poll_done.wait(timeout=0.1)

    finish_wait.set()
    t_restart.join(timeout=2.0)
    t_poll.join(timeout=2.0)

    assert restart_result["res"].status_code == 200
    assert poll_result["res"].status_code == 200
    assert poll_result["res"].json()["needs_config"] is True


def test_features_avoids_probing_during_update_xray_and_refreshes_on_success_and_rollback(
    client, svc, monkeypatch
):
    import threading
    from types import SimpleNamespace

    sid = _connect(client)
    monkeypatch.setattr(rest_service, "XRAY_HOT_RELOAD_ENABLED", True)
    monkeypatch.setattr(rest_service, "XRAY_REMOTE_UPDATE_ENABLED", True)

    probes = []

    def fake_probe(version):
        probes.append(version)
        return version == "26.9.9"

    monkeypatch.setattr(xray_hot_reload, "_cli_supports_user_ops", fake_probe)
    svc.core.version = "25.1.0"
    svc.core_version = "25.1.0"
    assert "sync-users" not in svc.features
    assert probes == ["25.1.0"]

    monkeypatch.setattr(
        rest_service.xray_updater,
        "fetch_and_verify",
        lambda version, repo: SimpleNamespace(version=version, repository=repo),
    )

    # 1. Success path: while apply() has mutated core.version mid-flight,
    #    /ping must serve cached features without calling probe_fn.
    in_apply = threading.Event()
    finish_apply = threading.Event()

    def fake_apply_ok(prepared, core):
        core.version = "26.9.9"
        in_apply.set()
        finish_apply.wait(timeout=5.0)
        return {"previous_version": "25.1.0", "new_version": "26.9.9"}

    monkeypatch.setattr(rest_service.xray_updater, "apply", fake_apply_ok)

    update_out = {}

    def run_update():
        update_out["res"] = client.post("/update-xray", json={"session_id": sid, "version": "v26.9.9"})

    t = threading.Thread(target=run_update, daemon=True)
    t.start()
    assert in_apply.wait(timeout=2.0)

    ping_mid = client.post("/ping", json={"session_id": sid})
    assert ping_mid.status_code == 200
    assert "sync-users" not in ping_mid.json()["features"]
    assert probes == ["25.1.0"]  # no probe during update_xray

    finish_apply.set()
    t.join(timeout=2.0)
    assert update_out["res"].status_code == 200
    assert probes == ["25.1.0", "26.9.9"]  # warmed on worker thread before returning

    ping_after = client.post("/ping", json={"session_id": sid})
    assert "sync-users" in ping_after.json()["features"]
    assert probes == ["25.1.0", "26.9.9"]  # served from warmed cache

    # 2. Rollback path: apply() flips core.version, rolls back, and raises.
    #    finally must still refresh cache and clear _updating_xray.
    def fake_apply_rollback(prepared, core):
        core.version = "26.10.0"
        core.version = "26.9.9"
        raise rest_service.xray_updater.XrayUpdateError("rolled back")

    monkeypatch.setattr(rest_service.xray_updater, "apply", fake_apply_rollback)
    res_fail = client.post("/update-xray", json={"session_id": sid, "version": "v26.10.0"})
    assert res_fail.status_code == 400
    assert svc._updating_xray is False
    assert "sync-users" in svc.features
    assert probes == ["25.1.0", "26.9.9", "26.9.9"]


def test_xray_boot_id_reported_in_ping_and_update_xray(client, svc, monkeypatch):
    sid = _connect(client)
    svc.core.version = "26.1.0"
    svc.core.boot_id = "boot-aaa"
    ping_res = client.post("/ping", json={"session_id": sid})
    assert ping_res.status_code == 200
    assert ping_res.json()["xray_boot_id"] == "boot-aaa"

    monkeypatch.setattr(rest_service, "XRAY_REMOTE_UPDATE_ENABLED", True)
    monkeypatch.setattr(rest_service.xray_updater, "fetch_and_verify", lambda v, r: {"version": v})

    def fake_apply(prepared, core):
        core.version = "26.2.0"
        core.boot_id = "boot-bbb"
        return {"previous_version": "26.1.0", "new_version": "26.2.0"}

    monkeypatch.setattr(rest_service.xray_updater, "apply", fake_apply)
    upd = client.post("/update-xray", json={"session_id": sid, "version": "v26.2.0"})
    assert upd.status_code == 200
    assert upd.json()["xray_boot_id"] == "boot-bbb"

    ping_after = client.post("/ping", json={"session_id": sid})
    assert ping_after.json()["xray_boot_id"] == "boot-bbb"


def test_xray_core_boot_id_rotates_on_start_and_clears_on_stop(monkeypatch):
    import io
    import xray as xray_mod

    class _FakeProc:
        def __init__(self):
            self.stdin = io.StringIO()
            self.stdout = io.StringIO("")
            self._rc = None

        def poll(self):
            return self._rc

        def terminate(self):
            self._rc = 0

        def wait(self, timeout=None):
            self._rc = 0
            return 0

    monkeypatch.setattr(xray_mod, "get_xray_version", lambda _p: "26.9.9")
    monkeypatch.setattr(xray_mod, "XRAY_AUTO_RESTART_ENABLED", False)
    monkeypatch.setattr(xray_mod.subprocess, "Popen", lambda *a, **kw: _FakeProc())

    core = xray_mod.XRayCore("/fake/xray", "/fake/assets")
    assert core.boot_id is None

    core.start({"inbounds": [], "outbounds": []})
    first_boot = core.boot_id
    assert isinstance(first_boot, str) and len(first_boot) == 32

    core.stop()
    assert core.boot_id is None

    core.start({"inbounds": [], "outbounds": []})
    second_boot = core.boot_id
    assert isinstance(second_boot, str) and len(second_boot) == 32
    assert second_boot != first_boot
    core.stop()

