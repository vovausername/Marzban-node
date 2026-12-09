"""Tests for node stability and OOM-protection hardening:
- GOMEMLIMIT auto-computation and Xray environment inheritance
- XRayCore crash watchdog, SIGKILL/OOM logging, and crash-loop protection
- Pruning stale generated marzban-routing-*.dat files
- ip_block command timeouts and iptables xtables lock-wait (-w)
"""
import os
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from unittest.mock import Mock, patch

import pytest

import ip_block
import routing_assets
import routing_sync as rs
import xray
import xray_hot_reload as hot


# ---------------------------------------------------------------------------
# 1. GOMEMLIMIT & Xray environment inheritance
# ---------------------------------------------------------------------------


def test_build_xray_env_inherits_parent_and_sets_auto_gomemlimit(monkeypatch):
    monkeypatch.setattr(xray, "_read_cgroup_memory_limit_bytes", lambda: 2 * 1024 * 1024 * 1024)
    monkeypatch.setattr(xray, "_read_memtotal_bytes", lambda: 8 * 1024 * 1024 * 1024)

    env = xray.build_xray_env(
        "/usr/local/share/xray",
        base_env={"PATH": "/usr/bin", "GOGC": "50", "TZ": "UTC"},
        gomemlimit="auto",
    )

    assert env["XRAY_LOCATION_ASSET"] == "/usr/local/share/xray"
    assert env["GOGC"] == "50"
    assert env["TZ"] == "UTC"
    # 2 GiB - 25% (512 MiB) = 1536 MiB
    assert env["GOMEMLIMIT"] == "1536MiB"


def test_build_xray_env_respects_existing_gomemlimit_in_auto_mode(monkeypatch):
    monkeypatch.setattr(xray, "_compute_auto_gomemlimit", lambda: "1536MiB")

    env = xray.build_xray_env(
        "/assets",
        base_env={"GOMEMLIMIT": "900MiB"},
        gomemlimit="auto",
    )
    assert env["GOMEMLIMIT"] == "900MiB"


def test_build_xray_env_explicit_value_and_off(monkeypatch):
    monkeypatch.setattr(xray, "_compute_auto_gomemlimit", lambda: "1536MiB")

    explicit = xray.build_xray_env("/assets", base_env={}, gomemlimit="768MiB")
    assert explicit["GOMEMLIMIT"] == "768MiB"

    disabled = xray.build_xray_env("/assets", base_env={}, gomemlimit="off")
    assert "GOMEMLIMIT" not in disabled


def test_compute_auto_gomemlimit_uses_min_reserve_on_small_vps(monkeypatch):
    # 512 MiB VPS: 25% is 128 MiB < 192 MiB minimum reserve -> 320 MiB
    monkeypatch.setattr(xray, "_read_cgroup_memory_limit_bytes", lambda: None)
    monkeypatch.setattr(xray, "_read_memtotal_bytes", lambda: 512 * 1024 * 1024)

    assert xray._compute_auto_gomemlimit() == "320MiB"


def test_compute_auto_gomemlimit_skips_tiny_memory(monkeypatch):
    monkeypatch.setattr(xray, "_read_cgroup_memory_limit_bytes", lambda: 150 * 1024 * 1024)
    monkeypatch.setattr(xray, "_read_memtotal_bytes", lambda: 150 * 1024 * 1024)

    # 150 - 192 < 64 MiB floor -> None
    assert xray._compute_auto_gomemlimit() is None


# ---------------------------------------------------------------------------
# 2. XRayCore crash watchdog + OOM diagnostics + crash-loop protection
# ---------------------------------------------------------------------------


def _make_test_core(monkeypatch, tmp_path, *, max_attempts=3):
    monkeypatch.setattr(xray, "XRAY_AUTO_RESTART_ENABLED", True)
    monkeypatch.setattr(xray, "XRAY_AUTO_RESTART_MAX_ATTEMPTS", max_attempts)
    monkeypatch.setattr(xray, "XRAY_AUTO_RESTART_WINDOW_SECONDS", 60.0)
    monkeypatch.setattr(xray, "XRAY_START_CONFIRM_SECONDS", 0.05)
    monkeypatch.setattr(xray, "XRAY_START_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(xray, "get_xray_version", lambda _: "26.11.9")

    # Stub executable that sleeps until killed (reads stdin then sleeps).
    stub = tmp_path / "fake_xray.py"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'run':\n"
        "    sys.stdin.read()\n"
        "    time.sleep(60)\n"
    )
    os.chmod(stub, 0o755)

    core = xray.XRayCore(executable_path=str(stub), assets_path=str(tmp_path))
    core._WATCHDOG_BACKOFF_BASE = 0.05
    core._WATCHDOG_BACKOFF_MAX = 0.1
    core._BIND_RETRY_PROBE_SECONDS = 0.02
    core._BIND_RETRY_PROBE_INTERVAL = 0.01
    return core


def test_watchdog_restarts_after_sigkill_and_logs_oom_hint(monkeypatch, tmp_path, caplog):
    core = _make_test_core(monkeypatch, tmp_path)
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    try:
        core.start(cfg)
        assert xray.wait_until_ready(core)
        core.config = cfg
        original_pid = core.process.pid

        with caplog.at_level("ERROR"):
            core.process.send_signal(signal.SIGKILL)

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if core.started and core.process.pid != original_pid:
                    break
                time.sleep(0.02)

        assert core.started
        assert core.process.pid != original_pid
        assert any("SIGKILL" in rec.message and "OOM" in rec.message for rec in caplog.records)
    finally:
        core.stop()


def test_watchdog_does_not_restart_after_intentional_stop(monkeypatch, tmp_path):
    core = _make_test_core(monkeypatch, tmp_path)
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    core.start(cfg)
    assert xray.wait_until_ready(core)
    core.config = cfg

    core.stop()
    time.sleep(0.2)
    assert not core.started


def test_watchdog_does_not_restart_when_config_unconfirmed(monkeypatch, tmp_path):
    core = _make_test_core(monkeypatch, tmp_path)
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    try:
        core.start(cfg)
        assert xray.wait_until_ready(core)
        # Deliberately leave core.config = None (simulates crash before confirm)
        core.process.send_signal(signal.SIGKILL)
        time.sleep(0.25)
        assert not core.started
    finally:
        core.stop()


def test_watchdog_pauses_after_crash_loop_limit(monkeypatch, tmp_path, caplog):
    core = _make_test_core(monkeypatch, tmp_path, max_attempts=2)
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    try:
        core.start(cfg)
        assert xray.wait_until_ready(core)
        core.config = cfg

        # Crash twice -> both should auto-restart
        for _ in range(2):
            pid = core.process.pid
            core.process.send_signal(signal.SIGKILL)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if core.started and not core.restarting and core.process.pid != pid:
                    break
                time.sleep(0.02)
            assert core.started and not core.restarting and core.process.pid != pid

        # 3rd crash exceeds max_attempts=2 -> watchdog pauses
        with caplog.at_level("ERROR"):
            core.process.send_signal(signal.SIGKILL)
            time.sleep(0.3)

        assert not core.started
        assert any("pausing auto-restart" in rec.message for rec in caplog.records)
    finally:
        core.stop()


def test_watchdog_retries_after_failed_auto_restart_confirmation(monkeypatch, tmp_path):
    monkeypatch.setattr(xray, "XRAY_AUTO_RESTART_ENABLED", True)
    monkeypatch.setattr(xray, "XRAY_AUTO_RESTART_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(xray, "XRAY_AUTO_RESTART_WINDOW_SECONDS", 60.0)
    monkeypatch.setattr(xray, "XRAY_START_CONFIRM_SECONDS", 0.08)
    monkeypatch.setattr(xray, "XRAY_START_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(xray, "get_xray_version", lambda _: "26.11.9")

    counter_file = tmp_path / "run_count"
    counter_file.write_text("0")

    # Run #1: stays up. Run #2 (1st auto-restart): dies immediately during confirmation.
    # Run #3 (2nd auto-restart): stays up.
    stub = tmp_path / "flaky_xray.py"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys, time\n"
        f"counter = pathlib.Path({str(counter_file)!r})\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'run':\n"
        "    sys.stdin.read()\n"
        "    n = int(counter.read_text()) + 1\n"
        "    counter.write_text(str(n))\n"
        "    if n == 2:\n"
        "        sys.exit(1)\n"
        "    time.sleep(60)\n"
    )
    os.chmod(stub, 0o755)

    core = xray.XRayCore(executable_path=str(stub), assets_path=str(tmp_path))
    core._WATCHDOG_BACKOFF_BASE = 0.05
    core._WATCHDOG_BACKOFF_MAX = 0.1
    core._BIND_RETRY_PROBE_SECONDS = 0.02
    core._BIND_RETRY_PROBE_INTERVAL = 0.01
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    try:
        core.start(cfg)
        assert xray.wait_until_ready(core)
        core.config = cfg
        original_pid = core.process.pid

        core.process.send_signal(signal.SIGKILL)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if core.started and not core.restarting and core.process.pid != original_pid:
                break
            time.sleep(0.02)

        assert core.started
        assert core.process.pid != original_pid
        assert int(counter_file.read_text()) == 3
    finally:
        core.stop()


@pytest.mark.parametrize("action", ["disconnect", "takeover"])
def test_rest_session_release_cancels_pending_watchdog(monkeypatch, tmp_path, action):
    from fastapi.testclient import TestClient
    import rest_service

    core = _make_test_core(monkeypatch, tmp_path, max_attempts=3)
    core._WATCHDOG_BACKOFF_BASE = 0.35
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    service = rest_service.service
    monkeypatch.setattr(service, "core", core)
    monkeypatch.setattr(service, "connected", False)
    monkeypatch.setattr(service, "session_id", None)
    monkeypatch.setattr(service, "client_ip", None)

    client = TestClient(rest_service.app)
    try:
        res = client.post("/connect")
        assert res.status_code == 200
        core.start(cfg)
        assert xray.wait_until_ready(core)
        core.config = cfg

        # Kill Xray so watchdog enters its 0.35s backoff sleep while core.started is False
        core.process.send_signal(signal.SIGKILL)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and core.started:
            time.sleep(0.01)
        assert not core.started

        if action == "disconnect":
            r = client.post("/disconnect")
            assert r.status_code == 200
        else:
            r = client.post("/connect", json={"keep_core": False})
            assert r.status_code == 200
            assert r.json()["core_kept"] is False

        # Wait past the backoff window; the old core must NOT be resurrected.
        time.sleep(0.5)
        assert not core.started
    finally:
        core.stop()


# ---------------------------------------------------------------------------
# 6. Stale marzban-routing-*.dat cleanup
# ---------------------------------------------------------------------------


def test_cleanup_unused_assets_preserves_active_and_non_marzban_files(tmp_path):
    # Pre-existing system assets must never be touched
    geosite = tmp_path / "geosite.dat"
    geoip = tmp_path / "geoip.dat"
    geosite.write_bytes(b"geosite")
    geoip.write_bytes(b"geoip")

    # Generate 5 distinct routing asset files with increasing mtimes
    created = []
    for i in range(5):
        routing = {"rules": [{"type": "field", "domain": [f"full:d{i}.example.com"], "outboundTag": "direct"}]}
        prepared = routing_assets.prepare_routing(routing, str(tmp_path))
        ref = prepared["rules"][0]["domain"][0]
        fname = ref.split(":")[1]
        p = tmp_path / fname
        os.utime(p, (1000 + i, 1000 + i))
        created.append((fname, prepared))

    # Last one is active; keep_recent=2 -> keep active + 2 newest inactive, delete 2 oldest
    active_name, active_routing = created[-1]
    removed = routing_assets.cleanup_unused_assets(str(tmp_path), active_routing, keep_recent=2)

    assert removed == 2
    assert geosite.exists()
    assert geoip.exists()
    assert (tmp_path / active_name).exists()
    assert (tmp_path / created[3][0]).exists()
    assert (tmp_path / created[2][0]).exists()
    assert not (tmp_path / created[1][0]).exists()
    assert not (tmp_path / created[0][0]).exists()


def test_routing_sync_prunes_stale_assets_after_adrules(tmp_path):
    base = {"rules": [{"inboundTag": ["API_INBOUND", "API_INBOUND_LOCAL"], "outboundTag": "API"}]}
    core = type("Core", (), {
        "version": "26.9.9",
        "started": True,
        "assets_path": str(tmp_path),
        "config": {"routing": base, "outbounds": [{"tag": "direct"}]},
    })()
    base_hash = rs.digest(rs.normalize(base, True))

    with patch.object(hot, "_run_xray_api"):
        for i in range(6):
            desired = {"rules": [
                {"ruleTag": "marzban-squad-1-rule-1", "domain": [f"full:site{i}.example.com"], "outboundTag": "direct"},
            ]}
            rs.sync(core, rs.digest(desired), base_hash, desired)
            time.sleep(0.01)

    remaining = [p.name for p in tmp_path.iterdir() if p.name.startswith("marzban-routing-")]
    # At most 1 active + 2 keep_recent = 3 files
    assert len(remaining) <= 3


# ---------------------------------------------------------------------------
# 8. ip_block timeout & iptables lock-wait (-w)
# ---------------------------------------------------------------------------


def test_ip_block_run_raises_on_timeout(monkeypatch):
    def fake_run(*args, **kwargs):
        assert kwargs.get("timeout") == ip_block._CMD_TIMEOUT
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=ip_block._CMD_TIMEOUT)

    monkeypatch.setattr(ip_block.subprocess, "run", fake_run)
    with pytest.raises(ip_block.IpBlockError, match="timed out"):
        ip_block._run(["ipset", "list"])


def test_ip_block_ensure_ready_passes_iptables_wait_flag(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        assert kwargs.get("timeout") == ip_block._CMD_TIMEOUT
        # Simulate ipset create ok, iptables -C missing (rc=1), iptables -I ok
        rc = 1 if "-C" in cmd else 0
        return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="")

    monkeypatch.setattr(ip_block, "_initialized", {"v4": False, "v6": False})
    monkeypatch.setattr(ip_block.shutil, "which", lambda b: f"/usr/sbin/{b}")
    monkeypatch.setattr(ip_block.subprocess, "run", fake_run)

    ip_block._ensure_ready(is_v6=False)

    iptables_calls = [c for c in calls if c[0] == "iptables"]
    assert len(iptables_calls) == 2
    for cmd in iptables_calls:
        assert cmd[1:3] == ["-w", ip_block._IPTABLES_LOCK_WAIT]


# ---------------------------------------------------------------------------
# 9. Watchdog vs in-flight `xray api` livelock prevention & OOM tuning
# ---------------------------------------------------------------------------


def test_watchdog_aborts_inflight_xray_api_holding_core_lock_and_restarts(monkeypatch, tmp_path):
    """If Xray is OOM-killed while a request holds core_lock running a slow
    `xray api` CLI subprocess, the watchdog must kill that subprocess
    immediately so core_lock is released and Xray restarts promptly."""
    core = _make_test_core(monkeypatch, tmp_path)
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    # Stub executable for `xray api` that would otherwise hang for 30 seconds.
    api_stub = tmp_path / "hanging_xray_api.py"
    api_stub.write_text(
        f"#!{sys.executable}\n"
        "import time\n"
        "time.sleep(30)\n"
    )
    os.chmod(api_stub, 0o755)
    monkeypatch.setattr(hot, "XRAY_EXECUTABLE_PATH", str(api_stub))

    api_started = threading.Event()
    api_error = []

    def hold_core_lock_with_hanging_api():
        with hot.core_lock:
            api_started.set()
            try:
                hot._run_xray_api(["inbounduser", "-tag=x"], timeout=30)
            except hot.HotReloadError as exc:
                api_error.append(exc)

    try:
        core.start(cfg)
        assert xray.wait_until_ready(core)
        core.config = cfg
        original_pid = core.process.pid

        t = threading.Thread(target=hold_core_lock_with_hanging_api, daemon=True)
        t.start()
        assert api_started.wait(timeout=2.0)

        # Wait until the hanging `xray api` subprocess is registered as active.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            with hot._active_api_procs_lock:
                if hot._active_api_procs:
                    break
            time.sleep(0.01)

        # Simulate OOM-kill while `xray api` is holding core_lock.
        core.process.send_signal(signal.SIGKILL)

        t.join(timeout=3.0)
        assert not t.is_alive(), "in-flight xray api call was not aborted on core exit"
        assert api_error, "expected HotReloadError after aborting hanging xray api call"

        # Watchdog must acquire core_lock and bring Xray back up quickly.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if core.started and not core.restarting and core.process.pid != original_pid:
                break
            time.sleep(0.02)

        assert core.started
        assert core.process.pid != original_pid
    finally:
        core.stop()


def test_watchdog_logs_core_lock_wait_and_recovers(monkeypatch, tmp_path, caplog):
    core = _make_test_core(monkeypatch, tmp_path)
    core._WATCHDOG_LOCK_WAIT_LOG_INTERVAL = 0.05
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    try:
        core.start(cfg)
        assert xray.wait_until_ready(core)
        core.config = cfg
        original_pid = core.process.pid

        with caplog.at_level("INFO"):
            with hot.core_lock:
                core.process.send_signal(signal.SIGKILL)
                # Hold core_lock long enough for watchdog to log lock contention.
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if any("waiting for core_lock" in rec.message for rec in caplog.records):
                        break
                    time.sleep(0.02)

            # Once core_lock is released, watchdog must recover Xray.
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if core.started and not core.restarting and core.process.pid != original_pid:
                    break
                time.sleep(0.02)

        assert core.started
        assert core.process.pid != original_pid
        assert any("waiting for core_lock" in rec.message for rec in caplog.records)
        assert any("acquired core_lock" in rec.message for rec in caplog.records)
    finally:
        core.stop()


def test_build_api_env_sets_gomemlimit_and_respects_off(monkeypatch):
    monkeypatch.setattr(xray, "_get_total_memory_bytes", lambda: 1024 * 1024 * 1024)
    monkeypatch.setattr(hot, "XRAY_GOMEMLIMIT", "auto")

    env = hot._build_api_env("/assets", base_env={"PATH": "/usr/bin"})
    assert env["XRAY_LOCATION_ASSET"] == "/assets"
    # 1 GiB / 8 = 128 MiB
    assert env["GOMEMLIMIT"] == "128MiB"

    # Existing GOMEMLIMIT in parent env is preserved
    env_preset = hot._build_api_env(base_env={"GOMEMLIMIT": "96MiB"})
    assert env_preset["GOMEMLIMIT"] == "96MiB"

    # Explicit "off" disables GOMEMLIMIT injection
    monkeypatch.setattr(hot, "XRAY_GOMEMLIMIT", "off")
    env_off = hot._build_api_env(base_env={})
    assert "GOMEMLIMIT" not in env_off


def test_inbounduser_max_workers_scales_with_memory(monkeypatch):
    monkeypatch.setattr(xray, "_get_total_memory_bytes", lambda: 512 * 1024 * 1024)
    assert hot._inbounduser_max_workers(6) == 1

    monkeypatch.setattr(xray, "_get_total_memory_bytes", lambda: 2 * 1024 * 1024 * 1024)
    assert hot._inbounduser_max_workers(6) == 2

    monkeypatch.setattr(xray, "_get_total_memory_bytes", lambda: 4 * 1024 * 1024 * 1024)
    assert hot._inbounduser_max_workers(6) == 4


def test_sync_routing_rejected_log_includes_reason(monkeypatch, caplog):
    from fastapi.testclient import TestClient
    import rest_service

    service = rest_service.service
    dead_core = type("DeadCore", (), {"started": False, "version": "26.11.9", "config": None})()
    monkeypatch.setattr(service, "core", dead_core)
    monkeypatch.setattr(service, "connected", False)
    monkeypatch.setattr(service, "session_id", None)

    client = TestClient(rest_service.app)
    res = client.post("/connect")
    assert res.status_code == 200
    sid = res.json()["session_id"]

    with caplog.at_level("WARNING"):
        r = client.post("/sync-routing", json={
            "session_id": sid,
            "desired_hash": "a" * 64,
            "base_hash": "b" * 64,
        })

    assert r.status_code == 409
    assert any(
        "Routing sync stage=check outcome=rejected" in rec.message
        and "reason=Xray is not running" in rec.message
        for rec in caplog.records
    )


def test_run_xray_api_converts_broken_pipe_to_hot_reload_error_and_reaps(monkeypatch):
    cleaned = {"killed": False, "waited": False, "closed": 0}

    class FakePipe:
        def close(self):
            cleaned["closed"] += 1

    class FakeProc:
        returncode = None
        stdin = FakePipe()
        stdout = FakePipe()
        stderr = FakePipe()

        def poll(self):
            return self.returncode

        def communicate(self, input=None, timeout=None):
            raise BrokenPipeError("broken pipe mid-payload")

        def kill(self):
            cleaned["killed"] = True
            self.returncode = -9

        def wait(self, timeout=None):
            cleaned["waited"] = True
            return self.returncode

    monkeypatch.setattr(hot.subprocess, "Popen", lambda *a, **kw: FakeProc())
    with pytest.raises(hot.HotReloadError, match="broken pipe"):
        hot._run_xray_api(["adu", "stdin:"], payload='{"inbounds": []}', timeout=5)

    assert cleaned["killed"] is True
    assert cleaned["waited"] is True
    assert cleaned["closed"] == 3
    with hot._active_api_procs_lock:
        assert not hot._active_api_procs


def test_start_cleans_up_process_on_stdin_broken_pipe(monkeypatch, tmp_path):
    core = _make_test_core(monkeypatch, tmp_path)
    cfg = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")
    cleaned = {"killed": False, "waited": False, "closed": 0}

    class BrokenStdin:
        def write(self, _data):
            raise BrokenPipeError("child exited early")

        def flush(self):
            pass

        def close(self):
            cleaned["closed"] += 1

    class FakeStdout:
        def close(self):
            cleaned["closed"] += 1

    class FakeProc:
        stdin = BrokenStdin()
        stdout = FakeStdout()

        def poll(self):
            return None

        def kill(self):
            cleaned["killed"] = True

        def wait(self, timeout=None):
            cleaned["waited"] = True
            return -9

    monkeypatch.setattr(xray.subprocess, "Popen", lambda *a, **kw: FakeProc())
    with pytest.raises(BrokenPipeError):
        core.start(cfg)

    assert core.process is None
    assert cleaned["killed"] is True
    assert cleaned["waited"] is True
    assert cleaned["closed"] == 2


