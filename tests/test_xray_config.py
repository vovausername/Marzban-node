"""XRayConfig._apply_api() is pure JSON manipulation — no subprocess, no
network — so it's a cheap, high-value place to pin down behavior a
pydantic/starlette bump has no business changing, but a careless
dependency-driven refactor could still break.
"""
import json

import xray


def _config(**overrides) -> str:
    base = {
        "inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    base.update(overrides)
    return json.dumps(base)


def test_injects_api_inbound_first_and_sets_api_stats_blocks():
    config = xray.XRayConfig(_config(), peer_ip="203.0.113.5")

    assert config["inbounds"][0]["tag"] == "API_INBOUND"
    assert config["inbounds"][0]["protocol"] == "dokodemo-door"
    assert config["api"]["tag"] == "API"
    assert "stats" in config


def test_strips_any_existing_api_inbound_from_caller_config_first():
    raw = _config(inbounds=[
        {"tag": "API_INBOUND", "protocol": "dokodemo-door"},
        {"tag": "vless-in", "protocol": "vless", "port": 443},
    ])
    config = xray.XRayConfig(raw, peer_ip="203.0.113.5")

    # Exactly one API_INBOUND survives (the freshly injected one), not the
    # caller-supplied duplicate plus a second one appended on top.
    api_inbounds = [i for i in config["inbounds"] if i["tag"] == "API_INBOUND"]
    assert len(api_inbounds) == 1


def test_routing_rule_prepended_with_control_sources(monkeypatch):
    monkeypatch.setattr(xray, "XRAY_HOT_RELOAD_ENABLED", False)
    config = xray.XRayConfig(_config(), peer_ip="203.0.113.5")

    rule = config["routing"]["rules"][0]
    assert rule["outboundTag"] == "API"
    assert rule["source"] == ["127.0.0.1", "203.0.113.5"]
    assert rule["inboundTag"] == ["API_INBOUND"]


def test_inbounds_allowlist_filters_non_matching_tags(monkeypatch):
    monkeypatch.setattr(xray, "INBOUNDS", ["vless-in"])
    raw = _config(inbounds=[
        {"tag": "vless-in", "protocol": "vless", "port": 443},
        {"tag": "trojan-in", "protocol": "trojan", "port": 8443},
    ])
    config = xray.XRayConfig(raw, peer_ip="203.0.113.5")

    tags = {i["tag"] for i in config["inbounds"]}
    assert "vless-in" in tags
    assert "trojan-in" not in tags
    # The allowlist must never accidentally filter out the node's own
    # control inbound.
    assert "API_INBOUND" in tags


def test_hot_reload_enabled_adds_local_plaintext_api_inbound(monkeypatch):
    monkeypatch.setattr(xray, "XRAY_HOT_RELOAD_ENABLED", True)
    config = xray.XRayConfig(_config(), peer_ip="203.0.113.5")

    tags = [i["tag"] for i in config["inbounds"]]
    assert "API_INBOUND_LOCAL" in tags
    local = next(i for i in config["inbounds"] if i["tag"] == "API_INBOUND_LOCAL")
    assert local["listen"] == "127.0.0.1"
    assert config["routing"]["rules"][0]["inboundTag"] == ["API_INBOUND", "API_INBOUND_LOCAL"]


def test_hot_reload_disabled_omits_local_api_inbound(monkeypatch):
    monkeypatch.setattr(xray, "XRAY_HOT_RELOAD_ENABLED", False)
    config = xray.XRayConfig(_config(), peer_ip="203.0.113.5")

    tags = [i["tag"] for i in config["inbounds"]]
    assert "API_INBOUND_LOCAL" not in tags
    assert config["routing"]["rules"][0]["inboundTag"] == ["API_INBOUND"]


def test_to_json_round_trips():
    config = xray.XRayConfig(_config(), peer_ip="203.0.113.5")
    round_tripped = json.loads(config.to_json())
    assert round_tripped["api"]["tag"] == "API"


def test_start_warms_routing_assets_without_mutating_config(monkeypatch, tmp_path):
    from unittest.mock import Mock

    core = object.__new__(xray.XRayCore)
    core.process = None
    core.version = "26.11.9"
    core.assets_path = str(tmp_path)
    core.executable_path = "/bin/true"
    core._env = {"XRAY_LOCATION_ASSET": core.assets_path}
    core._on_start_funcs = []
    monkeypatch.setattr(xray, "XRAY_HOT_RELOAD_ENABLED", True)
    monkeypatch.setattr(core, "_XRayCore__capture_process_logs", Mock())
    process = Mock()
    monkeypatch.setattr(xray.subprocess, "Popen", Mock(return_value=process))
    config = xray.XRayConfig(_config(routing={"rules": [
        {"type": "field", "domain": ["full:example.org"], "ip": ["192.0.2.0/24"], "outboundTag": "direct"},
    ]}), "127.0.0.1")
    original = config.to_json()

    core.start(config)

    wire = json.loads(process.stdin.write.call_args.args[0])
    assert config.to_json() == original
    assert wire["routing"] == xray.prepare_routing(config["routing"], core.assets_path)
    api_rule, inline_api_rule = wire["routing"]["rules"][0], config["routing"]["rules"][0]
    assert api_rule["source"][0].startswith("ext:marzban-routing-ip-")
    assert {**api_rule, "source": inline_api_rule["source"]} == inline_api_rule
    assert len(list(tmp_path.glob("marzban-routing-*.dat"))) == 3


def test_xray_config_accepts_dict_directly_without_mutating_caller(monkeypatch):
    import pytest

    def fail_loads(*args, **kwargs):
        raise AssertionError("json.loads should not be called for dict configs")

    monkeypatch.setattr(xray.json, "loads", fail_loads)
    raw = {
        "inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"type": "field", "outboundTag": "direct"}]},
    }
    original_inbounds = list(raw["inbounds"])
    original_rules = list(raw["routing"]["rules"])

    config = xray.XRayConfig(raw, peer_ip="203.0.113.5")

    assert config["inbounds"][0]["tag"] == "API_INBOUND"
    assert raw["inbounds"] == original_inbounds
    assert raw["routing"]["rules"] == original_rules

    monkeypatch.undo()
    with pytest.raises(json.JSONDecodeError):
        xray.XRayConfig("not valid json", peer_ip="203.0.113.5")


def test_start_redirects_stderr_to_stdout_uses_daemon_thread_and_drains_stderr(monkeypatch):
    import subprocess
    import sys

    core = xray.XRayCore.__new__(xray.XRayCore)
    core.executable_path = sys.executable
    core.assets_path = "/tmp"
    core.version = None
    core.process = None
    core._config = None
    core._routing_hash_cache = None
    core._started_at = None
    core._log_thread = None
    core.restarting = False
    core._logs_buffer = xray.deque(maxlen=100)
    core._temp_log_buffers = {}
    core._temp_log_buffers_snapshot = ()
    core._log_buffers_lock = xray.threading.Lock()
    core._on_start_funcs = []
    core._on_stop_funcs = []
    core._env = {}

    captured_kwargs = {}
    real_popen = subprocess.Popen

    def fake_popen(cmd, **kwargs):
        captured_kwargs.update(kwargs)
        return real_popen(
            [sys.executable, "-c",
             "import sys; sys.stdin.read(); print('from-stdout', flush=True); print('from-stderr', file=sys.stderr, flush=True)"],
            stdin=kwargs["stdin"],
            stdout=kwargs["stdout"],
            stderr=kwargs["stderr"],
            universal_newlines=kwargs["universal_newlines"],
        )

    monkeypatch.setattr(xray.subprocess, "Popen", fake_popen)
    config = xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1")

    with core.get_logs() as live_buf:
        assert isinstance(core._temp_log_buffers_snapshot, tuple)
        assert len(core._temp_log_buffers_snapshot) == 1
        core.start(config)
        assert captured_kwargs["stderr"] == subprocess.STDOUT
        assert core._log_thread.daemon is True
        core._log_thread.join(timeout=5.0)
        assert not core._log_thread.is_alive()
        assert core.process.stdout.closed
        assert "from-stdout" in list(live_buf)
        assert "from-stderr" in list(live_buf)

    assert core._temp_log_buffers_snapshot == ()


def test_stop_closes_process_stdout():
    import subprocess
    import sys

    core = xray.XRayCore.__new__(xray.XRayCore)
    core.process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )
    core._started_at = xray.time.monotonic()
    core._on_stop_funcs = []
    stdout = core.process.stdout

    core.stop()

    assert stdout.closed
    assert core.process is None
    assert core._started_at is None


def test_wait_until_ready_detects_early_exit_and_honors_started_at():
    import subprocess
    import sys
    import time

    core = xray.XRayCore.__new__(xray.XRayCore)
    core.process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(0.05)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    core._started_at = time.monotonic()

    t0 = time.monotonic()
    assert xray.wait_until_ready(core, timeout=2.0, poll_interval=0.1) is False
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5  # woke immediately on process exit instead of waiting full timeout

    # Long-running process where _started_at was already 0.25s ago shouldn't double-sleep.
    core.process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        core._started_at = time.monotonic() - 0.25
        t1 = time.monotonic()
        assert xray.wait_until_ready(core, timeout=0.35, poll_interval=0.05) is True
        elapsed2 = time.monotonic() - t1
        assert 0.05 <= elapsed2 < 0.25
    finally:
        core.process.terminate()
        core.process.wait(timeout=5)


def test_wait_until_ready_and_stop_drain_log_thread(monkeypatch):
    import subprocess
    import sys

    def make_core():
        core = xray.XRayCore.__new__(xray.XRayCore)
        core.executable_path = sys.executable
        core.assets_path = "/tmp"
        core.version = None
        core.process = None
        core._config = None
        core._routing_hash_cache = None
        core._started_at = None
        core._log_thread = None
        core.restarting = False
        core._logs_buffer = xray.deque(maxlen=100)
        core._temp_log_buffers = {}
        core._temp_log_buffers_snapshot = ()
        core._log_buffers_lock = xray.threading.Lock()
        core._on_start_funcs = []
        core._on_stop_funcs = []
        core._env = {}
        return core

    real_popen = subprocess.Popen

    # 1. Early crash: wait_until_ready returns False only after log thread drained final line.
    core1 = make_core()

    def popen_crash(cmd, **kwargs):
        return real_popen(
            [sys.executable, "-c",
             "import sys; sys.stdin.read(); print('fatal-crash-reason', file=sys.stderr, flush=True); sys.exit(1)"],
            stdin=kwargs["stdin"],
            stdout=kwargs["stdout"],
            stderr=kwargs["stderr"],
            universal_newlines=kwargs["universal_newlines"],
        )

    monkeypatch.setattr(xray.subprocess, "Popen", popen_crash)
    core1.start(xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1"))
    assert xray.wait_until_ready(core1, timeout=2.0, poll_interval=0.1) is False
    assert not core1._log_thread.is_alive()
    with core1.get_logs() as logs:
        assert "fatal-crash-reason" in list(logs)

    # 2. Graceful stop: stop() drains log thread before closing stdout.
    core2 = make_core()

    def popen_sigterm(cmd, **kwargs):
        return real_popen(
            [sys.executable, "-c",
             "import signal, sys, time; sys.stdin.read(); "
             "signal.signal(signal.SIGTERM, lambda *_: (print('shutdown-line', flush=True), sys.exit(0))); "
             "print('ready', flush=True); time.sleep(10)"],
            stdin=kwargs["stdin"],
            stdout=kwargs["stdout"],
            stderr=kwargs["stderr"],
            universal_newlines=kwargs["universal_newlines"],
        )

    monkeypatch.setattr(xray.subprocess, "Popen", popen_sigterm)
    core2.start(xray.XRayConfig({"inbounds": [], "outbounds": []}, peer_ip="127.0.0.1"))
    # Wait until child has installed SIGTERM handler and printed 'ready'
    deadline = xray.time.monotonic() + 2.0
    while "ready" not in list(core2._logs_buffer) and xray.time.monotonic() < deadline:
        xray.time.sleep(0.01)
    core2.stop()
    assert not core2._log_thread.is_alive()
    with core2.get_logs() as logs:
        assert "shutdown-line" in list(logs)


def test_normalizes_loglevel_none_and_error_in_config_for_hot_reload_parity():
    import xray_hot_reload

    for key in ("logLevel", "loglevel"):
        for level in ("none", "error", "ERROR"):
            raw = {"log": {key: level}, "inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443}], "outbounds": []}
            cfg1 = xray.XRayConfig(raw, peer_ip="203.0.113.5")
            cfg2 = xray.XRayConfig(raw, peer_ip="203.0.113.5")
            assert cfg1["log"][key] == "warning"
            assert cfg2["log"][key] == "warning"
            # Caller dict must not be mutated
            assert raw["log"][key] == level
            s1, _ = xray_hot_reload._strip_clients(cfg1)
            s2, _ = xray_hot_reload._strip_clients(cfg2)
            assert xray_hot_reload._same_structure(s1, s2)

