import io
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import ip_block
import rest_service
import xray
import xray_hot_reload
import xray_updater


class FakeProcess:
    def __init__(self, returncode=1):
        self._returncode = returncode
        self.stdout = io.StringIO("")
        self.terminated = False

    def poll(self):
        return self._returncode

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return self._returncode

    def kill(self):
        self._returncode = -9


def _make_service(core):
    with patch.object(rest_service, "XRayCore", return_value=core):
        svc = rest_service.Service()
    svc.core = core
    return svc


class TestMarzbanNodeAuditFixes(unittest.TestCase):
    def test_apply_api_removes_consecutive_api_rules(self):
        cfg = xray.XRayConfig(
            {
                "api": {"tag": "API"},
                "inbounds": [],
                "outbounds": [],
                "routing": {
                    "rules": [
                        {"type": "field", "outboundTag": "API", "inboundTag": ["a"]},
                        {"type": "field", "outboundTag": "API", "inboundTag": ["b"]},
                        {"type": "field", "outboundTag": "direct", "ip": ["1.1.1.1"]},
                    ]
                },
            },
            "127.0.0.1",
        )
        api_rules = [r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "API"]
        # Only the freshly injected API rule should remain.
        self.assertEqual(len(api_rules), 1)
        self.assertEqual(api_rules[0]["inboundTag"], ["API_INBOUND", "API_INBOUND_LOCAL"])

    def test_stop_cleans_up_dead_process_and_boot_id(self):
        core = xray.XRayCore.__new__(xray.XRayCore)
        core._intentional_stop = False
        core._watchdog_cancel = MagicMock()
        core._log_thread = None
        core._on_stop_funcs = []
        dead = FakeProcess(returncode=1)
        core.process = dead
        core._started_at = 123.0
        core.boot_id = "dead-boot-id"

        self.assertFalse(core.started)
        core.stop()
        self.assertIsNone(core.process)
        self.assertIsNone(core._started_at)
        self.assertIsNone(core.boot_id)
        self.assertTrue(dead.stdout.closed)

    def test_failed_restart_calls_core_stop_and_disconnect_clears_config(self):
        core = MagicMock()
        core.started = False
        core.version = "26.9.9"
        core.boot_id = "boot-1"
        core.config = {"old": True}
        core.get_logs.return_value.__enter__.return_value = ["fatal error"]
        core.get_logs.return_value.__exit__.return_value = False

        svc = _make_service(core)
        svc.connected = True
        svc.session_id = uuid4()
        svc.client_ip = "127.0.0.1"

        with patch.object(xray_hot_reload, "hot_reload", return_value=None), \
             patch.object(rest_service, "wait_until_ready", return_value=False):
            with self.assertRaises(HTTPException) as ctx:
                svc.restart(session_id=svc.session_id, config={"inbounds": [], "outbounds": []})
        self.assertEqual(ctx.exception.status_code, 503)
        core.stop.assert_called()

        svc.disconnect()
        self.assertIsNone(core.config)

    def test_restart_routing_sync_error_returns_409(self):
        core = MagicMock()
        core.started = True
        core.version = "26.9.9"
        svc = _make_service(core)
        svc.connected = True
        svc.session_id = uuid4()
        svc.client_ip = "127.0.0.1"

        with patch.object(xray_hot_reload, "hot_reload", side_effect=xray_hot_reload.HotReloadError("adrules timeout")):
            with self.assertRaises(HTTPException) as ctx:
                svc.restart(session_id=svc.session_id, config={"inbounds": [], "outbounds": []})
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("adrules timeout", ctx.exception.detail)

    def test_update_xray_returns_core_version_and_features_and_checks_session_under_lock(self):
        core = MagicMock()
        core.started = True
        core.version = "26.9.9"
        core.boot_id = "new-boot"
        svc = _make_service(core)
        svc.connected = True
        svc.session_id = uuid4()
        svc.client_ip = "127.0.0.1"

        prepared = MagicMock()
        with patch.object(rest_service, "XRAY_REMOTE_UPDATE_ENABLED", True), \
             patch.object(xray_updater, "fetch_and_verify", return_value=prepared), \
             patch.object(xray_updater, "apply", return_value={"previous_version": "25.1.1", "new_version": "26.9.9"}), \
             patch.object(svc, "_refresh_features", side_effect=lambda: setattr(svc, "_features", ["sync-users", "sync-routing"])):
            res = svc.update_xray(session_id=svc.session_id, version="v26.9.9")

        self.assertEqual(res["core_version"], "26.9.9")
        self.assertIsInstance(res["features"], list)
        self.assertIn("sync-routing", res["features"])
        self.assertEqual(res["xray_boot_id"], "new-boot")

        # Stale session after fetch_and_verify must reject and clean up prepared.
        prepared2 = MagicMock()
        old_sid = svc.session_id

        def _swap_session(*_a, **_kw):
            svc.session_id = uuid4()
            return prepared2

        with patch.object(rest_service, "XRAY_REMOTE_UPDATE_ENABLED", True), \
             patch.object(xray_updater, "fetch_and_verify", side_effect=_swap_session):
            with self.assertRaises(HTTPException) as ctx:
                svc.update_xray(session_id=old_sid, version="v26.9.9")
        self.assertEqual(ctx.exception.status_code, 403)
        prepared2.cleanup.assert_called_once()

    def test_xray_updater_release_malformed_json_raises_update_error(self):
        with patch.object(xray_updater, "_fetch", return_value=b"not-json"):
            with self.assertRaises(xray_updater.XrayUpdateError):
                xray_updater._release("https://github.com/XTLS/Xray-core", "v26.1.1")

    def test_xray_updater_apply_rolls_back_when_get_version_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "xray")
            with open(exe, "wb") as f:
                f.write(b"old-bin")
            staged_dir = tempfile.TemporaryDirectory(dir=tmp)
            new_bin = os.path.join(staged_dir.name, "xray")
            with open(new_bin, "wb") as f:
                f.write(b"new-bin")
            prepared = xray_updater.PreparedUpdate("v26.1.1", staged_dir, new_bin)

            core = MagicMock()
            core.started = True
            core.version = "25.1.1"
            core.config = {"inbounds": []}
            core.get_version.side_effect = [RuntimeError("broken binary"), "25.1.1"]

            with patch.object(xray_updater, "XRAY_EXECUTABLE_PATH", exe):
                with self.assertRaises(xray_updater.XrayUpdateError):
                    xray_updater.apply(prepared, core)

            with open(exe, "rb") as f:
                self.assertEqual(f.read(), b"old-bin")
            core._start_with_bind_retry.assert_called_once_with(core.config)

    def test_start_already_started_does_not_stop_running_core(self):
        core = MagicMock()
        core.started = True
        core.version = "26.9.9"
        core.start.side_effect = RuntimeError("Xray is started already")

        svc = _make_service(core)
        svc.connected = True
        svc.session_id = uuid4()
        svc.client_ip = "127.0.0.1"

        with self.assertRaises(HTTPException) as ctx:
            svc.start(session_id=svc.session_id, config={"inbounds": [], "outbounds": []})
        self.assertEqual(ctx.exception.status_code, 503)
        core.stop.assert_not_called()

    def test_ip_block_reinitializes_when_set_flushed_externally(self):
        prev_init = ip_block._initialized["v4"]
        ip_block._initialized["v4"] = True
        calls = []

        def fake_run(cmd):
            calls.append(cmd)
            if cmd[:2] == ["ipset", "add"] and len(calls) == 1:
                return MagicMock(returncode=1, stderr="ipset v7: The set with the given name does not exist")
            return MagicMock(returncode=0, stderr="")

        try:
            with patch.object(ip_block, "_run", side_effect=fake_run), \
                 patch.object(ip_block, "_require_tools"):
                res = ip_block.block_ip("1.2.3.4", 1.0)
        finally:
            ip_block._initialized["v4"] = prev_init
        self.assertEqual(res["ip"], "1.2.3.4")
        self.assertTrue(any(c[:2] == ["ipset", "create"] for c in calls))

    def test_logs_websocket_rejects_missing_session_id_and_nan_interval(self):
        core = MagicMock()
        core.started = True
        core.version = "26.9.9"
        core.boot_id = "b1"
        svc = _make_service(core)
        svc.connected = True
        svc.session_id = uuid4()

        app = rest_service.FastAPI()
        app.include_router(svc.router)
        client = TestClient(app)

        with self.assertRaises(WebSocketDisconnect) as ctx:
            with client.websocket_connect("/logs"):
                pass
        self.assertEqual(ctx.exception.code, 4400)

        for bad_interval in ("nan", "0", "-1", "inf"):
            with self.assertRaises(WebSocketDisconnect) as ctx:
                with client.websocket_connect(f"/logs?session_id={svc.session_id}&interval={bad_interval}"):
                    pass
            self.assertEqual(ctx.exception.code, 4400)


if __name__ == "__main__":
    unittest.main()
