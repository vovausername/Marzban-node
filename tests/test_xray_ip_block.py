import json
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import ip_block
import xray_hot_reload


@pytest.fixture(autouse=True)
def _clean_xray_blocks():
    with ip_block._xray_blocks_lock:
        ip_block._xray_blocks.clear()
    yield
    with ip_block._xray_blocks_lock:
        ip_block._xray_blocks.clear()


def _fake_core(version="26.12.22", started=True, has_blackhole=True, boot_id="boot-1"):
    outbounds = [{"protocol": "freedom", "tag": "direct"}]
    if has_blackhole:
        outbounds.append({"protocol": "blackhole", "tag": "TORRENT"})
        outbounds.append({"protocol": "blackhole", "tag": "BLOCK"})
    return SimpleNamespace(
        version=version,
        started=started,
        boot_id=boot_id,
        assets_path="/tmp/assets",
        config={
            "outbounds": outbounds,
            "routing": {
                "rules": [
                    {"type": "field", "inboundTag": ["API_INBOUND"], "outboundTag": "API"},
                    {"type": "field", "domain": ["geosite:google"], "outboundTag": "direct"},
                ]
            },
        },
    )


def test_block_ip_xray_requires_xray_26_9_9():
    core = _fake_core(version="25.3.6")
    with pytest.raises(ip_block.IpBlockError, match="26.9.9"):
        ip_block.block_ip_xray(core, "203.0.113.10", 5)


def test_block_ip_xray_requires_blackhole_outbound():
    core = _fake_core(has_blackhole=False)
    with pytest.raises(ip_block.IpBlockError, match="blackhole"):
        ip_block.block_ip_xray(core, "203.0.113.10", 5)


def test_block_ip_xray_adds_rule_refreshes_and_reaps():
    core = _fake_core()
    run_mock = MagicMock(return_value="ok")
    with patch.object(xray_hot_reload, "_run_xray_api", run_mock), \
            patch.object(ip_block, "_ensure_xray_reaper"):
        res = ip_block.block_ip_xray(core, "::ffff:203.0.113.10", 5)
        assert res == {"ip": "203.0.113.10", "minutes": 5, "mode": "xray"}
        assert run_mock.call_count == 1
        args = run_mock.call_args.args[0]
        assert args == ["adrules", "-append", "stdin:"]
        payload = json.loads(run_mock.call_args.kwargs["payload"])
        rules = payload["routing"]["rules"]
        # Only the new IP-block rule is appended (no full routing table reload)
        assert len(rules) == 1
        assert rules[0]["ruleTag"] == "marzban-ipblock-203.0.113.10"
        assert rules[0]["source"] == ["203.0.113.10/32"]
        # Prefers BLOCK over TORRENT even when TORRENT appears first
        assert rules[0]["outboundTag"] == "BLOCK"

        # Second call while active extends TTL without calling adrules again
        ip_block.block_ip_xray(core, "203.0.113.10", 10)
        assert run_mock.call_count == 1

        # Active rules exposed for routing_sync preservation
        active = ip_block.get_active_xray_block_rules(core)
        assert len(active) == 1
        assert active[0]["ruleTag"] == "marzban-ipblock-203.0.113.10"

        # Force expiry and reap
        with ip_block._xray_blocks_lock:
            ip_block._xray_blocks["marzban-ipblock-203.0.113.10"]["expires_at"] = time.monotonic() - 1
        removed = ip_block._reap_expired_xray_blocks(core)
        assert removed == 1
        assert run_mock.call_args.args[0] == ["rmrules", "marzban-ipblock-203.0.113.10"]
        assert ip_block.get_active_xray_block_rules(core) == []


def test_block_ip_with_mode_both_runs_ipset_and_xray():
    core = _fake_core()
    with patch.object(ip_block, "block_ip", return_value={"ip": "203.0.113.10", "minutes": 5}) as m_ipset, \
            patch.object(ip_block, "block_ip_xray", return_value={"ip": "203.0.113.10", "minutes": 5, "mode": "xray"}) as m_xray:
        res = ip_block.block_ip_with_mode(core, "203.0.113.10", 5, mode="both")
        assert res["mode"] == "both"
        m_ipset.assert_called_once_with("203.0.113.10", 5)
        m_xray.assert_called_once_with(core, "203.0.113.10", 5)


def test_reaper_retains_entry_on_transient_rmrules_failure():
    core = _fake_core()
    tag = "marzban-ipblock-203.0.113.10"
    with ip_block._xray_blocks_lock:
        ip_block._xray_blocks[tag] = {
            "expires_at": time.monotonic() - 1,
            "cidr": "203.0.113.10/32",
            "outbound_tag": "blocked",
            "boot_id": "boot-1",
        }
    with patch.object(xray_hot_reload, "_run_xray_api", side_effect=xray_hot_reload.HotReloadError("deadline exceeded")):
        removed = ip_block._reap_expired_xray_blocks(core)
        assert removed == 0
        with ip_block._xray_blocks_lock:
            assert tag in ip_block._xray_blocks


def test_block_ip_xray_requires_hot_reload_enabled(monkeypatch):
    import config as node_config
    monkeypatch.setattr(node_config, "XRAY_HOT_RELOAD_ENABLED", False)
    core = _fake_core()
    with pytest.raises(ip_block.IpBlockError, match="XRAY_HOT_RELOAD_ENABLED"):
        ip_block.block_ip_xray(core, "203.0.113.10", 5)


def test_block_ip_xray_does_not_create_dat_assets(tmp_path):
    core = _fake_core()
    core.assets_path = str(tmp_path)
    run_mock = MagicMock(return_value="ok")
    with patch.object(xray_hot_reload, "_run_xray_api", run_mock), \
            patch.object(ip_block, "_ensure_xray_reaper"):
        ip_block.block_ip_xray(core, "203.0.113.10", 5)
        assert list(tmp_path.glob("marzban-routing-ip-*.dat")) == []
        payload = json.loads(run_mock.call_args.kwargs["payload"])
        assert payload["routing"]["rules"][0]["source"] == ["203.0.113.10/32"]


def test_block_ips_xray_batches_into_single_adrules_call():
    core = _fake_core()
    run_mock = MagicMock(return_value="ok")
    with patch.object(xray_hot_reload, "_run_xray_api", run_mock), \
            patch.object(ip_block, "_ensure_xray_reaper"):
        res = ip_block.block_ips_xray(core, ["203.0.113.10", "203.0.113.11", "203.0.113.10"], 5)
        assert res["ips"] == ["203.0.113.10", "203.0.113.11"]
        assert res["mode"] == "xray"
        assert run_mock.call_count == 1
        assert run_mock.call_args.args[0] == ["adrules", "-append", "stdin:"]
        payload = json.loads(run_mock.call_args.kwargs["payload"])
        tags = [r.get("ruleTag") for r in payload["routing"]["rules"]]
        assert tags == ["marzban-ipblock-203.0.113.10", "marzban-ipblock-203.0.113.11"]
        assert run_mock.call_args.kwargs["timeout"] == ip_block._XRAY_ADRULES_TIMEOUT


def test_block_ips_with_mode_both_calls_ipset_per_ip_and_single_xray_batch():
    core = _fake_core()
    with patch.object(ip_block, "block_ip") as m_ipset, \
            patch.object(ip_block, "block_ips_xray") as m_xray:
        res = ip_block.block_ips_with_mode(core, ["203.0.113.10", "203.0.113.11"], 5, mode="both")
        assert res == {"ips": ["203.0.113.10", "203.0.113.11"], "minutes": 5, "mode": "both"}
        assert m_ipset.call_count == 2
        m_xray.assert_called_once_with(core, ["203.0.113.10", "203.0.113.11"], 5)


def test_reaper_batches_multiple_expired_tags_into_single_rmrules_call():
    core = _fake_core()
    past = time.monotonic() - 1
    with ip_block._xray_blocks_lock:
        ip_block._xray_blocks["marzban-ipblock-203.0.113.10"] = {
            "expires_at": past,
            "cidr": "203.0.113.10/32",
            "outbound_tag": "blocked",
            "boot_id": "boot-1",
        }
        ip_block._xray_blocks["marzban-ipblock-203.0.113.11"] = {
            "expires_at": past,
            "cidr": "203.0.113.11/32",
            "outbound_tag": "blocked",
            "boot_id": "boot-1",
        }
    run_mock = MagicMock(return_value="ok")
    with patch.object(xray_hot_reload, "_run_xray_api", run_mock):
        removed = ip_block._reap_expired_xray_blocks(core)
        assert removed == 2
        assert run_mock.call_count == 1
        args = run_mock.call_args.args[0]
        assert args[0] == "rmrules"
        assert set(args[1:]) == {"marzban-ipblock-203.0.113.10", "marzban-ipblock-203.0.113.11"}
        with ip_block._xray_blocks_lock:
            assert ip_block._xray_blocks == {}


def test_expired_block_dropped_by_full_sync_is_reinstalled():
    core = _fake_core()
    tag = "marzban-ipblock-203.0.113.10"
    past = time.monotonic() - 1
    with ip_block._xray_blocks_lock:
        ip_block._xray_blocks[tag] = {
            "expires_at": past,
            "cidr": "203.0.113.10/32",
            "outbound_tag": "BLOCK",
            "boot_id": "boot-1",
        }
    # Simulate full-table routing_sync dropping expired entries
    cutoff = time.monotonic()
    assert ip_block.get_active_xray_block_rules(core, now=cutoff) == []
    ip_block.drop_expired_xray_blocks(core, cutoff=cutoff)

    run_mock = MagicMock(return_value="ok")
    with patch.object(xray_hot_reload, "_run_xray_api", run_mock), \
            patch.object(ip_block, "_ensure_xray_reaper"):
        ip_block.block_ip_xray(core, "203.0.113.10", 5)
        assert run_mock.call_count == 1
        assert run_mock.call_args.args[0] == ["adrules", "-append", "stdin:"]


def test_block_ips_xray_self_heals_duplicate_ruletag():
    core = _fake_core()
    calls = []

    def _side_effect(args, **kwargs):
        calls.append(args)
        if args[0] == "adrules" and len(calls) == 1:
            raise xray_hot_reload.HotReloadError("app/router: duplicate ruleTag marzban-ipblock-203.0.113.10")
        if args == ["rmrules", "marzban-ipblock-203.0.113.11"]:
            raise xray_hot_reload.HotReloadError("rule not found")
        return "ok"

    with patch.object(xray_hot_reload, "_run_xray_api", side_effect=_side_effect), \
            patch.object(ip_block, "_ensure_xray_reaper"):
        res = ip_block.block_ips_xray(core, ["203.0.113.10", "203.0.113.11"], 5)
        assert res["ips"] == ["203.0.113.10", "203.0.113.11"]
        assert calls[0] == ["adrules", "-append", "stdin:"]
        assert ["rmrules", "marzban-ipblock-203.0.113.10"] in calls
        assert ["rmrules", "marzban-ipblock-203.0.113.11"] in calls
        assert calls[-1] == ["adrules", "-append", "stdin:"]
        with ip_block._xray_blocks_lock:
            assert not ip_block._xray_blocks["marzban-ipblock-203.0.113.10"].get("uncertain")


def test_block_ips_xray_tracks_uncertain_on_deadline_exceeded_and_reaps():
    core = _fake_core()
    with patch.object(
        xray_hot_reload,
        "_run_xray_api",
        side_effect=xray_hot_reload.HotReloadError("rpc error: code = DeadlineExceeded desc = context deadline exceeded"),
    ), patch.object(ip_block, "_ensure_xray_reaper") as m_reaper:
        with pytest.raises(ip_block.IpBlockError, match="DeadlineExceeded"):
            ip_block.block_ip_xray(core, "203.0.113.10", 5)
        m_reaper.assert_called_once_with(core)

    # Tracked as uncertain so reaper will clean it up, but not exported to routing_sync
    assert ip_block.get_active_xray_block_rules(core) == []
    with ip_block._xray_blocks_lock:
        assert ip_block._xray_blocks["marzban-ipblock-203.0.113.10"]["uncertain"] is True

    # A retry before expiry still invokes adrules (does not treat uncertain as confirmed active)
    run_mock = MagicMock(return_value="ok")
    with patch.object(xray_hot_reload, "_run_xray_api", run_mock), \
            patch.object(ip_block, "_ensure_xray_reaper"):
        ip_block.block_ip_xray(core, "203.0.113.10", 5)
        assert run_mock.call_count == 1
        with ip_block._xray_blocks_lock:
            assert not ip_block._xray_blocks["marzban-ipblock-203.0.113.10"].get("uncertain")






