"""OS-level temporary IP blocking via ipset + iptables/ip6tables.

An entry is added to a persistent ipset with a TTL; the kernel evicts it
automatically once the TTL expires, so nothing in this process needs to
track active blocks or clean them up itself — a restart of this service
does not lose or extend a block, since the set and its rule live in the
kernel's netfilter state, not in this process' memory.

Requires the container/host to run with NET_ADMIN (and NET_RAW for the
iptables rule) and have ipset + iptables installed; see Dockerfile /
docker-compose.yml.
"""
import ipaddress
import json
import math
import shutil
import subprocess
import threading
import time

from logger import logger

_IPSET_V4 = "marzban-blocklist4"
_IPSET_V6 = "marzban-blocklist6"
_CMD_TIMEOUT = 10
_XRAY_ADRULES_TIMEOUT = 20
_IPTABLES_LOCK_WAIT = "5"
_XRAY_RULE_PREFIX = "marzban-ipblock-"
_XRAY_CLEANUP_INTERVAL = 5.0
_VALID_MODES = ("ipset", "xray", "both")

_initialized = {"v4": False, "v6": False}
_init_lock = threading.Lock()

# Xray-level temporary IP blocks (live in Xray's in-memory router until removed
# by the background reaper or until Xray restarts).
# Key: rule_tag -> {"expires_at": float (monotonic), "cidr": str, "outbound_tag": str, "boot_id": str | None}
_xray_blocks: dict[str, dict] = {}
_xray_blocks_lock = threading.Lock()
_xray_reaper_started = False
_xray_reaper_core = None


class IpBlockError(Exception):
    pass


def _run(cmd: list) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=_CMD_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise IpBlockError(f"{' '.join(cmd)} timed out after {_CMD_TIMEOUT}s")


def _run_checked(cmd: list) -> None:
    result = _run(cmd)
    if result.returncode != 0:
        raise IpBlockError(f"{' '.join(cmd)} failed: {result.stderr.strip()}")


def _require_tools() -> None:
    for binary in ("ipset", "iptables", "ip6tables"):
        if not shutil.which(binary):
            raise IpBlockError(
                f"'{binary}' is not installed — IP blocking requires it "
                "(the node image/host must provide ipset, iptables and ip6tables)."
            )


def _ensure_ready(is_v6: bool) -> None:
    key = "v6" if is_v6 else "v4"
    with _init_lock:
        if _initialized[key]:
            return

        _require_tools()

        set_name = _IPSET_V6 if is_v6 else _IPSET_V4
        family = "inet6" if is_v6 else "inet"
        iptables_bin = "ip6tables" if is_v6 else "iptables"

        create = _run(["ipset", "create", set_name, "hash:ip", "family", family, "timeout", "0"])
        if create.returncode != 0 and "already exists" not in create.stderr.lower():
            raise IpBlockError(f"ipset create failed: {create.stderr.strip()}")

        check = _run([iptables_bin, "-w", _IPTABLES_LOCK_WAIT, "-C", "INPUT", "-m", "set", "--match-set", set_name, "src", "-j", "DROP"])
        if check.returncode != 0:
            _run_checked([iptables_bin, "-w", _IPTABLES_LOCK_WAIT, "-I", "INPUT", "1", "-m", "set", "--match-set", set_name, "src", "-j", "DROP"])

        _initialized[key] = True


def block_ip(ip: str, minutes: float) -> dict:
    # The REST/RPyC layers accept an unconstrained float, and Python's float()
    # happily parses "NaN"/"Infinity" strings, so a caller can hand us a
    # non-finite value here. round() raises ValueError on NaN and
    # OverflowError on +/-inf instead of returning something block_ip could
    # reject cleanly, so both must be ruled out before doing that arithmetic.
    if not math.isfinite(minutes):
        raise IpBlockError("minutes must be a finite number")

    # Fractional minutes are allowed (e.g. 0.1 = 6s) for callers that want a
    # near-instant block; ipset's --timeout only accepts whole seconds, so
    # round rather than truncate (0.1 * 60 can land on 5.999999999999999
    # due to float representation).
    seconds = round(minutes * 60)
    if seconds <= 0:
        raise IpBlockError("minutes must resolve to a positive number of seconds")

    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        raise IpBlockError(f"{ip!r} is not a valid IP address")

    is_v6 = parsed.version == 6
    key = "v6" if is_v6 else "v4"
    _ensure_ready(is_v6)

    set_name = _IPSET_V6 if is_v6 else _IPSET_V4
    add_cmd = ["ipset", "add", set_name, str(parsed), "timeout", str(seconds), "-exist"]
    # -exist: refresh the timeout instead of erroring if already blocked.
    try:
        _run_checked(add_cmd)
    except IpBlockError as exc:
        msg = str(exc).lower()
        if "does not exist" in msg or "doesn't exist" in msg:
            with _init_lock:
                _initialized[key] = False
            _ensure_ready(is_v6)
            _run_checked(add_cmd)
        else:
            raise

    logger.warning(f"Blocked {parsed} for {seconds}s")
    return {"ip": str(parsed), "minutes": minutes}


def unblock_ip(ip: str) -> dict:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        raise IpBlockError(f"{ip!r} is not a valid IP address")

    set_name = _IPSET_V6 if parsed.version == 6 else _IPSET_V4
    result = _run(["ipset", "del", set_name, str(parsed)])
    stderr = (result.stderr or "").lower()
    if result.returncode != 0 and "not in set" not in stderr and "doesn't exist" not in stderr:
        raise IpBlockError(f"ipset del failed: {result.stderr.strip()}")

    return {"ip": str(parsed)}


def list_blocked_ips() -> list:
    """Best-effort listing of currently-blocked IPs, for diagnostics."""
    entries = []
    for set_name in (_IPSET_V4, _IPSET_V6):
        result = _run(["ipset", "list", set_name])
        if result.returncode != 0:
            continue
        in_members = False
        for line in result.stdout.splitlines():
            if line.strip() == "Members:":
                in_members = True
                continue
            if in_members and line.strip():
                entries.append(line.strip())
    return entries


def _validate_ip_and_seconds(ip: str, minutes: float) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    if not math.isfinite(minutes):
        raise IpBlockError("minutes must be a finite number")
    seconds = round(minutes * 60)
    if seconds <= 0:
        raise IpBlockError("minutes must resolve to a positive number of seconds")
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        raise IpBlockError(f"{ip!r} is not a valid IP address")
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return parsed, seconds


def _find_blackhole_tag(core) -> str:
    config = getattr(core, "config", None) or {}
    fallback = None
    for outbound in config.get("outbounds", []) or []:
        if isinstance(outbound, dict) and outbound.get("protocol") == "blackhole":
            tag = outbound.get("tag")
            if isinstance(tag, str) and tag.strip():
                cleaned = tag.strip()
                if cleaned.lower() in ("block", "blocked"):
                    return cleaned
                if fallback is None:
                    fallback = cleaned
    if fallback is not None:
        return fallback
    raise IpBlockError("No blackhole outbound found in Xray config (required for Xray IP blocking)")


def _xray_rule_dict(rule_tag: str, cidr: str, outbound_tag: str) -> dict:
    return {
        "type": "field",
        "ruleTag": rule_tag,
        "source": [cidr],
        "outboundTag": outbound_tag,
    }


def _reap_expired_xray_blocks(core=None) -> int:
    """Remove expired Xray IP-block rules from the live process."""
    target_core = core if core is not None else _xray_reaper_core
    if target_core is None:
        return 0
    now = time.monotonic()
    current_boot_id = getattr(target_core, "boot_id", None)
    expired_tags: list[str] = []
    with _xray_blocks_lock:
        for tag, info in list(_xray_blocks.items()):
            # If Xray restarted, all in-memory dynamic rules are already gone.
            if current_boot_id is not None and info.get("boot_id") != current_boot_id:
                _xray_blocks.pop(tag, None)
                continue
            if info["expires_at"] <= now:
                expired_tags.append(tag)

    if not expired_tags:
        return 0

    if not getattr(target_core, "started", False):
        with _xray_blocks_lock:
            for tag in expired_tags:
                _xray_blocks.pop(tag, None)
        return len(expired_tags)

    import xray_hot_reload as hot
    assets_path = getattr(target_core, "assets_path", None)
    removed = 0
    with hot.core_lock:
        current_boot_id = getattr(target_core, "boot_id", None)
        now_mono = time.monotonic()
        ready_tags: list[str] = []
        with _xray_blocks_lock:
            for tag in expired_tags:
                info = _xray_blocks.get(tag)
                if info is None:
                    continue
                if current_boot_id is not None and info.get("boot_id") != current_boot_id:
                    _xray_blocks.pop(tag, None)
                    removed += 1
                    continue
                if info["expires_at"] > now_mono:
                    continue
                ready_tags.append(tag)

        if not ready_tags:
            return removed

        if not getattr(target_core, "started", False):
            with _xray_blocks_lock:
                for tag in ready_tags:
                    _xray_blocks.pop(tag, None)
            return removed + len(ready_tags)

        # Remove all expired tags in a single xray api rmrules call when possible.
        batch_ok = False
        need_per_tag_fallback = False
        try:
            hot._run_xray_api(
                ["rmrules", *ready_tags],
                timeout=min(15, max(5, len(ready_tags) * 2)),
                assets_path=assets_path,
            )
            batch_ok = True
        except Exception as exc:
            msg = str(exc).lower()
            if "not running" in msg:
                batch_ok = True
            elif "not found" in msg:
                if len(ready_tags) == 1:
                    batch_ok = True
                else:
                    need_per_tag_fallback = True
            else:
                # Transport/deadline error on an unresponsive Xray API: stop here
                # and release core_lock immediately so restarts are never starved.
                logger.debug("xray ip-block batch cleanup failed (will retry): %s", exc)

        if batch_ok:
            with _xray_blocks_lock:
                for tag in ready_tags:
                    _xray_blocks.pop(tag, None)
            removed += len(ready_tags)

    if need_per_tag_fallback:
        for tag in ready_tags:
            with hot.core_lock:
                current_boot_id = getattr(target_core, "boot_id", None)
                with _xray_blocks_lock:
                    info = _xray_blocks.get(tag)
                    if info is None:
                        continue
                    if current_boot_id is not None and info.get("boot_id") != current_boot_id:
                        _xray_blocks.pop(tag, None)
                        removed += 1
                        continue
                    if info["expires_at"] > time.monotonic():
                        continue

                if not getattr(target_core, "started", False):
                    with _xray_blocks_lock:
                        _xray_blocks.pop(tag, None)
                    removed += 1
                    continue

                should_pop = False
                try:
                    hot._run_xray_api(["rmrules", tag], timeout=5, assets_path=assets_path)
                    should_pop = True
                except Exception as tag_exc:
                    tmsg = str(tag_exc).lower()
                    if "not found" in tmsg or "not running" in tmsg:
                        should_pop = True
                    else:
                        logger.debug("xray ip-block cleanup for %s failed (will retry): %s", tag, tag_exc)
                        break
                if should_pop:
                    with _xray_blocks_lock:
                        _xray_blocks.pop(tag, None)
                    removed += 1
    return removed


def _ensure_xray_reaper(core) -> None:
    global _xray_reaper_started, _xray_reaper_core
    with _xray_blocks_lock:
        _xray_reaper_core = core
        if _xray_reaper_started:
            return
        _xray_reaper_started = True

    def _loop() -> None:
        while True:
            time.sleep(_XRAY_CLEANUP_INTERVAL)
            try:
                _reap_expired_xray_blocks()
            except Exception as exc:
                logger.debug("xray ip-block reaper error: %s", exc)

    threading.Thread(target=_loop, name="xray-ip-block-reaper", daemon=True).start()


def get_active_xray_block_rules(core, *, now: float | None = None) -> list[dict]:
    """Return active Xray IP-block routing rules for the current Xray boot.

    Called by ``routing_sync.sync()`` when replacing the full routing table so
    active temporary IP blocks are preserved without mutating ``core.config``.
    """
    now_mono = time.monotonic() if now is None else now
    current_boot_id = getattr(core, "boot_id", None)
    rules: list[dict] = []
    with _xray_blocks_lock:
        for tag, info in list(_xray_blocks.items()):
            if current_boot_id is not None and info.get("boot_id") != current_boot_id:
                _xray_blocks.pop(tag, None)
                continue
            if info["expires_at"] <= now_mono:
                continue
            if info.get("uncertain"):
                continue
            rules.append(_xray_rule_dict(tag, info["cidr"], info["outbound_tag"]))
    return rules


def drop_expired_xray_blocks(core, *, cutoff: float) -> None:
    """Remove expired tracking entries after a full-table routing sync dropped them from Xray."""
    current_boot_id = getattr(core, "boot_id", None)
    with _xray_blocks_lock:
        for tag, info in list(_xray_blocks.items()):
            if (current_boot_id is not None and info.get("boot_id") != current_boot_id) or info["expires_at"] <= cutoff:
                _xray_blocks.pop(tag, None)


def block_ips_xray(core, ips: list[str], minutes: float) -> dict:
    """Temporarily block a batch of IPs inside Xray's live router via ``adrules -append``.

    Uses ``-append`` so Xray only compiles the tiny ``source`` IP rules (~10 ms)
    instead of replacing the entire routing table and re-parsing ``geosite.dat``
    / ``geoip.dat`` on every block, without mutating ``core.config``.
    """
    if not ips:
        raise IpBlockError("ips list must not be empty")

    validated: list[tuple[str, str, str]] = []  # (norm_ip, cidr, rule_tag)
    seen_ips: set[str] = set()
    seconds = 0
    for raw_ip in ips:
        parsed, seconds = _validate_ip_and_seconds(raw_ip, minutes)
        norm_ip = str(parsed)
        if norm_ip in seen_ips:
            continue
        seen_ips.add(norm_ip)
        cidr = f"{norm_ip}/128" if parsed.version == 6 else f"{norm_ip}/32"
        rule_tag = f"{_XRAY_RULE_PREFIX}{norm_ip}"
        validated.append((norm_ip, cidr, rule_tag))

    import config as node_config
    import routing_sync
    import xray_hot_reload as hot

    if not getattr(node_config, "XRAY_HOT_RELOAD_ENABLED", False):
        raise IpBlockError("Xray IP blocking requires XRAY_HOT_RELOAD_ENABLED=true")

    version = getattr(core, "version", None)
    if not routing_sync.supported(version):
        raise IpBlockError("Xray IP blocking requires Xray >= 26.9.9")

    expires_at = time.monotonic() + seconds

    with hot.core_lock:
        if not getattr(core, "started", False):
            raise IpBlockError("Xray is not running")
        blackhole_tag = _find_blackhole_tag(core)
        boot_id = getattr(core, "boot_id", None)

        new_entries: list[tuple[str, str, str]] = []
        with _xray_blocks_lock:
            for norm_ip, cidr, rule_tag in validated:
                existing = _xray_blocks.get(rule_tag)
                # While we hold core_lock, any confirmed entry for the current boot_id is
                # still present in Xray's live router (reaper also takes core_lock
                # and rechecks expires_at before calling rmrules), so extending
                # expires_at avoids appending a duplicate ruleTag.
                if (
                    existing is not None
                    and existing.get("boot_id") == boot_id
                    and not existing.get("uncertain")
                ):
                    existing["expires_at"] = max(existing["expires_at"], expires_at)
                else:
                    new_entries.append((norm_ip, cidr, rule_tag))

        if new_entries:
            new_rules = [
                _xray_rule_dict(rule_tag, cidr, blackhole_tag)
                for _, cidr, rule_tag in new_entries
            ]
            assets_path = getattr(core, "assets_path", None)
            payload = json.dumps({"routing": {"rules": new_rules}})

            def _record_entries(*, uncertain: bool = False) -> None:
                with _xray_blocks_lock:
                    for _, cidr, rule_tag in new_entries:
                        entry = {
                            "expires_at": expires_at,
                            "cidr": cidr,
                            "outbound_tag": blackhole_tag,
                            "boot_id": boot_id,
                        }
                        if uncertain:
                            entry["uncertain"] = True
                        _xray_blocks[rule_tag] = entry

            def _is_ambiguous_timeout(err: Exception) -> bool:
                emsg = str(err).lower()
                return (
                    "deadlineexceeded" in emsg
                    or "deadline exceeded" in emsg
                    or "timed out" in emsg
                    or "rst_stream" in emsg
                    or "cancel" in emsg
                )

            try:
                hot._run_xray_api(
                    ["adrules", "-append", "stdin:"],
                    payload=payload,
                    timeout=_XRAY_ADRULES_TIMEOUT,
                    assets_path=assets_path,
                )
            except hot.HotReloadError as exc:
                msg = str(exc).lower()
                if "duplicate ruletag" in msg:
                    # Self-heal orphaned marzban-ipblock-* rules (e.g. left behind
                    # after a prior DeadlineExceeded): remove any colliding tags
                    # and retry the append once.
                    for _, _, tag in new_entries:
                        try:
                            hot._run_xray_api(["rmrules", tag], timeout=5, assets_path=assets_path)
                        except Exception as rm_exc:
                            if "not found" not in str(rm_exc).lower():
                                logger.debug("xray ip-block duplicate cleanup for %s failed: %s", tag, rm_exc)
                                _record_entries(uncertain=True)
                                _ensure_xray_reaper(core)
                                raise IpBlockError(f"Xray adrules duplicate cleanup failed: {rm_exc}") from rm_exc
                    try:
                        hot._run_xray_api(
                            ["adrules", "-append", "stdin:"],
                            payload=payload,
                            timeout=_XRAY_ADRULES_TIMEOUT,
                            assets_path=assets_path,
                        )
                    except hot.HotReloadError as retry_exc:
                        if _is_ambiguous_timeout(retry_exc):
                            _record_entries(uncertain=True)
                            _ensure_xray_reaper(core)
                        raise IpBlockError(f"Xray adrules failed: {retry_exc}") from retry_exc
                else:
                    if _is_ambiguous_timeout(exc):
                        # Xray may still finish applying the rule right after client
                        # cancellation; track as uncertain so the reaper removes any
                        # orphaned rule once the TTL expires.
                        _record_entries(uncertain=True)
                        _ensure_xray_reaper(core)
                    raise IpBlockError(f"Xray adrules failed: {exc}") from exc

            _record_entries(uncertain=False)

    _ensure_xray_reaper(core)
    normalized_ips = [norm_ip for norm_ip, _, _ in validated]
    if len(normalized_ips) == 1:
        logger.warning(f"Blocked {normalized_ips[0]} in Xray router for {seconds}s")
    else:
        logger.warning(
            f"Blocked {len(normalized_ips)} IPs in Xray router for {seconds}s: {', '.join(normalized_ips)}"
        )
    return {"ips": normalized_ips, "minutes": minutes, "mode": "xray"}


def block_ip_xray(core, ip: str, minutes: float) -> dict:
    """Temporarily block a single IP inside Xray's live router."""
    res = block_ips_xray(core, [ip], minutes)
    return {"ip": res["ips"][0], "minutes": minutes, "mode": "xray"}


def block_ip_with_mode(core, ip: str, minutes: float, mode: str = "ipset") -> dict:
    """Block an IP using ``ipset``, ``xray`` (router), or ``both``."""
    normalized_mode = (mode or "ipset").strip().lower()
    if normalized_mode not in _VALID_MODES:
        raise IpBlockError(f"Unsupported IP block mode {mode!r}; expected one of {', '.join(_VALID_MODES)}")
    if normalized_mode == "ipset":
        return block_ip(ip, minutes)
    if normalized_mode == "xray":
        return block_ip_xray(core, ip, minutes)
    # both: apply ipset + xray router rule
    res_ipset = block_ip(ip, minutes)
    block_ip_xray(core, ip, minutes)
    return {**res_ipset, "mode": "both"}


def block_ips_with_mode(core, ips: list[str], minutes: float, mode: str = "ipset") -> dict:
    """Block a batch of IPs using ``ipset``, ``xray`` (router), or ``both``."""
    normalized_mode = (mode or "ipset").strip().lower()
    if normalized_mode not in _VALID_MODES:
        raise IpBlockError(f"Unsupported IP block mode {mode!r}; expected one of {', '.join(_VALID_MODES)}")
    if not ips:
        raise IpBlockError("ips list must not be empty")

    # Validate & deduplicate all IPs upfront before applying partial side effects.
    deduped: list[str] = []
    seen: set[str] = set()
    for raw_ip in ips:
        parsed, _ = _validate_ip_and_seconds(raw_ip, minutes)
        norm_ip = str(parsed)
        if norm_ip not in seen:
            seen.add(norm_ip)
            deduped.append(norm_ip)

    if normalized_mode == "ipset":
        for norm_ip in deduped:
            block_ip(norm_ip, minutes)
        return {"ips": deduped, "minutes": minutes, "mode": "ipset"}
    if normalized_mode == "xray":
        return block_ips_xray(core, deduped, minutes)
    # both: apply ipset for each IP, then a single Xray router reload for all IPs
    for norm_ip in deduped:
        block_ip(norm_ip, minutes)
    block_ips_xray(core, deduped, minutes)
    return {"ips": deduped, "minutes": minutes, "mode": "both"}

