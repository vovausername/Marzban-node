"""Encode literal routing lists as Xray GeoSiteList and GeoIPList assets."""

import hashlib
import ipaddress
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from logger import logger


_CODE = b"MARZBAN"
_ASSET_PREFIX = "marzban-routing-"
_ASSET_SUFFIX = ".dat"
_DOMAIN_TYPES = {"keyword": 0, "domain": 2, "full": 3}
_ROUTING_ASSET_FIELDS = ("domain", "domains", "ip", "source", "sourceIP", "localIP")


def _varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def _bytes_field(number, value):
    return _varint((number << 3) | 2) + _varint(len(value)) + value


def _int_field(number, value):
    return _varint(number << 3) + _varint(value)


def _site_asset(values):
    entries = []
    for value in values:
        prefix, separator, pattern = value.partition(":")
        if not separator:
            prefix, pattern = "keyword", value
        if prefix not in _DOMAIN_TYPES or not pattern:
            return None
        # Unlike inline rules, invalid regexes in geosite entries are skipped
        # by Xray. Leave regex and other special syntax in the original list.
        entries.append(_bytes_field(2, _int_field(1, _DOMAIN_TYPES[prefix])
                                    + _bytes_field(2, pattern.encode("utf-8"))))
    return _bytes_field(1, _bytes_field(1, _CODE) + b"".join(entries))


def _ip_asset(values):
    entries = []
    for value in values:
        # Leave negation, existing assets, IPv6 scopes, and nonstandard
        # prefixes to Xray's own parser.
        if any(marker in value for marker in ("!", "%")):
            return None
        address, separator, prefix = value.partition("/")
        if separator and (not prefix.isascii() or not prefix.isdecimal()):
            return None
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if net.version == 6 and ipaddress.IPv6Address(address).ipv4_mapped is not None:
            return None
        entries.append(_bytes_field(2, _bytes_field(1, net.network_address.packed)
                                    + _int_field(2, net.prefixlen)))
    return _bytes_field(1, _bytes_field(1, _CODE) + b"".join(entries))


from collections import OrderedDict
import stat
import threading

_VERIFIED_ASSETS_MAX = 256
_verified_assets: OrderedDict[str, tuple[int, int, int, int]] = OrderedDict()
_verified_assets_lock = threading.Lock()


def _asset_stat_sig(st) -> tuple[int, int, int, int]:
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _remember_verified_asset(cache_key: str, sig: tuple[int, int, int, int]) -> None:
    with _verified_assets_lock:
        _verified_assets[cache_key] = sig
        _verified_assets.move_to_end(cache_key)
        while len(_verified_assets) > _VERIFIED_ASSETS_MAX:
            _verified_assets.popitem(last=False)


def _publish_asset(directory, kind, content):
    filename = f"{_ASSET_PREFIX}{kind}-{hashlib.sha256(content).hexdigest()}{_ASSET_SUFFIX}"
    path = directory / filename
    cache_key = str(path)
    reference = f"ext:{filename}:{_CODE.decode()}"
    try:
        st = path.stat()
        if stat.S_ISREG(st.st_mode) and st.st_size == len(content):
            sig = _asset_stat_sig(st)
            with _verified_assets_lock:
                cached_sig = _verified_assets.get(cache_key)
                if cached_sig == sig:
                    _verified_assets.move_to_end(cache_key)
                    return reference
            with path.open("rb") as existing:
                if existing.read(len(content) + 1) == content:
                    _remember_verified_asset(cache_key, sig)
                    return reference
    except FileNotFoundError:
        pass

    with NamedTemporaryFile(dir=directory, delete=False) as temporary:
        temp_path = Path(temporary.name)
        try:
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary.close()
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)
    try:
        _remember_verified_asset(cache_key, _asset_stat_sig(path.stat()))
    except OSError:
        pass
    return reference


def _referenced_asset_names(routing):
    names = set()
    if not isinstance(routing, dict):
        return names
    prefix = f"ext:{_ASSET_PREFIX}"
    for rule in routing.get("rules", []):
        if not isinstance(rule, dict):
            continue
        for field in _ROUTING_ASSET_FIELDS:
            values = rule.get(field)
            if not isinstance(values, list):
                continue
            for value in values:
                if isinstance(value, str) and value.startswith(prefix):
                    parts = value.split(":", 2)
                    if len(parts) >= 2 and parts[1].endswith(_ASSET_SUFFIX):
                        names.add(parts[1])
    return names


def cleanup_unused_assets(assets_path, active_routing=None, *, keep_recent: int = 2) -> int:
    """Remove stale generated marzban-routing-*.dat files not referenced by
    `active_routing`, keeping at most `keep_recent` newest inactive files as a
    short-term buffer. Best-effort: never raises on filesystem errors."""
    if not assets_path:
        return 0
    directory = Path(assets_path)
    active = _referenced_asset_names(active_routing)
    candidates = []
    try:
        for entry in directory.iterdir():
            name = entry.name
            if not (name.startswith(_ASSET_PREFIX) and name.endswith(_ASSET_SUFFIX)):
                continue
            if name in active:
                continue
            try:
                stat_result = entry.stat()
            except OSError:
                continue
            if entry.is_file():
                candidates.append((stat_result.st_mtime_ns, entry))
    except OSError as exc:
        logger.debug("Could not scan routing assets directory for cleanup: %s", exc)
        return 0

    candidates.sort(key=lambda item: item[0], reverse=True)
    removed = 0
    for _, path in candidates[max(0, keep_recent):]:
        try:
            path.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def with_cached_matchers(routing, assets_path):
    """Return a wire-only routing copy without changing rule order or user lists."""
    directory = Path(assets_path)
    rules = []
    for source in routing.get("rules", []):
        rule = dict(source)
        for field, kind, encode in (
            ("domain", "site", _site_asset),
            ("domains", "site", _site_asset),
            ("ip", "ip", _ip_asset),
            ("source", "ip", _ip_asset),
            ("sourceIP", "ip", _ip_asset),
            ("localIP", "ip", _ip_asset),
        ):
            if source.get("outboundTag") == "API" and field not in ("source", "sourceIP"):
                continue
            values = rule.get(field)
            if isinstance(values, list) and values and all(isinstance(value, str) for value in values):
                asset = encode(values)
                if asset is not None:
                    rule[field] = [_publish_asset(directory, kind, asset)]
        rules.append(rule)
    return {**routing, "rules": rules}


def prepare_routing(routing, assets_path):
    """Use inline conditions if the assets directory cannot be used."""
    if not assets_path or not routing.get("rules"):
        return routing
    try:
        return with_cached_matchers(routing, assets_path)
    except (OSError, UnicodeError) as exc:
        logger.warning("Could not generate routing assets (%s); using inline matchers", type(exc).__name__)
        return routing
