"""On-demand outbound connectivity checks executed locally on a Marzban-node.

Spawns a single short-lived xray-core process with one local HTTP proxy inbound
per requested outbound tag, probes `check_url` through each port concurrently,
and tears the process down immediately afterward. Never touches the node's live
xray-core process or config. Uses only Python stdlib HTTP/SSL modules so the
node image needs no extra dependencies.
"""
import copy
import json
import math
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from random import randint
from urllib.parse import urlsplit

from config import XRAY_ASSETS_PATH, XRAY_EXECUTABLE_PATH
from xray import build_xray_env

DEFAULT_CHECK_URL = "https://cp.cloudflare.com/generate_204"
DEFAULT_TIMEOUT = 5.0
MIN_TIMEOUT = 1.0
MAX_TIMEOUT = 30.0
MAX_TAGS_PER_REQUEST = 64

# Protocols that cannot carry an outbound HTTP probe.
UNPROBEABLE_PROTOCOLS = frozenset({"blackhole", "dns"})

# Bounds simultaneous temporary xray-core startups on a single node.
_spawn_semaphore = threading.Semaphore(4)

_local_port_lock = threading.Lock()
_reserved_local_ports: "set[int]" = set()

_BIND_CONFLICT_RETRIES = 2
_BIND_CONFLICT_PATTERN = re.compile(r"address already in use|failed to listen", re.IGNORECASE)

_FRIENDLY_ERROR_PATTERNS = [
    (r"UNEXPECTED_EOF_WHILE_READING|EOF occurred in violation of protocol",
     "TLS handshake failed: connection closed unexpectedly during handshake"),
    (r"certificate verify failed|CERTIFICATE_VERIFY_FAILED", "TLS certificate verification failed"),
    (r"WRONG_VERSION_NUMBER", "TLS handshake failed: server does not appear to speak TLS"),
    (r"HANDSHAKE_FAILURE|handshake failure", "TLS handshake failed"),
    (r"Connection refused", "Connection refused"),
    (r"Connection reset by peer|ConnectionResetError", "Connection reset by peer"),
    (r"Name or service not known|nodename nor servname|Temporary failure in name resolution",
     "DNS resolution failed"),
    (r"No route to host", "No route to host"),
    (r"Network is unreachable", "Network is unreachable"),
    (r"timed out|TimeoutError", "Request timed out"),
    (r"RemoteDisconnected|Connection aborted|BadStatusLine",
     "Connection closed before receiving a response"),
    (r"Tunnel connection failed", "Proxy tunnel failed (outbound unreachable or rejected connection)"),
]


def _humanize_exception(exc: Exception) -> str:
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, Exception):
        text = f"{exc.reason} ({exc})"
    else:
        text = str(exc)

    for pattern, friendly in _FRIENDLY_ERROR_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return friendly

    if isinstance(exc, ssl.SSLError):
        return "TLS handshake failed"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "Request timed out"

    first_line = text.strip().splitlines()[0] if text.strip() else type(exc).__name__
    return first_line[:200]


def validate_check_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("check_url must be a non-empty URL")
    url = url.strip()
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("check_url must use http:// or https:// with a valid hostname")
    return url


def _is_port_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _reserve_free_local_port() -> int:
    with _local_port_lock:
        start = randint(20000, 60000)
        for offset in range(65536 - 20000):
            port = 20000 + ((start - 20000 + offset) % (65536 - 20000))
            if port in _reserved_local_ports:
                continue
            if not _is_port_free(port):
                continue
            _reserved_local_ports.add(port)
            return port
    raise RuntimeError("No free local port available for outbound check")


def _release_local_ports(ports: "list[int]") -> None:
    with _local_port_lock:
        for port in ports:
            _reserved_local_ports.discard(port)


def _port_accepting_connections(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    try:
        sock.connect(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _wait_for_ports(process: subprocess.Popen, ports: "list[int]", timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    pending = set(ports)
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        ready = {p for p in pending if _port_accepting_connections(p)}
        pending -= ready
        if not pending:
            return True
        time.sleep(0.05)
    return False


def _read_output(output_file) -> str:
    try:
        output_file.seek(0)
        return (output_file.read() or "").strip()
    except (OSError, ValueError):
        return ""


def _summarize_xray_error(raw_output: str) -> str:
    if not raw_output:
        return "xray-core failed to start"
    lines = [line.strip() for line in raw_output.splitlines() if line.strip()]
    for line in reversed(lines):
        if any(token in line.lower() for token in ("failed", "error", "invalid", "unknown", "cannot")):
            return line[:250]
    return lines[-1][:250]


def _terminate_process(process: "subprocess.Popen | None") -> None:
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _build_probe_config(
    outbounds: "list[dict]",
    tag_ports: "list[tuple[str, int]]",
    timeout: float,
    dns: "dict | None" = None,
) -> dict:
    inbounds = []
    rules = []
    inbound_timeout = max(5, int(math.ceil(timeout)) + 5)

    for idx, (tag, port) in enumerate(tag_ports):
        in_tag = f"probe-in-{idx}"
        inbounds.append({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http",
            "settings": {"timeout": inbound_timeout},
        })
        rules.append({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": tag,
        })

    existing_tags = {o.get("tag") for o in outbounds if isinstance(o, dict)}
    direct_tag = "__probe_direct__"
    while direct_tag in existing_tags:
        direct_tag += "_"

    # Keep a freedom outbound at index 0 (Xray's default outbound) so Xray's
    # own internal DNS queries (e.g. targetStrategy: UseIPv4 or resolving an
    # outbound's domain address) go direct instead of routing through the first
    # probed outbound. Probe traffic from probe-in-* still explicitly routes to
    # its target outboundTag via routing.rules.
    probe_outbounds = [
        {"tag": direct_tag, "protocol": "freedom"},
        *copy.deepcopy(outbounds),
    ]

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": probe_outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    }
    if dns is not None:
        cfg["dns"] = copy.deepcopy(dns)
    return cfg


class _ForceProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that never honors NO_PROXY/no_proxy environment exclusions."""

    def proxy_open(self, req, proxy, type):
        orig_type = req.type
        proxy_type, _user, _password, hostport = urllib.request._parse_proxy(proxy)
        if proxy_type is None:
            proxy_type = orig_type
        req.set_proxy(hostport, proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


def _probe_via_http_proxy(tag: str, port: int, check_url: str, timeout: float) -> dict:
    proxy_url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(
        _ForceProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    req = urllib.request.Request(
        check_url,
        headers={"User-Agent": "Marzban-Outbound-Check/1.0"},
        method="GET",
    )

    started = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            latency_ms = round((time.monotonic() - started) * 1000.0, 1)
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        latency_ms = round((time.monotonic() - started) * 1000.0, 1)
    except Exception as exc:
        return {
            "tag": tag,
            "status": "failed",
            "latency_ms": None,
            "http_status": None,
            "message": _humanize_exception(exc),
        }

    if status_code < 400:
        return {
            "tag": tag,
            "status": "ok",
            "latency_ms": latency_ms,
            "http_status": status_code,
            "message": f"HTTP {status_code}",
        }
    return {
        "tag": tag,
        "status": "failed",
        "latency_ms": latency_ms,
        "http_status": status_code,
        "message": f"Unexpected HTTP status {status_code}",
    }


def check_outbounds(
    outbounds: "list[dict]",
    target_tags: "list[str]",
    check_url: str = DEFAULT_CHECK_URL,
    timeout: float = DEFAULT_TIMEOUT,
    dns: "dict | None" = None,
    executable_path: str = None,
    assets_path: str = None,
) -> "list[dict]":
    """Probe each tag in `target_tags` using a temporary xray-core process.

    Returns a list of result dicts aligned to the order of `target_tags`.
    """
    url = validate_check_url(check_url)
    if not isinstance(target_tags, list) or not target_tags:
        raise ValueError("target_tags must be a non-empty list")
    if len(target_tags) > MAX_TAGS_PER_REQUEST:
        raise ValueError(f"At most {MAX_TAGS_PER_REQUEST} outbounds can be checked at once")
    if not isinstance(outbounds, list):
        raise ValueError("outbounds must be a list")

    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT
    if not math.isfinite(timeout):
        timeout = DEFAULT_TIMEOUT
    timeout = max(MIN_TIMEOUT, min(MAX_TIMEOUT, timeout))

    # Deduplicate while preserving requested order.
    deduped_tags = list(dict.fromkeys(str(t) for t in target_tags))
    outbounds_by_tag = {
        o.get("tag"): o for o in outbounds if isinstance(o, dict) and o.get("tag")
    }

    results_by_tag: "dict[str, dict]" = {}
    probeable_tags: "list[str]" = []
    for tag in deduped_tags:
        ob = outbounds_by_tag.get(tag)
        if ob is None:
            results_by_tag[tag] = {
                "tag": tag,
                "status": "error",
                "latency_ms": None,
                "http_status": None,
                "message": f"Outbound '{tag}' not found in config",
            }
            continue
        proto = str(ob.get("protocol") or "").lower()
        if proto in UNPROBEABLE_PROTOCOLS:
            results_by_tag[tag] = {
                "tag": tag,
                "status": "error",
                "latency_ms": None,
                "http_status": None,
                "message": f"Outbound protocol '{proto}' cannot be probed",
            }
            continue
        probeable_tags.append(tag)

    if not probeable_tags:
        return [results_by_tag[t] for t in deduped_tags]

    exe = executable_path or XRAY_EXECUTABLE_PATH
    assets = assets_path or XRAY_ASSETS_PATH
    startup_timeout = min(max(timeout, 5.0), 15.0)

    process = None
    claimed_ports: "list[int]" = []
    output_file = None
    startup_error = None

    try:
        for attempt in range(_BIND_CONFLICT_RETRIES + 1):
            claimed_ports = [_reserve_free_local_port() for _ in probeable_tags]
            tag_ports = list(zip(probeable_tags, claimed_ports))
            probe_config = _build_probe_config(outbounds, tag_ports, timeout, dns=dns)
            output_file = tempfile.TemporaryFile(mode="w+t")

            with _spawn_semaphore:
                try:
                    process = subprocess.Popen(
                        [exe, "run", "-config", "stdin:"],
                        env=build_xray_env(assets, gomemlimit="128MiB"),
                        stdin=subprocess.PIPE,
                        stdout=output_file,
                        stderr=subprocess.STDOUT,
                        universal_newlines=True,
                    )
                    process.stdin.write(json.dumps(probe_config))
                    process.stdin.flush()
                    process.stdin.close()
                except Exception as exc:
                    startup_error = f"Failed to start xray-core: {exc}"
                    break

                ready = _wait_for_ports(process, claimed_ports, startup_timeout)

            if ready:
                startup_error = None
                break

            raw_output = _read_output(output_file)
            _terminate_process(process)
            process = None
            output_file.close()
            output_file = None
            _release_local_ports(claimed_ports)
            claimed_ports = []

            if attempt < _BIND_CONFLICT_RETRIES and _BIND_CONFLICT_PATTERN.search(raw_output):
                continue

            if raw_output:
                startup_error = _summarize_xray_error(raw_output)
            else:
                startup_error = "Temporary xray-core did not open local probe ports in time"
            break

        if startup_error is not None:
            for tag in probeable_tags:
                results_by_tag[tag] = {
                    "tag": tag,
                    "status": "error",
                    "latency_ms": None,
                    "http_status": None,
                    "message": startup_error,
                }
        else:
            workers = min(len(tag_ports), 12)
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="outbound-check") as pool:
                futures = [
                    pool.submit(_probe_via_http_proxy, tag, port, url, timeout)
                    for tag, port in tag_ports
                ]
                for future in futures:
                    res = future.result()
                    results_by_tag[res["tag"]] = res
    finally:
        _terminate_process(process)
        if output_file is not None:
            try:
                output_file.close()
            except OSError:
                pass
        _release_local_ports(claimed_ports)

    return [results_by_tag[t] for t in deduped_tags]
