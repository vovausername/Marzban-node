import atexit
import json
import os
import re
import subprocess
import threading
import time
import weakref
from collections import deque
from contextlib import contextmanager
from typing import Union
from uuid import uuid4

from config import (DEBUG, SSL_CERT_FILE, SSL_KEY_FILE, XRAY_API_HOST,
                    XRAY_API_PORT, XRAY_AUTO_RESTART_ENABLED,
                    XRAY_AUTO_RESTART_MAX_ATTEMPTS,
                    XRAY_AUTO_RESTART_WINDOW_SECONDS, XRAY_GOMEMLIMIT,
                    XRAY_HOT_RELOAD_ENABLED, XRAY_LOCAL_API_PORT,
                    XRAY_START_CONFIRM_SECONDS, XRAY_START_POLL_INTERVAL,
                    INBOUNDS)
from logger import logger
from routing_assets import cleanup_unused_assets, prepare_routing
from routing_sync import supported as supports_routing_sync


_CGROUP_V2_MEM_MAX = "/sys/fs/cgroup/memory.max"
_CGROUP_V1_MEM_LIMIT = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
_PROC_MEMINFO = "/proc/meminfo"
_UNLIMITED_CGROUP_THRESHOLD = 1 << 60
_GOMEMLIMIT_MIN_RESERVE_BYTES = 192 * 1024 * 1024
_GOMEMLIMIT_MIN_LIMIT_BYTES = 64 * 1024 * 1024
_GOMEMLIMIT_RESERVE_RATIO = 0.25


def _read_cgroup_memory_limit_bytes():
    for path in (_CGROUP_V2_MEM_MAX, _CGROUP_V1_MEM_LIMIT):
        try:
            with open(path) as f:
                raw = f.read().strip()
        except OSError:
            continue
        if not raw or raw == "max":
            continue
        try:
            value = int(raw)
        except ValueError:
            continue
        if 0 < value < _UNLIMITED_CGROUP_THRESHOLD:
            return value
    return None


def _read_memtotal_bytes():
    try:
        with open(_PROC_MEMINFO) as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        amount = int(parts[1])
                        if len(parts) >= 3 and parts[2].lower() == "kb":
                            amount *= 1024
                        return amount
    except (OSError, ValueError):
        return None
    return None


def _get_total_memory_bytes():
    limits = [v for v in (_read_cgroup_memory_limit_bytes(), _read_memtotal_bytes()) if v and v > 0]
    if not limits:
        return None
    return min(limits)


def _compute_auto_gomemlimit():
    total = _get_total_memory_bytes()
    if not total:
        return None
    reserve = max(_GOMEMLIMIT_MIN_RESERVE_BYTES, int(total * _GOMEMLIMIT_RESERVE_RATIO))
    limit_bytes = total - reserve
    if limit_bytes < _GOMEMLIMIT_MIN_LIMIT_BYTES:
        return None
    return f"{limit_bytes // (1024 * 1024)}MiB"


def build_xray_env(assets_path: str, base_env: dict = None, gomemlimit: str = None) -> dict:
    """Build the environment passed to the Xray subprocess, inheriting parent
    env vars (GOGC, TZ, etc.), setting XRAY_LOCATION_ASSET, and configuring
    GOMEMLIMIT unless explicitly disabled."""
    env = dict(os.environ if base_env is None else base_env)
    env["XRAY_LOCATION_ASSET"] = assets_path

    setting = (XRAY_GOMEMLIMIT if gomemlimit is None else gomemlimit).strip()
    lower = setting.lower()
    if lower in ("", "off", "none", "false", "0"):
        return env
    if lower == "auto":
        if not env.get("GOMEMLIMIT", "").strip():
            auto_limit = _compute_auto_gomemlimit()
            if auto_limit:
                env["GOMEMLIMIT"] = auto_limit
    else:
        env["GOMEMLIMIT"] = setting
    return env


def get_xray_version(executable_path: str):
    cmd = [executable_path, "version"]
    output = subprocess.check_output(
        cmd, stderr=subprocess.STDOUT, timeout=10).decode('utf-8')
    m = re.match(r'^Xray (\d+\.\d+\.\d+)', output)
    if m:
        return m.groups()[0]


_POPEN_TYPE = subprocess.Popen


def _drain_log_thread(core, timeout: float = 1.0) -> None:
    """Wait briefly for the log-capture thread to drain remaining pipe output
    after the child process has exited (so callers reading get_logs() right
    after a crash or stop don't miss the final lines)."""
    log_thread = getattr(core, "_log_thread", None)
    if (isinstance(log_thread, threading.Thread)
            and log_thread is not threading.current_thread()
            and log_thread.is_alive()):
        log_thread.join(timeout=timeout)


def wait_until_ready(core, timeout: float = None, poll_interval: float = None) -> bool:
    """Confirm a just-started/restarted core actually stayed up for the
    whole confirmation window — not merely that it came up at some point.

    core.start()/restart() only spawn the process and return immediately,
    so this is the only reliable way to notice a config/binary combination
    that starts, then dies moments later — replacing per-caller stdout
    log-scanning, which only ever gated on core.started anyway.

    Watches core.started / process exit for the full `timeout` seconds and
    returns False the instant the process dies — but never returns True
    before the window elapses. Returning early on any positive signal (e.g.
    the first successful response from Xray's own API) would let a
    binary/config that comes up, serves briefly, then crashes a moment
    later slip through as "ready": xray_updater.py's rollback safety net
    specifically depends on this window to catch exactly that case, and
    declaring success early would delete the backup binary before a
    delayed crash had a chance to show up.
    """
    if timeout is None:
        timeout = XRAY_START_CONFIRM_SECONDS
    if poll_interval is None:
        poll_interval = XRAY_START_POLL_INTERVAL

    if not core.started:
        _drain_log_thread(core)
        return False

    started_at = getattr(core, "_started_at", None)
    deadline = (started_at if started_at is not None else time.monotonic()) + timeout

    while True:
        if not core.started:
            _drain_log_thread(core)
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        process = getattr(core, "process", None)
        if isinstance(process, _POPEN_TYPE):
            try:
                process.wait(timeout=remaining)
                _drain_log_thread(core)
                return False
            except subprocess.TimeoutExpired:
                continue
        time.sleep(min(poll_interval, remaining))

    ready = core.started
    if not ready:
        _drain_log_thread(core)
    return ready


class XRayConfig(dict):
    """
    Loads Xray config json
    config must contain an inbound with the API_INBOUND tag name which handles API requests
    """

    def __init__(self, config: Union[str, dict], peer_ip: str):
        if isinstance(config, dict):
            config = dict(config)
            if isinstance(config.get("inbounds"), list):
                config["inbounds"] = list(config["inbounds"])
            if isinstance(config.get("routing"), dict):
                config["routing"] = dict(config["routing"])
                if isinstance(config["routing"].get("rules"), list):
                    config["routing"]["rules"] = list(config["routing"]["rules"])
            if isinstance(config.get("log"), dict):
                config["log"] = dict(config["log"])
        else:
            config = json.loads(config)

        self.api_host = XRAY_API_HOST
        self.api_port = XRAY_API_PORT
        self.ssl_cert = SSL_CERT_FILE
        self.ssl_key = SSL_KEY_FILE
        self.peer_ip = peer_ip

        super().__init__(config)
        self._apply_api()

    def to_json(self, **json_kwargs):
        return json.dumps(self, **json_kwargs)

    def _apply_api(self):
        for inbound in self.get('inbounds', []).copy():
            if inbound.get('protocol') == 'dokodemo-door' and inbound.get('tag') in ('API_INBOUND',
                                                                                     'API_INBOUND_LOCAL'):
                self['inbounds'].remove(inbound)

            elif INBOUNDS and inbound.get('tag') not in INBOUNDS:
                self['inbounds'].remove(inbound)

        for rule in self.get('routing', {}).get("rules", []).copy():
            api_tag = self.get('api', {}).get('tag')
            if api_tag and rule.get('outboundTag') == api_tag:
                self['routing']['rules'].remove(rule)

        self["api"] = {
            "services": [
                "HandlerService",
                "StatsService",
                "LoggerService",
                "RoutingService"
            ],
            "tag": "API"
        }
        self["stats"] = {}
        inbound = {
            "listen": self.api_host,
            "port": self.api_port,
            "protocol": "dokodemo-door",
            "settings": {
                "address": "127.0.0.1"
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {
                    "certificates": [
                        {
                            "certificateFile": self.ssl_cert,
                            "keyFile": self.ssl_key
                        }
                    ]
                }
            },
            "tag": "API_INBOUND"
        }
        try:
            self["inbounds"].insert(0, inbound)
        except KeyError:
            self["inbounds"] = []
            self["inbounds"].insert(0, inbound)

        api_inbound_tags = ["API_INBOUND"]
        if XRAY_HOT_RELOAD_ENABLED:
            # Loopback-only plaintext twin of the API inbound above: the
            # `xray api` CLI used by xray_hot_reload.py can't speak TLS.
            self["inbounds"].insert(1, {
                "listen": "127.0.0.1",
                "port": XRAY_LOCAL_API_PORT,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "127.0.0.1"
                },
                "tag": "API_INBOUND_LOCAL"
            })
            api_inbound_tags.append("API_INBOUND_LOCAL")

        rule = {
            "inboundTag": api_inbound_tags,
            "source": [
                "127.0.0.1",
                self.peer_ip
            ],
            "outboundTag": "API",
            "type": "field"
        }
        try:
            self["routing"]["rules"].insert(0, rule)
        except KeyError:
            self["routing"] = {"rules": []}
            self["routing"]["rules"].insert(0, rule)

        log_cfg = self.get("log")
        if isinstance(log_cfg, dict):
            for k, v in list(log_cfg.items()):
                if k.lower() == "loglevel" and isinstance(v, str) and v.lower() in ("none", "error"):
                    log_cfg[k] = "warning"


class XRayCore:
    _WATCHDOG_BACKOFF_BASE = 1.0
    _WATCHDOG_BACKOFF_MAX = 30.0

    def __init__(self,
                 executable_path: str = "/usr/bin/xray",
                 assets_path: str = "/usr/share/xray"):
        self.executable_path = executable_path
        self.assets_path = assets_path

        self.version = self.get_version()
        self.process = None
        self._config = None
        self._routing_hash_cache = None
        self._started_at = None
        self.boot_id = None
        self._log_thread = None
        self._watchdog_thread = None
        self._watchdog_cancel = threading.Event()
        self._intentional_stop = False
        self._crash_timestamps = deque()
        self.restarting = False

        self._logs_buffer = deque(maxlen=100)
        self._temp_log_buffers = {}
        self._temp_log_buffers_snapshot = ()
        self._log_buffers_lock = threading.Lock()
        self._on_start_funcs = []
        self._on_stop_funcs = []
        self._env = build_xray_env(assets_path)
        if self._env.get("GOMEMLIMIT"):
            logger.info("Xray GOMEMLIMIT=%s", self._env["GOMEMLIMIT"])

        self_ref = weakref.ref(self)
        atexit.register(lambda: (core := self_ref()) is not None and core.started and core.stop())

    @property
    def config(self):
        return getattr(self, "_config", None)

    @config.setter
    def config(self, value):
        self._config = value
        self._routing_hash_cache = None

    def get_version(self):
        return get_xray_version(self.executable_path)

    def __capture_process_logs(self, process=None):
        if process is None:
            process = self.process
        stdout = process.stdout if process is not None else None
        if stdout is None or not hasattr(stdout, "readline"):
            return None
        self._log_process = process

        def capture_and_debug_log():
            try:
                while stdout is not None and self._log_process is process:
                    try:
                        output = stdout.readline()
                    except (OSError, ValueError):
                        break
                    if output:
                        output = output.strip()
                        with self._log_buffers_lock:
                            self._logs_buffer.append(output)
                            buffers = self._temp_log_buffers_snapshot
                        for buf in buffers:
                            buf.append(output)
                        logger.debug(output)

                    elif self._log_process is not process or process.poll() is not None:
                        break
            finally:
                if stdout is not None:
                    try:
                        stdout.close()
                    except (OSError, ValueError):
                        pass

        def capture_only():
            try:
                while stdout is not None and self._log_process is process:
                    try:
                        output = stdout.readline()
                    except (OSError, ValueError):
                        break
                    if output:
                        output = output.strip()
                        with self._log_buffers_lock:
                            self._logs_buffer.append(output)
                            buffers = self._temp_log_buffers_snapshot
                        for buf in buffers:
                            buf.append(output)

                    elif self._log_process is not process or process.poll() is not None:
                        break
            finally:
                if stdout is not None:
                    try:
                        stdout.close()
                    except (OSError, ValueError):
                        pass

        thread = threading.Thread(
            target=capture_and_debug_log if DEBUG else capture_only,
            daemon=True,
        )
        thread.start()
        return thread

    def _cancel_watchdog(self):
        cancel = getattr(self, "_watchdog_cancel", None)
        if cancel is not None:
            cancel.set()

    def _start_watchdog(self, process):
        if not XRAY_AUTO_RESTART_ENABLED or not isinstance(process, _POPEN_TYPE):
            return None

        self._cancel_watchdog()
        cancel_event = threading.Event()
        self._watchdog_cancel = cancel_event

        def watch():
            try:
                returncode = process.wait()
            except OSError:
                return

            if (cancel_event.is_set()
                    or getattr(self, "_intentional_stop", False)
                    or getattr(self, "restarting", False)
                    or self.process is not process):
                return

            if returncode in (-9, 137):
                logger.error(
                    "Xray core exited unexpectedly with code %s (SIGKILL — likely OOM-killed)",
                    returncode,
                )
            else:
                logger.error("Xray core exited unexpectedly with code %s", returncode)

            import xray_hot_reload
            aborted = xray_hot_reload.abort_active_api_calls()
            if aborted:
                logger.warning(
                    "Aborted %d in-flight xray api call(s) after unexpected core exit",
                    aborted,
                )

            if self.config is None:
                return

            expected_process = process
            current_cancel = cancel_event

            while True:
                if current_cancel.is_set() or getattr(self, "_intentional_stop", False):
                    return

                now = time.monotonic()
                timestamps = getattr(self, "_crash_timestamps", None)
                if timestamps is None:
                    timestamps = deque()
                    self._crash_timestamps = timestamps
                cutoff = now - XRAY_AUTO_RESTART_WINDOW_SECONDS
                while timestamps and timestamps[0] < cutoff:
                    timestamps.popleft()

                if len(timestamps) >= XRAY_AUTO_RESTART_MAX_ATTEMPTS:
                    logger.error(
                        "Xray core crashed %d times within %.0fs; pausing auto-restart until panel intervenes",
                        len(timestamps),
                        XRAY_AUTO_RESTART_WINDOW_SECONDS,
                    )
                    return

                timestamps.append(now)
                attempt = len(timestamps)
                delay = min(
                    self._WATCHDOG_BACKOFF_BASE * (2 ** (attempt - 1)),
                    self._WATCHDOG_BACKOFF_MAX,
                )
                logger.warning(
                    "Auto-restarting Xray core in %.1fs (attempt %d/%d)...",
                    delay,
                    attempt,
                    XRAY_AUTO_RESTART_MAX_ATTEMPTS,
                )
                if current_cancel.wait(timeout=delay):
                    logger.info("Xray core auto-restart cancelled during backoff")
                    return

                lock_wait_started = time.monotonic()
                lock_wait_interval = getattr(self, "_WATCHDOG_LOCK_WAIT_LOG_INTERVAL", 2.0)
                logged_lock_wait = False
                while not xray_hot_reload.core_lock.acquire(timeout=lock_wait_interval):
                    if current_cancel.is_set() or getattr(self, "_intentional_stop", False):
                        logger.info("Xray core auto-restart cancelled while waiting for core_lock")
                        return
                    if not logged_lock_wait:
                        logger.warning(
                            "Xray core auto-restart waiting for core_lock to be released..."
                        )
                        logged_lock_wait = True
                    if not self.started:
                        xray_hot_reload.abort_active_api_calls()

                try:
                    if logged_lock_wait:
                        logger.info(
                            "Xray core auto-restart acquired core_lock after %.1fs",
                            time.monotonic() - lock_wait_started,
                        )
                    with xray_hot_reload.lifecycle_lock:
                        skip_reason = None
                        if current_cancel.is_set():
                            skip_reason = "cancelled"
                        elif getattr(self, "_intentional_stop", False):
                            skip_reason = "intentional stop"
                        elif getattr(self, "restarting", False):
                            skip_reason = "restart already in progress"
                        elif self.started:
                            skip_reason = "core already running"
                        elif self.process is not expected_process:
                            skip_reason = "core process replaced"
                        elif self.config is None:
                            skip_reason = "config cleared"
                        if skip_reason is not None:
                            logger.info("Xray core auto-restart skipped: %s", skip_reason)
                            return

                        self.restarting = True
                        ready = False
                        try:
                            _drain_log_thread(self)
                            self.process = None
                            self._started_at = None
                            self.boot_id = None
                            self._start_with_bind_retry(self.config)
                            ready = wait_until_ready(self)
                        except Exception as exc:
                            logger.error("Xray core auto-restart failed: %s", exc)
                        finally:
                            self.restarting = False

                        if ready and self.started:
                            logger.warning("Xray core auto-restarted successfully")
                            return

                        if not ready:
                            logger.error("Xray core auto-restart failed: process did not stay up")

                        # Replacement died during startup/confirmation; its own
                        # watchdog exited while `restarting` was True, so clean up
                        # and keep retrying with our remaining attempt budget.
                        _drain_log_thread(self)
                        self.process = None
                        self._started_at = None
                        self.boot_id = None
                        expected_process = None
                        self._cancel_watchdog()
                        current_cancel = threading.Event()
                        self._watchdog_cancel = current_cancel
                finally:
                    xray_hot_reload.core_lock.release()

        thread = threading.Thread(target=watch, daemon=True)
        thread.start()
        self._watchdog_thread = thread
        return thread

    @contextmanager
    def get_logs(self):
        with self._log_buffers_lock:
            buf = deque(self._logs_buffer, maxlen=100)
            buf_id = id(buf)
            self._temp_log_buffers[buf_id] = buf
            self._temp_log_buffers_snapshot = tuple(self._temp_log_buffers.values())
        try:
            yield buf
        except (EOFError, TimeoutError):
            pass
        finally:
            with self._log_buffers_lock:
                self._temp_log_buffers.pop(buf_id, None)
                self._temp_log_buffers_snapshot = tuple(self._temp_log_buffers.values())
            del buf

    @property
    def started(self):
        if not self.process:
            return False

        if self.process.poll() is None:
            return True

        return False

    def start(self, config: XRayConfig):
        if self.started is True:
            raise RuntimeError("Xray is started already")

        self._intentional_stop = False
        self._cancel_watchdog()

        wire_config = config
        log_cfg = config.get('log')
        if isinstance(log_cfg, dict):
            normalized_log = None
            for k, v in log_cfg.items():
                if k.lower() == 'loglevel' and isinstance(v, str) and v.lower() in ('none', 'error'):
                    if normalized_log is None:
                        normalized_log = dict(log_cfg)
                    normalized_log[k] = 'warning'
            if normalized_log is not None:
                wire_config = {**config, 'log': normalized_log}
        prepared_routing = None
        if XRAY_HOT_RELOAD_ENABLED and supports_routing_sync(self.version) and "routing" in wire_config:
            prepared_routing = prepare_routing(wire_config["routing"], self.assets_path)
            wire_config = {**wire_config, "routing": prepared_routing}
        payload = json.dumps(wire_config)

        cmd = [
            self.executable_path,
            "run",
            '-config',
            'stdin:'
        ]
        process = subprocess.Popen(
            cmd,
            env=self._env,
            stdin=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdout=subprocess.PIPE,
            universal_newlines=True
        )
        # Start draining stdout before writing the config to stdin so Xray
        # cannot deadlock on a full OS pipe buffer while parsing large configs.
        # Keep self.process unset until stdin succeeds so lockless readers
        # never observe core.started == True with missing boot_id/config.
        self._log_thread = self.__capture_process_logs(process)
        try:
            process.stdin.write(payload)
            process.stdin.flush()
            process.stdin.close()
        except Exception:
            self._log_process = None
            if process.stdin is not None:
                try:
                    process.stdin.close()
                except OSError:
                    pass
            try:
                if process.poll() is None:
                    process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
            _drain_log_thread(self)
            log_thread = getattr(self, "_log_thread", None)
            if (log_thread is None or not log_thread.is_alive()) and process.stdout is not None:
                try:
                    process.stdout.close()
                except (OSError, ValueError, RuntimeError):
                    pass
            self.process = None
            raise
        self._started_at = time.monotonic()
        self.boot_id = uuid4().hex
        self.process = process

        if prepared_routing is not None:
            cleanup_unused_assets(self.assets_path, prepared_routing)

        self._start_watchdog(self.process)

        # execute on start functions
        for func in self._on_start_funcs:
            threading.Thread(target=func).start()

    def stop(self):
        self._intentional_stop = True
        self._cancel_watchdog()
        process = self.process
        was_started = self.started
        if not was_started:
            if process is not None:
                _drain_log_thread(self)
                if process.stdout is not None:
                    try:
                        process.stdout.close()
                    except (OSError, ValueError):
                        pass
            self.process = None
            self._log_process = None
            self._started_at = None
            self.boot_id = None
            return

        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        _drain_log_thread(self)
        if process.stdout is not None:
            try:
                process.stdout.close()
            except (OSError, ValueError):
                pass
        self.process = None
        self._log_process = None
        self._started_at = None
        self.boot_id = None
        logger.warning("Xray core stopped")

        # execute on stop functions
        for func in self._on_stop_funcs:
            threading.Thread(target=func).start()

    def restart(self, config: XRayConfig):
        if self.restarting is True:
            return

        self.restarting = True
        try:
            logger.warning("Restarting Xray core...")
            timestamps = getattr(self, "_crash_timestamps", None)
            if timestamps is not None:
                timestamps.clear()
            self.stop()
            self._start_with_bind_retry(config)
        finally:
            self.restarting = False

    # Delays (seconds) between successive bind-conflict retries in
    # _start_with_bind_retry — 3 attempts total (2 retries).
    _BIND_RETRY_DELAYS = (0.5, 1.0)
    _BIND_RETRY_PROBE_SECONDS = 0.5
    _BIND_RETRY_PROBE_INTERVAL = 0.05

    def _start_with_bind_retry(self, config: XRayConfig) -> None:
        """start(), retrying a couple of times if the freshly-spawned
        process dies almost immediately with "address already in use".

        The OS can take a brief moment to fully release a listening socket
        right after the previous Xray process exits (observed in practice
        on XHTTP/H2 inbounds) — a restart landing in that narrow window
        would otherwise fail outright even though the very same port binds
        cleanly a moment later. Only retries a fast, bind-conflict-shaped
        failure caught within a short probe window; anything else (a
        different startup error, or a process that's still running past
        the probe window) is left exactly as before for the caller's own
        wait_until_ready()/get_logs() to report.
        """
        delays = (0.0, *self._BIND_RETRY_DELAYS)
        for attempt, delay in enumerate(delays, start=1):
            if delay:
                time.sleep(delay)

            self.start(config)

            if wait_until_ready(self, timeout=self._BIND_RETRY_PROBE_SECONDS,
                                 poll_interval=self._BIND_RETRY_PROBE_INTERVAL):
                return  # survived the probe window — hand off to the caller as usual

            # The process has already exited (wait_until_ready only returns
            # False once core.started is False), but the background
            # capture thread reads its stdout asynchronously and may not
            # have drained the final "Failed to start: ..." line yet.
            # Join it — its own loop naturally stops at EOF once the dead
            # process's stdout is fully drained, which is prompt since the
            # process has already exited — before reading logs, and only
            # clear self.process afterward. Reading logs first and/or
            # clearing self.process before the thread catches up races the
            # thread's `while self.process:` check and can make it exit
            # having missed the very line we need to classify the failure.
            log_thread = self._log_thread
            if log_thread is not None:
                log_thread.join(timeout=2.0)

            with self.get_logs() as logs:
                last_log = logs[-1] if logs else ''
            self.process = None
            self._started_at = None
            self.boot_id = None

            if attempt == len(delays) or "address already in use" not in last_log.lower():
                return  # give up, or not our failure mode — caller reports it as before

            logger.warning(
                f"Xray failed to bind (attempt {attempt}/{len(delays)}), retrying: {last_log}"
            )

    def on_start(self, func: callable):
        self._on_start_funcs.append(func)
        return func

    def on_stop(self, func: callable):
        self._on_stop_funcs.append(func)
        return func
