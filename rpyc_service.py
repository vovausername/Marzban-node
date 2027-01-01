import threading
import time
from socket import socket
from threading import Thread

import rpyc

import ip_block
import node_updater
import system_stats
import version_check
import xray_hot_reload
import xray_updater
from config import (IP_BLOCK_ENABLED, NODE_REMOTE_UPDATE_ENABLED,
                    XRAY_ASSETS_PATH, XRAY_EXECUTABLE_PATH,
                    XRAY_HOT_RELOAD_ENABLED, XRAY_REMOTE_UPDATE_ENABLED)
from logger import logger
from xray import XRayConfig, XRayCore, get_xray_version, wait_until_ready


class XrayCoreLogsHandler(object):
    _MAX_CACHE_BYTES = 256 * 1024

    def __init__(self, core: XRayCore, callback: callable, interval: float = 0.6, on_exit=None):
        self.core = core
        self.callback = callback
        self.interval = interval
        self._on_exit = on_exit
        self.active = True
        self.thread = Thread(target=self.cast, daemon=True)
        self.thread.start()

    def stop(self):
        self.active = False
        if (
            self.thread is not None
            and self.thread is not threading.current_thread()
            and self.thread.is_alive()
        ):
            self.thread.join(timeout=2.0)

    def cast(self):
        try:
            with self.core.get_logs() as logs:
                cache: list[str] = []
                cache_bytes = 0
                last_sent_ts = 0.0
                while self.active:
                    if cache and (time.time() - last_sent_ts >= self.interval or cache_bytes >= self._MAX_CACHE_BYTES):
                        payload = "".join(cache)
                        cache.clear()
                        cache_bytes = 0
                        try:
                            self.callback(payload)
                        except Exception:
                            self.active = False
                            break
                        last_sent_ts = time.time()

                    if not logs:
                        time.sleep(0.2)
                        continue

                    log = logs.popleft()
                    line = f'{log}\n'
                    cache.append(line)
                    cache_bytes += len(line)
        finally:
            if self._on_exit is not None:
                try:
                    self._on_exit(self)
                except Exception:
                    pass


@rpyc.service
class XrayService(rpyc.Service):
    def __init__(self):
        self.core = None
        self.connection = None
        self._log_handlers: set[XrayCoreLogsHandler] = set()
        self._log_handlers_lock = threading.Lock()

    def _stop_log_handlers(self):
        with self._log_handlers_lock:
            handlers = list(self._log_handlers)
            self._log_handlers.clear()
        for handler in handlers:
            try:
                handler.stop()
            except Exception:
                pass

    def _discard_log_handler(self, handler: XrayCoreLogsHandler):
        with self._log_handlers_lock:
            self._log_handlers.discard(handler)

    def on_connect(self, conn):
        if self.connection:
            try:
                self.connection.ping()
                if self.connection.peer is not None:
                    logger.warning(
                        f'New connection rejected, already connected to {self.connection.peer}')
                return conn.close()
            except (EOFError, TimeoutError, AttributeError):
                if hasattr(self.connection, "peer"):
                    logger.warning(
                        f'Previous connection from {self.connection.peer} has lost')
                self._stop_log_handlers()

        peer, _ = socket.getpeername(conn._channel.stream.sock)
        self.connection = conn
        self.connection.peer = peer
        logger.warning(f'Connected to {self.connection.peer}')

    def on_disconnect(self, conn):
        if conn is self.connection:
            logger.warning(f'Disconnected from {self.connection.peer}')
            self._stop_log_handlers()

            # core_lock: a stop() here must not interleave with a
            # concurrently in-flight start()/stop()/restart() on the same
            # core.process.
            with xray_hot_reload.core_lock:
                if self.core is not None:
                    self.core.stop()

                self.core = None
            self.connection = None

    @rpyc.exposed
    def start(self, config: str):
        with xray_hot_reload.core_lock:
            if self.core is not None:
                self.stop()

            try:
                config = XRayConfig(config, self.connection.peer)
                self.core = XRayCore(executable_path=XRAY_EXECUTABLE_PATH,
                                     assets_path=XRAY_ASSETS_PATH)

                if self.connection and hasattr(self.connection.root, 'on_start'):
                    @self.core.on_start
                    def on_start():
                        try:
                            if self.connection:
                                self.connection.root.on_start()
                        except Exception as exc:
                            logger.debug('Peer on_start exception:', exc)
                else:
                    logger.debug(
                        "Peer doesn't have on_start function on it's service, skipped")

                if self.connection and hasattr(self.connection.root, 'on_stop'):
                    @self.core.on_stop
                    def on_stop():
                        try:
                            if self.connection:
                                self.connection.root.on_stop()
                        except Exception as exc:
                            logger.debug('Peer on_stop exception:', exc)
                else:
                    logger.debug(
                        "Peer doesn't have on_stop function on it's service, skipped")

                self.core.start(config)
                if not wait_until_ready(self.core):
                    raise RuntimeError("Xray failed to start or didn't stay running")
                self.core.config = config
            except Exception as exc:
                logger.error(exc)
                raise exc

    @rpyc.exposed
    def stop(self):
        self._stop_log_handlers()
        with xray_hot_reload.core_lock:
            if self.core:
                try:
                    self.core.stop()
                except RuntimeError:
                    pass
            self.core = None

    @rpyc.exposed
    def restart(self, config: str):
        config = XRayConfig(config, self.connection.peer)

        # core_lock spans the hot-reload attempt, the fallback full
        # restart and the core.config update: overlapping restart requests
        # must not diff against a core.config another thread is still
        # bringing in sync with the live process.
        with xray_hot_reload.core_lock:
            if self.core is None:
                raise ProcessLookupError("Xray has not been started")
            # Hot path: identical config -> no-op; only client lists
            # changed -> applied to the live core without dropping user
            # connections (core.config updated inside). Any other
            # difference (or hot-path error) falls through to the full
            # restart below.
            try:
                if xray_hot_reload.try_hot_reload(self.core, config):
                    return
            except (ValueError, xray_hot_reload.HotReloadError) as exc:
                raise RuntimeError(str(exc)) from exc

            self.core.restart(config)
            if not wait_until_ready(self.core):
                self.core.stop()
                raise RuntimeError("Xray failed to restart or didn't stay running")
            self.core.config = config

    @rpyc.exposed
    def fetch_xray_version(self):
        if self.core is None:
            raise ProcessLookupError("Xray has not been started")

        return self.core.version

    @rpyc.exposed
    def block_ip(self, ip: str, minutes: float) -> dict:
        if not IP_BLOCK_ENABLED:
            raise PermissionError(
                "IP blocking is disabled. Set IP_BLOCK_ENABLED=true to allow it."
            )
        try:
            return ip_block.block_ip(ip, minutes)
        except ip_block.IpBlockError as exc:
            raise ValueError(str(exc))

    @rpyc.exposed
    def add_inbound(self, inbound: dict) -> str:
        if not XRAY_HOT_RELOAD_ENABLED:
            raise PermissionError(
                "Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it."
            )
        with xray_hot_reload.core_lock:
            if self.core is None:
                raise ProcessLookupError("Xray has not been started")
            try:
                return xray_hot_reload.add_inbound(self.core, inbound)
            except xray_hot_reload.HotReloadError as exc:
                raise ValueError(str(exc))

    @rpyc.exposed
    def add_outbound(self, outbound: dict) -> str:
        if not XRAY_HOT_RELOAD_ENABLED:
            raise PermissionError(
                "Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it."
            )
        with xray_hot_reload.core_lock:
            if self.core is None:
                raise ProcessLookupError("Xray has not been started")
            try:
                return xray_hot_reload.add_outbound(self.core, outbound)
            except xray_hot_reload.HotReloadError as exc:
                raise ValueError(str(exc))

    @rpyc.exposed
    def remove_inbound(self, tag: str) -> str:
        if not XRAY_HOT_RELOAD_ENABLED:
            raise PermissionError(
                "Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it."
            )
        with xray_hot_reload.core_lock:
            if self.core is None:
                raise ProcessLookupError("Xray has not been started")
            try:
                return xray_hot_reload.remove_inbound(self.core, tag)
            except xray_hot_reload.HotReloadError as exc:
                raise ValueError(str(exc))

    @rpyc.exposed
    def remove_outbound(self, tag: str) -> str:
        if not XRAY_HOT_RELOAD_ENABLED:
            raise PermissionError(
                "Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it."
            )
        with xray_hot_reload.core_lock:
            if self.core is None:
                raise ProcessLookupError("Xray has not been started")
            try:
                return xray_hot_reload.remove_outbound(self.core, tag)
            except xray_hot_reload.HotReloadError as exc:
                raise ValueError(str(exc))

    @rpyc.exposed
    def update_xray(self, version: str, repository: str = "https://github.com/XTLS/Xray-core") -> dict:
        if not XRAY_REMOTE_UPDATE_ENABLED:
            raise PermissionError(
                "Remote Xray updates are disabled. Set XRAY_REMOTE_UPDATE_ENABLED=true to allow them."
            )
        if self.core is None:
            raise ProcessLookupError("Xray has not been started")

        # Download + verify without core_lock: pure network I/O and local
        # checks, independent of the running core. Holding the lock for
        # as long as GitHub takes to respond would block every other
        # core-mutating request (connect/disconnect/start/stop/restart)
        # for the same duration, even though none of them touch anything
        # this step reads or writes.
        try:
            prepared = xray_updater.fetch_and_verify(version, repository)
        except xray_updater.XrayUpdateError as exc:
            raise ValueError(str(exc))

        # core_lock: applying the update stops and restarts self.core
        # internally, same as restart() — it must not interleave with a
        # concurrent connect/disconnect/start/stop/restart touching the
        # same core.process.
        with xray_hot_reload.core_lock:
            if self.core is None:
                prepared.cleanup()
                raise ProcessLookupError("Xray has not been started")
            try:
                return xray_updater.apply(prepared, self.core)
            except xray_updater.XrayUpdateError as exc:
                raise ValueError(str(exc))

    @rpyc.exposed
    def check_for_update(self) -> dict:
        return version_check.check_for_update()

    @rpyc.exposed
    def update_node(self, force: bool = False) -> dict:
        if not NODE_REMOTE_UPDATE_ENABLED:
            raise PermissionError(
                "Remote node updates are disabled. Set NODE_REMOTE_UPDATE_ENABLED=true to allow them."
            )
        try:
            return node_updater.request_update(force=force)
        except node_updater.NodeUpdateError as exc:
            raise ValueError(str(exc))

    @rpyc.exposed
    def update_node_status(self) -> dict:
        return node_updater.get_status()

    @rpyc.exposed
    def healthcheck(self) -> dict:
        if self.core is not None:
            xray_version = self.core.version
        else:
            try:
                xray_version = get_xray_version(XRAY_EXECUTABLE_PATH)
            except Exception:
                xray_version = None
        return {
            "isAlive": True,
            "isXrayOnline": self.core is not None and self.core.started,
            "xrayVersion": xray_version,
            "nodeVersion": version_check.CURRENT_VERSION,
        }

    @rpyc.exposed
    def get_system_stats(self) -> dict:
        return system_stats.get_system_stats()

    @rpyc.exposed
    def fetch_logs(self, callback: callable) -> XrayCoreLogsHandler:
        if self.core:
            logs = XrayCoreLogsHandler(self.core, callback, on_exit=self._discard_log_handler)
            with self._log_handlers_lock:
                self._log_handlers.add(logs)
            orig_stop = logs.stop

            def _tracked_stop():
                self._discard_log_handler(logs)
                orig_stop()

            logs.stop = _tracked_stop
            logs.exposed_stop = _tracked_stop
            logs.exposed_cast = logs.cast
            return logs
