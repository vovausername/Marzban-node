import asyncio
import json
import math
import time
import zlib
from typing import Union
from uuid import UUID, uuid4

import anyio
from fastapi import (APIRouter, Body, FastAPI, HTTPException, Request,
                     WebSocket, status)
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.websockets import WebSocketDisconnect, WebSocketState

import ip_block
import node_updater
import outbound_check
import routing_sync
import system_stats
import version_check
import xray_hot_reload
import xray_updater
from config import (IP_BLOCK_ENABLED, NODE_REMOTE_UPDATE_ENABLED,
                    XRAY_ASSETS_PATH, XRAY_EXECUTABLE_PATH,
                    XRAY_HOT_RELOAD_ENABLED, XRAY_REMOTE_UPDATE_ENABLED)
from logger import logger
from xray import XRayConfig, XRayCore, wait_until_ready

from contextlib import asynccontextmanager

_shutdown_event: asyncio.Event | None = None


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    global _shutdown_event
    event = asyncio.Event()
    prev = _shutdown_event
    _shutdown_event = event
    try:
        yield
    finally:
        event.set()
        if _shutdown_event is event:
            _shutdown_event = prev


app = FastAPI(lifespan=_lifespan)

# Upper bound for a decompressed request body. A start config for a large
# panel is tens of megabytes; this only stops a tiny compressed body from
# expanding without limit.
_MAX_DECOMPRESSED_BODY = 512 * 1024 * 1024
_GZIP_THREAD_THRESHOLD = 64 * 1024


def _decompress_gzip(compressed: bytes) -> bytes:
    decompressor = zlib.decompressobj(wbits=31)
    body = decompressor.decompress(compressed, _MAX_DECOMPRESSED_BODY)
    if decompressor.unconsumed_tail or not decompressor.eof:
        raise ValueError("gzip body is truncated or too large")
    return body


class GzipRequestMiddleware:
    """Transparently decompress `Content-Encoding: gzip` request bodies.

    A start/restart config carries every user of every inbound, so it is
    megabytes of highly repetitive JSON; the panel compresses it when this
    node advertises the "gzip" feature (see Service.features). Requests
    without that header pass through untouched.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = scope.get("headers") or []
        encoding = next((v for k, v in headers if k == b"content-encoding"), b"")
        if encoding.strip().lower() != b"gzip":
            return await self.app(scope, receive, send)

        chunks = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] != "http.request":
                return  # client went away before the body was complete
            chunks.append(message.get("body", b""))
            more_body = message.get("more_body", False)

        compressed = b"".join(chunks)
        chunks.clear()
        try:
            if len(compressed) > _GZIP_THREAD_THRESHOLD:
                body = await anyio.to_thread.run_sync(_decompress_gzip, compressed)
            else:
                body = _decompress_gzip(compressed)
        except (zlib.error, ValueError) as exc:
            response = JSONResponse(status_code=400, content={"detail": f"Invalid gzip request body: {exc}"})
            return await response(scope, receive, send)
        finally:
            compressed = b""

        scope = dict(scope)
        scope["headers"] = [
            (k, v) for k, v in headers if k not in (b"content-encoding", b"content-length")
        ] + [(b"content-length", str(len(body)).encode())]
        delivered = False

        async def receive_decompressed():
            nonlocal delivered, body
            if not delivered:
                delivered = True
                payload = body
                body = b""
                return {"type": "http.request", "body": payload, "more_body": False}
            return await receive()

        return await self.app(scope, receive_decompressed, send)


app.add_middleware(GzipRequestMiddleware)


@app.exception_handler(RequestValidationError)
def validation_exception_handler(request: Request, exc: RequestValidationError):
    details = {}
    for error in exc.errors():
        details[error["loc"][-1]] = error.get("msg")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=jsonable_encoder({"detail": details}),
    )


class Service(object):
    def __init__(self):
        self.router = APIRouter()

        self.connected = False
        self.client_ip = None
        self.session_id = None
        self.core = XRayCore(
            executable_path=XRAY_EXECUTABLE_PATH,
            assets_path=XRAY_ASSETS_PATH
        )
        self.core_version = self.core.get_version()
        self.config = None
        self._features_cache = None
        self._updating_xray = False
        # Warm the CLI capability probe synchronously at startup so async
        # status routes (/, /ping) never spawn a subprocess on the event loop.
        _ = self.features

        self.router.add_api_route("/", self.base, methods=["POST"])
        self.router.add_api_route("/ping", self.ping, methods=["POST"])
        self.router.add_api_route("/connect", self.connect, methods=["POST"])
        self.router.add_api_route("/disconnect", self.disconnect, methods=["POST"])
        self.router.add_api_route("/start", self.start, methods=["POST"])
        self.router.add_api_route("/stop", self.stop, methods=["POST"])
        self.router.add_api_route("/restart", self.restart, methods=["POST"])
        self.router.add_api_route("/block-ip", self.block_ip, methods=["POST"])
        self.router.add_api_route("/block-ips", self.block_ips, methods=["POST"])
        self.router.add_api_route("/add-inbound", self.add_inbound, methods=["POST"])
        self.router.add_api_route("/add-outbound", self.add_outbound, methods=["POST"])
        self.router.add_api_route("/remove-inbound", self.remove_inbound, methods=["POST"])
        self.router.add_api_route("/remove-outbound", self.remove_outbound, methods=["POST"])
        self.router.add_api_route("/sync-routing", self.sync_routing, methods=["POST"])
        self.router.add_api_route("/sync-users", self.sync_users, methods=["POST"])
        self.router.add_api_route("/update-xray", self.update_xray, methods=["POST"])
        self.router.add_api_route("/check-for-update", self.check_for_update, methods=["POST"])
        self.router.add_api_route("/update-node", self.update_node, methods=["POST"])
        self.router.add_api_route("/update-node-status", self.update_node_status, methods=["POST"])
        self.router.add_api_route("/healthcheck", self.healthcheck, methods=["GET"])
        self.router.add_api_route("/system-stats", self.system_stats, methods=["POST"])
        self.router.add_api_route("/check-outbounds", self.check_outbounds, methods=["POST"])

        self.router.add_websocket_route("/logs", self.logs)

    def match_session_id(self, session_id: UUID):
        if session_id != self.session_id:
            raise HTTPException(
                status_code=403,
                detail="Session ID mismatch."
            )
        return True

    def _refresh_features(self) -> tuple:
        version = getattr(self.core, "version", None)
        probe_fn = xray_hot_reload._cli_supports_user_ops
        cache_key = (version, XRAY_HOT_RELOAD_ENABLED, IP_BLOCK_ENABLED, probe_fn)
        features = [
            "keep-core", "ping-status", "gzip", "xray-repository",
            "json-config", "check-outbounds",
        ]
        try:
            if XRAY_HOT_RELOAD_ENABLED and probe_fn(version):
                features.append("sync-users")
        except Exception:
            pass
        if XRAY_HOT_RELOAD_ENABLED and routing_sync.supported(version):
            features.extend(("sync-routing", "repair-routing-base"))
        if IP_BLOCK_ENABLED:
            features.append("block-ips")
        if XRAY_HOT_RELOAD_ENABLED and IP_BLOCK_ENABLED and routing_sync.supported(version):
            features.append("xray-ip-block")
        result = tuple(features)
        try:
            self._features_cache = (cache_key, result)
        except AttributeError:
            pass
        return result

    @property
    def features(self) -> list:
        """Optional protocol extensions this build understands, so a panel
        can use them only where they exist (a fleet is rarely all on one
        node version). Reported in every status response.

        - "keep-core": /connect accepts keep_core (see connect()).
        - "ping-status": /ping answers with the same status as "/".
        - "gzip": request bodies may be sent with Content-Encoding: gzip.
        - "json-config": /start and /restart accept a JSON object directly
          for `config` in addition to a JSON-encoded string.
        - "sync-users": /sync-users and drift-proof hot reload on /restart
          are usable right now (hot reload on, Xray CLI new enough). Both
          take allow_pending and answer with pending_users.
        """
        cached = getattr(self, "_features_cache", None)
        if getattr(self, "_updating_xray", False) and cached is not None:
            return list(cached[1])

        version = getattr(self.core, "version", None)
        probe_fn = xray_hot_reload._cli_supports_user_ops
        cache_key = (version, XRAY_HOT_RELOAD_ENABLED, IP_BLOCK_ENABLED, probe_fn)
        if cached is not None and cached[0] == cache_key:
            return list(cached[1])

        return list(Service._refresh_features(self))

    def response(self, **kwargs):
        return {
            "connected": self.connected,
            "started": self.core.started,
            "core_version": self.core_version,
            "xray_boot_id": getattr(self.core, "boot_id", None),
            "features": self.features,
            **kwargs
        }

    async def base(self):
        return self.response()

    def connect(self, request: Request, keep_core: bool = Body(False, embed=True)):
        # core_lock: connect() can stop() a still-running core, which must
        # not interleave with another request's start()/stop()/restart()
        # touching the same core.process.
        with xray_hot_reload.core_lock, xray_hot_reload.lifecycle_lock:
            previous_client_ip = self.client_ip
            self.session_id = uuid4()
            self.client_ip = request.client.host

            core_kept = False
            if self.connected:
                # A new session used to always stop the core, so that the
                # new client starts from a config it sent itself. That made
                # every panel restart or session loss drop all user
                # connections on the node. A client that asks for it
                # (keep_core) takes the running core over instead and then
                # brings it to its own config with /restart, which only
                # touches the users that differ. Only possible when that
                # /restart can be applied hot, and only for the same client
                # address: the running config routes the Xray API to the
                # previous client's IP.
                if (keep_core and self.client_ip == previous_client_ip
                        and xray_hot_reload.can_keep_core(self.core)):
                    core_kept = True
                    logger.info(
                        f'New session from {self.client_ip}, running core kept for hot takeover.')
                else:
                    logger.warning(
                        f'New connection from {self.client_ip}, '
                        'Core control access was taken away from previous client.')
                    try:
                        self.core.stop()
                    except RuntimeError:
                        pass

            self.connected = True
            logger.info(f'{self.client_ip} connected, Session ID = "{self.session_id}".')

            return self.response(
                session_id=self.session_id,
                core_kept=core_kept
            )

    def disconnect(self):
        with xray_hot_reload.core_lock, xray_hot_reload.lifecycle_lock:
            if self.connected:
                logger.info(f'{self.client_ip} disconnected, Session ID = "{self.session_id}".')

            self.session_id = None
            self.client_ip = None
            self.connected = False

            try:
                self.core.stop()
            except RuntimeError:
                pass
            self.core.config = None

            return self.response()

    async def ping(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)
        # Same status as "/", so one request tells a health check both that
        # the session is still valid and whether the core is running.
        return self.response()

    def start(self, session_id: UUID = Body(embed=True),
              config: Union[str, dict] = Body(embed=True)):
        self.match_session_id(session_id)

        with xray_hot_reload.core_lock, xray_hot_reload.lifecycle_lock:
            self.match_session_id(session_id)
            try:
                config = XRayConfig(config, self.client_ip)
            except json.decoder.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "config": f'Failed to decode config: {exc}'
                    }
                )

            was_started = self.core.started
            try:
                self.core.start(config)
                ready = wait_until_ready(self.core)
            except Exception as exc:
                logger.error(f"Failed to start core: {exc}")
                if not was_started:
                    try:
                        self.core.stop()
                    except Exception:
                        pass
                raise HTTPException(
                    status_code=503,
                    detail=str(exc)
                )

            if not ready:
                with self.core.get_logs() as logs:
                    last_log = logs[-1] if logs else ''
                try:
                    self.core.stop()
                except Exception:
                    pass
                raise HTTPException(
                    status_code=503,
                    detail=last_log
                )

            self.core.config = config
            return self.response()

    def stop(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)

        with xray_hot_reload.core_lock, xray_hot_reload.lifecycle_lock:
            self.match_session_id(session_id)
            try:
                self.core.stop()
            except RuntimeError:
                pass

            return self.response()

    def restart(self, session_id: UUID = Body(embed=True),
                config: Union[str, dict] = Body(embed=True),
                allow_pending: bool = Body(False, embed=True)):
        self.match_session_id(session_id)

        # core_lock spans the hot-reload attempt, the fallback full
        # restart and the core.config update: overlapping requests
        # must not diff against a core.config another thread is still
        # bringing in sync with the live process.
        with xray_hot_reload.core_lock:
            self.match_session_id(session_id)
            try:
                config = XRayConfig(config, self.client_ip)
            except json.decoder.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "config": f'Failed to decode config: {exc}'
                    }
                )

            # Hot path: identical config -> no-op; only client lists
            # changed -> applied to the live core without dropping user
            # connections (core.config updated inside). Any other
            # difference (or hot-path error) falls through to the full
            # restart below.
            # allow_pending: on inbounds whose users the Xray CLI can't
            # add (e.g. Hysteria), report the users that still need adding
            # as pending_users instead of giving up on the hot path — only
            # for a caller that asked, since it has to push them itself.
            try:
                stats = xray_hot_reload.hot_reload(self.core, config, allow_pending=allow_pending)
            except (ValueError, xray_hot_reload.HotReloadError) as exc:
                logger.warning(f"Hot-reload routing sync failed on /restart: {exc}")
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            if stats is not None:
                return self.response(hot_reloaded=True, **stats)

            with xray_hot_reload.lifecycle_lock:
                try:
                    self.core.restart(config)
                    ready = wait_until_ready(self.core)
                except Exception as exc:
                    logger.error(f"Failed to restart core: {exc}")
                    try:
                        self.core.stop()
                    except Exception:
                        pass
                    raise HTTPException(
                        status_code=503,
                        detail=str(exc)
                    )

                if not ready:
                    with self.core.get_logs() as logs:
                        last_log = logs[-1] if logs else ''
                    try:
                        self.core.stop()
                    except Exception:
                        pass
                    raise HTTPException(
                        status_code=503,
                        detail=last_log
                    )

                self.core.config = config
                return self.response()

    def block_ip(
        self,
        session_id: UUID = Body(embed=True),
        ip: str = Body(embed=True),
        minutes: float = Body(embed=True),
        mode: str = Body("ipset", embed=True),
    ):
        self.match_session_id(session_id)
        if not IP_BLOCK_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="IP blocking is disabled. Set IP_BLOCK_ENABLED=true to allow it.",
            )
        try:
            return ip_block.block_ip_with_mode(self.core, ip, minutes, mode=mode)
        except ip_block.IpBlockError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def block_ips(
        self,
        session_id: UUID = Body(embed=True),
        ips: list[str] = Body(embed=True),
        minutes: float = Body(embed=True),
        mode: str = Body("ipset", embed=True),
    ):
        self.match_session_id(session_id)
        if not IP_BLOCK_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="IP blocking is disabled. Set IP_BLOCK_ENABLED=true to allow it.",
            )
        try:
            return ip_block.block_ips_with_mode(self.core, ips, minutes, mode=mode)
        except ip_block.IpBlockError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def add_inbound(self, session_id: UUID = Body(embed=True), inbound: dict = Body(embed=True)):
        self.match_session_id(session_id)
        if not XRAY_HOT_RELOAD_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it.",
            )
        # core_lock: `xray api adi` talks to the live process over its
        # loopback API, which must not be dialed mid-stop/restart while
        # another request is bringing the process down or back up.
        with xray_hot_reload.core_lock:
            self.match_session_id(session_id)
            if not self.core.started:
                raise HTTPException(status_code=503, detail="Xray has not been started")
            try:
                output = xray_hot_reload.add_inbound(self.core, inbound)
            except xray_hot_reload.HotReloadError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            return self.response(detail=output.strip())

    def sync_routing(self, session_id: UUID = Body(embed=True),
                     desired_hash: str = Body(embed=True), base_hash: str = Body(embed=True),
                     routing: dict = Body(None, embed=True),
                     allow_base_repair: bool = Body(False, embed=True),
                     observed_hash: str = Body(None, embed=True)):
        self.match_session_id(session_id)
        if not XRAY_HOT_RELOAD_ENABLED:
            raise HTTPException(403, "Hot reload is disabled")

        stage = "apply" if routing is not None else "check"
        if routing is None:
            lock_wait_started = time.monotonic()
            with xray_hot_reload.lifecycle_lock:
                lock_wait_ms = (time.monotonic() - lock_wait_started) * 1000
                self.match_session_id(session_id)
                try:
                    result = routing_sync.check(self.core, desired_hash, base_hash,
                                                observed_hash=observed_hash)
                except (ValueError, xray_hot_reload.HotReloadError) as exc:
                    reason = "xray_api_error" if isinstance(exc, xray_hot_reload.HotReloadError) else str(exc)
                    logger.warning(
                        "Routing sync stage=%s outcome=%s lock_wait_ms=%.1f reason=%s",
                        stage, "apply_failed" if isinstance(exc, xray_hot_reload.HotReloadError) else "rejected",
                        lock_wait_ms, reason,
                    )
                    detail = str(exc)
                    if allow_base_repair and isinstance(exc, routing_sync.BaseRoutingMismatch):
                        detail = {
                            "code": "base_routing_mismatch",
                            "current_base_hash": exc.current_base_hash,
                            "expected_base_hash": base_hash,
                            "observed_hash": exc.observed_hash,
                        }
                    raise HTTPException(409, detail) from exc
        else:
            lock_wait_started = time.monotonic()
            with xray_hot_reload.core_lock:
                lock_wait_ms = (time.monotonic() - lock_wait_started) * 1000
                self.match_session_id(session_id)
                try:
                    result = routing_sync.sync(self.core, desired_hash, base_hash, routing,
                                               observed_hash=observed_hash)
                except (ValueError, xray_hot_reload.HotReloadError) as exc:
                    reason = "xray_api_error" if isinstance(exc, xray_hot_reload.HotReloadError) else str(exc)
                    logger.warning(
                        "Routing sync stage=%s outcome=%s lock_wait_ms=%.1f reason=%s",
                        stage, "apply_failed" if isinstance(exc, xray_hot_reload.HotReloadError) else "rejected",
                        lock_wait_ms, reason,
                    )
                    raise HTTPException(409, str(exc)) from exc

        if result["needs_config"]:
            logger.info("Routing sync stage=%s outcome=needs_config lock_wait_ms=%.1f", stage, lock_wait_ms)
        else:
            logger.debug("Routing sync stage=%s outcome=hash_acknowledged lock_wait_ms=%.1f", stage, lock_wait_ms)
        return self.response(**result)

    def add_outbound(self, session_id: UUID = Body(embed=True), outbound: dict = Body(embed=True)):
        self.match_session_id(session_id)
        if not XRAY_HOT_RELOAD_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it.",
            )
        with xray_hot_reload.core_lock:
            self.match_session_id(session_id)
            if not self.core.started:
                raise HTTPException(status_code=503, detail="Xray has not been started")
            try:
                output = xray_hot_reload.add_outbound(self.core, outbound)
            except xray_hot_reload.HotReloadError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            return self.response(detail=output.strip())

    def remove_inbound(self, session_id: UUID = Body(embed=True), tag: str = Body(embed=True)):
        self.match_session_id(session_id)
        if not XRAY_HOT_RELOAD_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it.",
            )
        with xray_hot_reload.core_lock:
            self.match_session_id(session_id)
            if not self.core.started:
                raise HTTPException(status_code=503, detail="Xray has not been started")
            try:
                output = xray_hot_reload.remove_inbound(self.core, tag)
            except xray_hot_reload.HotReloadError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            return self.response(detail=output.strip())

    def remove_outbound(self, session_id: UUID = Body(embed=True), tag: str = Body(embed=True)):
        self.match_session_id(session_id)
        if not XRAY_HOT_RELOAD_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="Xray hot reload is disabled. Set XRAY_HOT_RELOAD_ENABLED=true to allow it.",
            )
        with xray_hot_reload.core_lock:
            self.match_session_id(session_id)
            if not self.core.started:
                raise HTTPException(status_code=503, detail="Xray has not been started")
            try:
                output = xray_hot_reload.remove_outbound(self.core, tag)
            except xray_hot_reload.HotReloadError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            return self.response(detail=output.strip())

    def sync_users(self, session_id: UUID = Body(embed=True), clients: dict = Body(embed=True),
                   allow_pending: bool = Body(False, embed=True)):
        """Bring the running core's users to `clients` ({inbound tag:
        [client, ...]}) without ever restarting it. 501 when user hot-ops
        can't be used on this node (the panel then syncs users its own
        way), 503 when the core isn't running, 500 on a failed apply."""
        self.match_session_id(session_id)
        try:
            stats = xray_hot_reload.sync_users(self.core, clients, allow_pending=allow_pending)
        except xray_hot_reload.HotReloadUnavailable as exc:
            raise HTTPException(status_code=503 if not self.core.started else 501, detail=str(exc))
        except xray_hot_reload.HotReloadError as exc:
            logger.warning(f"User sync failed: {exc}")
            raise HTTPException(status_code=500, detail=str(exc))
        return self.response(**stats)

    def update_xray(self, session_id: UUID = Body(embed=True), version: str = Body(embed=True), repository: str = Body("https://github.com/XTLS/Xray-core", embed=True)):
        self.match_session_id(session_id)
        if not XRAY_REMOTE_UPDATE_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="Remote Xray updates are disabled. Set XRAY_REMOTE_UPDATE_ENABLED=true to allow them.",
            )
        # Download + verify without core_lock: pure network I/O and local
        # checks, independent of the running core. Holding the lock for
        # as long as GitHub takes to respond would block every other
        # core-mutating request (connect/disconnect/start/stop/restart)
        # for the same duration, even though none of them touch anything
        # this step reads or writes.
        try:
            prepared = xray_updater.fetch_and_verify(version, repository)
        except xray_updater.XrayUpdateError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        # core_lock: applying the update stops and restarts self.core
        # internally, same as restart() — it must not interleave with a
        # concurrent connect/disconnect/start/stop/restart touching the
        # same core.process.
        with xray_hot_reload.core_lock, xray_hot_reload.lifecycle_lock:
            try:
                self.match_session_id(session_id)
            except HTTPException:
                prepared.cleanup()
                raise
            self._updating_xray = True
            try:
                result = xray_updater.apply(prepared, self.core)
            except xray_updater.XrayUpdateError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            finally:
                # Refresh features cache on this worker thread (for both
                # success and rollback paths) while _updating_xray is still
                # True so async status endpoints never probe on the event loop.
                self._refresh_features()
                self.core_version = self.core.version
                self._updating_xray = False
            if isinstance(result, dict):
                result = {
                    **result,
                    "core_version": self.core_version,
                    "features": self.features,
                    "xray_boot_id": getattr(self.core, "boot_id", None),
                }
            return result

    def check_for_update(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)
        return version_check.check_for_update()

    def update_node(self, session_id: UUID = Body(embed=True), force: bool = Body(False, embed=True)):
        self.match_session_id(session_id)
        if not NODE_REMOTE_UPDATE_ENABLED:
            raise HTTPException(
                status_code=403,
                detail="Remote node updates are disabled. Set NODE_REMOTE_UPDATE_ENABLED=true to allow them.",
            )
        try:
            return node_updater.request_update(force=force)
        except node_updater.NodeUpdateError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def update_node_status(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)
        return node_updater.get_status()

    async def healthcheck(self):
        # No session_id on purpose: this is for monitoring, and mTLS alone
        # already gates it (uvicorn runs with ssl_cert_reqs=2).
        return {
            "isAlive": True,
            "isXrayOnline": self.core.started,
            "xrayVersion": self.core_version,
            "nodeVersion": version_check.CURRENT_VERSION,
        }

    def system_stats(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)
        return system_stats.get_system_stats()

    def check_outbounds(
        self,
        session_id: UUID = Body(embed=True),
        outbounds: list = Body(embed=True),
        target_tags: list = Body(embed=True),
        check_url: str = Body(outbound_check.DEFAULT_CHECK_URL, embed=True),
        probe_timeout: float = Body(outbound_check.DEFAULT_TIMEOUT, embed=True),
        dns: Union[dict, None] = Body(None, embed=True),
    ):
        self.match_session_id(session_id)
        try:
            results = outbound_check.check_outbounds(
                outbounds=outbounds,
                target_tags=target_tags,
                check_url=check_url,
                timeout=probe_timeout,
                dns=dns,
                executable_path=self.core.executable_path if hasattr(self.core, "executable_path") else None,
                assets_path=self.core.assets_path if hasattr(self.core, "assets_path") else None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"results": results}

    async def logs(self, websocket: WebSocket):
        session_id = websocket.query_params.get('session_id')
        interval = websocket.query_params.get('interval')

        try:
            if not session_id:
                raise ValueError("missing session_id")
            session_id = UUID(session_id)
            if session_id != self.session_id:
                return await websocket.close(reason="Session ID mismatch.", code=4403)

        except (ValueError, TypeError):
            return await websocket.close(reason="session_id should be a valid UUID.", code=4400)

        if interval is not None and interval != '':
            try:
                interval = float(interval)

            except ValueError:
                return await websocket.close(reason="Invalid interval value.", code=4400)

            if not math.isfinite(interval) or interval <= 0 or interval > 10:
                return await websocket.close(reason="Interval must be more than 0 and at most 10 seconds.", code=4400)
        else:
            interval = None

        await websocket.accept()

        shutdown_event = _shutdown_event
        cache: list[str] = []
        cache_bytes = 0
        max_cache_bytes = 256 * 1024
        max_drain_per_tick = 100
        last_sent_ts = 0.0
        client_disconnected = False
        with self.core.get_logs() as logs:
            while session_id == self.session_id and not (shutdown_event is not None and shutdown_event.is_set()):
                if interval and cache and (time.time() - last_sent_ts >= interval or cache_bytes >= max_cache_bytes):
                    payload = "".join(cache)
                    cache.clear()
                    cache_bytes = 0
                    try:
                        await websocket.send_text(payload)
                    except (WebSocketDisconnect, RuntimeError):
                        client_disconnected = True
                        break
                    last_sent_ts = time.time()

                if not logs:
                    try:
                        message = await asyncio.wait_for(websocket.receive(), timeout=0.2)
                        if message.get("type") == "websocket.disconnect":
                            client_disconnected = True
                            break
                        continue
                    except asyncio.TimeoutError:
                        continue
                    except (WebSocketDisconnect, RuntimeError):
                        client_disconnected = True
                        break

                if interval:
                    drained = 0
                    while logs and drained < max_drain_per_tick and cache_bytes < max_cache_bytes:
                        line = f'{logs.popleft()}\n'
                        cache.append(line)
                        cache_bytes += len(line)
                        drained += 1
                    if logs and time.time() - last_sent_ts < interval and cache_bytes < max_cache_bytes:
                        await asyncio.sleep(0)
                    continue

                log = logs.popleft()
                try:
                    await websocket.send_text(log)
                except (WebSocketDisconnect, RuntimeError):
                    client_disconnected = True
                    break

        if not client_disconnected and cache:
            try:
                await websocket.send_text("".join(cache))
            except (WebSocketDisconnect, RuntimeError):
                pass

        if websocket.client_state != WebSocketState.DISCONNECTED and \
                websocket.application_state != WebSocketState.DISCONNECTED:
            try:
                await websocket.close()
            except RuntimeError:
                pass


service = Service()
app.include_router(service.router)
