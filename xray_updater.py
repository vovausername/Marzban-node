"""Download and install a specific Xray-core release, verifying its
official checksum, then hot-restart the running core with the last
config that was applied on this connection.

No new dependency: uses urllib from the standard library instead of
requests, consistent with the rest of this minimal-footprint project.
"""
import re
import json
import urllib.parse
import hashlib
import os
import platform
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import xray_source

from config import XRAY_EXECUTABLE_PATH, XRAY_EXECUTABLE_SEEDED_MARKER
from logger import logger
from xray import wait_until_ready

_ARCH_MAP = {
    "x86_64": "64",
    "amd64": "64",
    "aarch64": "arm64-v8a",
    "arm64": "arm64-v8a",
    "armv7l": "arm32-v7a",
    "armv6l": "arm32-v6",
    "i386": "32",
    "i686": "32",
}


class XrayUpdateError(Exception):
    pass


def _xray_asset_name() -> str:
    machine = platform.machine().lower()
    arch = _ARCH_MAP.get(machine)
    if not arch:
        raise XrayUpdateError(f"Unsupported architecture for remote update: {machine}")
    return f"Xray-linux-{arch}.zip"


def _validate_version(version: str) -> str:
    version = (version or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", version):
        raise XrayUpdateError(f"Invalid release tag: {version!r}")
    return version


class ReleaseNotFound(XrayUpdateError):
    pass


def _release(repository: str, tag: str) -> dict:
    api = repository.replace("https://github.com/", "https://api.github.com/repos/", 1)
    try:
        raw = _fetch(f"{api}/releases/tags/{urllib.parse.quote(tag, safe='')}")
    except ReleaseNotFound:
        # Retain manual numeric-version input for official releases.
        if re.fullmatch(r"\d+(?:\.\d+)+", tag):
            raw = _fetch(f"{api}/releases/tags/v{tag}")
        else:
            raise
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise XrayUpdateError(f"Invalid release metadata from GitHub API: {exc}") from exc
    if not isinstance(data, dict):
        raise XrayUpdateError("Invalid release metadata from GitHub API: expected JSON object")
    return data


def _release_asset(release: dict) -> tuple[str, bool, str]:
    names = {asset["name"] for asset in release.get("assets", []) if isinstance(asset, dict) and "name" in asset}
    archive = _xray_asset_name()
    if archive in names and archive + ".dgst" in names:
        return archive, True, archive + ".dgst"
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    binary = f"xray-linux-{arch}"
    if arch and binary in names and "sha256sums.txt" in names:
        return binary, False, "sha256sums.txt"
    raise XrayUpdateError("Release has no supported binary and checksum for this architecture")


_FETCH_TIMEOUT = 120
_FETCH_ATTEMPTS = 3


def _fetch(url: str) -> bytes:
    last_error = ""
    for attempt in range(1, _FETCH_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=_FETCH_TIMEOUT) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise ReleaseNotFound(f"Not found: {url} (does this Xray version/asset exist?)")
            if exc.code < 500:
                raise XrayUpdateError(f"Failed to fetch {url}: HTTP {exc.code}")
            last_error = f"HTTP {exc.code}"
        except urllib.error.URLError as exc:
            last_error = str(exc.reason)
        except OSError as exc:
            # TimeoutError / ConnectionResetError raised while reading the body
            last_error = f"{type(exc).__name__}: {exc}"

        if attempt < _FETCH_ATTEMPTS:
            logger.warning(f"Fetch {url} failed ({last_error}), retry {attempt}/{_FETCH_ATTEMPTS - 1}")
            time.sleep(2 * attempt)
    raise XrayUpdateError(f"Failed to fetch {url} after {_FETCH_ATTEMPTS} attempts: {last_error}")


def _verify_checksum(asset_bytes: bytes, dgst_text: str, asset_name: str) -> None:
    # Xray-core publishes "<name>.dgst" files with one hash per line, e.g.
    # "SHA2-256= <hex>". Accept SHA256/SHA2-256 spellings, case-insensitive.
    expected = None
    for line in dgst_text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == asset_name and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            expected = parts[0].lower()
            break
        key, _, value = line.partition("=")
        if key.strip().upper().replace("-", "") in ("SHA256", "SHA2256"):
            expected = value.strip().lower()
            break
    if not expected:
        raise XrayUpdateError("Could not find a SHA256 entry in the release .dgst file")

    actual = hashlib.sha256(asset_bytes).hexdigest()
    if actual != expected:
        raise XrayUpdateError(
            f"Checksum mismatch for {asset_name}: expected {expected}, got {actual}"
        )


class PreparedUpdate:
    """A downloaded, checksum-verified, sanity-checked Xray binary staged
    in a temp directory, ready for apply() to swap in. Holding one keeps
    its temp directory alive; if it's never passed to apply() (e.g. the
    caller decides not to proceed after fetch_and_verify() succeeds),
    call .cleanup() explicitly to remove the temp directory."""

    def __init__(self, version: str, tmp_dir: tempfile.TemporaryDirectory, binary_path: str, repository: str | None = None, tag: str | None = None):
        self.repository = repository
        self.tag = tag
        self.version = version
        self._tmp_dir = tmp_dir
        self.binary_path = binary_path

    def cleanup(self) -> None:
        self._tmp_dir.cleanup()


def fetch_and_verify(version: str, repository: str = "https://github.com/XTLS/Xray-core") -> PreparedUpdate:
    """Download Xray `version`, verify its checksum, and confirm the
    extracted binary actually runs — entirely independent of any running
    core. Deliberately separate from apply(): this step is pure network
    I/O plus local verification, so it must run WITHOUT the caller's
    core_lock — holding that lock for as long as GitHub takes to respond
    would block every other core-mutating request (connect, disconnect,
    start, stop, restart) for the same duration, even though none of them
    touch anything this step reads or writes.

    Raises XrayUpdateError on any failure. Returns a PreparedUpdate to
    pass to apply().
    """
    version = _validate_version(version)
    repository = repository.strip().rstrip("/")
    if repository.endswith(".git"):
        repository = repository[:-4]
    if not re.fullmatch(r"https://github\.com/[A-Za-z0-9][A-Za-z0-9_-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*", repository):
        raise XrayUpdateError("Expected a GitHub repository URL: https://github.com/owner/repo")
    release = _release(repository, version)
    raw_tag = release.get("tag_name")
    if not isinstance(raw_tag, str):
        raise XrayUpdateError("Release metadata is missing tag_name")
    tag = _validate_version(raw_tag)
    asset_name, is_archive, checksum_name = _release_asset(release)
    base_url = f"{repository}/releases/download/{urllib.parse.quote(tag, safe='')}"

    logger.info(f"Downloading Xray {version} ({asset_name})...")
    asset_bytes = _fetch(f"{base_url}/{asset_name}")
    try:
        dgst_text = _fetch(f"{base_url}/{checksum_name}").decode()
    except UnicodeDecodeError as exc:
        raise XrayUpdateError(f"Checksum file {checksum_name} is not valid UTF-8: {exc}") from exc
    _verify_checksum(asset_bytes, dgst_text, asset_name)

    # Stage the download in the SAME directory (and therefore filesystem)
    # as XRAY_EXECUTABLE_PATH, not the default /tmp: on the typical Docker
    # deployment /tmp is the container's overlay filesystem while
    # XRAY_EXECUTABLE_PATH lives on a bind-mounted volume, so a plain
    # tempfile.TemporaryDirectory() forces apply()'s final swap onto a
    # cross-device copy (EXDEV) that has to open() the live executable for
    # writing instead of an atomic same-filesystem rename() — the former
    # is what can raise "Text file busy", the latter never does.
    try:
        tmp_dir = tempfile.TemporaryDirectory(dir=os.path.dirname(XRAY_EXECUTABLE_PATH))
    except OSError as exc:
        raise XrayUpdateError(f"Could not stage update next to {XRAY_EXECUTABLE_PATH}: {exc}")

    try:
        zip_path = os.path.join(tmp_dir.name, asset_name)
        with open(zip_path, "wb") as f:
            f.write(asset_bytes)

        binary_path = os.path.join(tmp_dir.name, "xray")
        if is_archive:
            try:
                with zipfile.ZipFile(zip_path) as zf:
                    zf.extract("xray", tmp_dir.name)
            except (zipfile.BadZipFile, KeyError, OSError) as exc:
                raise XrayUpdateError(f"Failed to extract xray binary from archive: {exc}") from exc
        else:
            os.replace(zip_path, binary_path)
        os.chmod(binary_path, os.stat(binary_path).st_mode | stat.S_IEXEC)

        # Sanity-check the new binary actually runs before touching the live one.
        try:
            output = subprocess.check_output(
                [binary_path, "version"], stderr=subprocess.STDOUT, timeout=10
            ).decode()
        except Exception as exc:
            raise XrayUpdateError(f"Downloaded binary failed to run: {exc}")
        reported = re.match(r"^Xray (\d+\.\d+\.\d+)(?:\s|[-+])", output)
        tag_version = re.match(r"^v?(\d+\.\d+\.\d+)(?:$|[-+])", tag)
        if not reported or (tag_version and reported[1] != tag_version[1]):
            raise XrayUpdateError(
                f"Downloaded binary reports unexpected version (wanted {version}): {output.strip()}"
            )
    except Exception:
        tmp_dir.cleanup()
        raise

    return PreparedUpdate(version, tmp_dir, binary_path, repository, tag)


def _tail_logs(core, n: int = 20) -> str:
    """Best-effort last `n` lines of the core's captured output.

    The background thread reading the process's stdout can still be
    appending to this same deque while the process is exiting, which can
    make a bare list()/iteration over it raise "deque mutated during
    iteration". Callers use this right before a rollback that must not be
    skipped, so any failure here — including repeated mutation — is
    swallowed and yields an empty string rather than propagating.
    """
    try:
        with core.get_logs() as logs:
            for _ in range(5):
                try:
                    return "\n".join(list(logs)[-n:])
                except RuntimeError:
                    continue
    except Exception:
        pass
    return ""


def _start_core(core, config) -> None:
    start_fn = getattr(core, "_start_with_bind_retry", None)
    if callable(start_fn):
        start_fn(config)
    else:
        core.start(config)


def _rollback_restart(core, config, previous_version: str) -> None:
    if config is None:
        return
    core.restarting = True
    try:
        try:
            _start_core(core, config)
            if not wait_until_ready(core):
                core.stop()
                logger.error(f"Rollback Xray {previous_version} also failed to stay running")
        except Exception as exc:
            logger.error(f"Rollback Xray {previous_version} failed to start: {exc}")
            try:
                core.stop()
            except Exception:
                pass
    finally:
        core.restarting = False


def apply(prepared: PreparedUpdate, core) -> dict:
    """Swap in a PreparedUpdate's binary, then restart `core` with its own
    last-applied config if it was running, rolling back to the previous
    binary on any failure.

    `core` is the XRayCore instance the caller is managing; it must expose
    .version, .started, .config (last config passed to start/restart),
    .get_version(), .stop() and .start(config). Everything here touches
    shared state (the installed binary, `core`), so the caller MUST hold
    its core_lock across this call.

    Returns {"previous_version", "new_version"}. Raises XrayUpdateError on
    any failure — including a downloaded binary that won't start — after
    rolling back to the previously-installed binary. Always consumes
    (cleans up) `prepared`, success or failure.
    """
    version = prepared.version
    previous_version = core.version
    was_started = core.started
    config = getattr(core, "config", None)
    backup_path = f"{XRAY_EXECUTABLE_PATH}.bak"

    try:
        # Back up the currently-installed binary *before* stopping the core
        # or touching anything live. If this fails (full disk, permissions,
        # a stale file occupying backup_path, ...), abort here: the running
        # core is never even stopped, rather than swapping in an unverified
        # binary with no way back if it turns out to be broken.
        try:
            if os.path.lexists(backup_path):
                os.unlink(backup_path)
            try:
                os.link(XRAY_EXECUTABLE_PATH, backup_path)
            except OSError:
                shutil.copy2(XRAY_EXECUTABLE_PATH, backup_path)
        except OSError as exc:
            raise XrayUpdateError(f"Refusing to update: could not back up current binary: {exc}")

        if was_started:
            core.stop()

        try:
            # os.replace() is an atomic rename within the same filesystem
            # (guaranteed by staging the download alongside XRAY_EXECUTABLE_PATH
            # in fetch_and_verify) — unlike a copy, it never opens the live
            # executable for writing, so it cannot raise "Text file busy"
            # even if the old process hasn't fully exited yet.
            os.replace(prepared.binary_path, XRAY_EXECUTABLE_PATH)
        except OSError as exc:
            shutil.move(backup_path, XRAY_EXECUTABLE_PATH)
            if was_started:
                _rollback_restart(core, config, previous_version)
            raise XrayUpdateError(f"Failed to install new binary: {exc}")
    finally:
        prepared.cleanup()

    try:
        core.version = core.get_version()
    except Exception as exc:
        logger.error(f"Failed to read version of new Xray {version}: {exc}; rolling back to {previous_version}")
        shutil.move(backup_path, XRAY_EXECUTABLE_PATH)
        try:
            core.version = core.get_version()
        except Exception:
            core.version = previous_version
        if was_started:
            _rollback_restart(core, config, previous_version)
        raise XrayUpdateError(
            f"Failed to verify new Xray binary version, rolled back to {previous_version}: {exc}"
        ) from exc

    if was_started:
        if config is None:
            logger.warning("Xray binary updated but no known config to restart with; core left stopped")
        else:
            started_ok = False
            core.restarting = True
            try:
                try:
                    _start_core(core, config)
                    started_ok = wait_until_ready(core)
                except Exception as exc:
                    logger.error(f"New Xray {version} failed to start: {exc}")
            finally:
                core.restarting = False

            if not started_ok:
                # Grab a snapshot of the new binary's own output before the
                # rollback below stops/restarts the old binary and its log lines
                # start filling the same buffer.
                crash_log = _tail_logs(core)
                core.stop()

                logger.error(
                    f"New Xray {version} failed to start or didn't stay running; "
                    f"rolling back to {previous_version}"
                )
                shutil.move(backup_path, XRAY_EXECUTABLE_PATH)
                try:
                    core.version = core.get_version()
                except Exception:
                    core.version = previous_version
                _rollback_restart(core, config, previous_version)
                detail = f"; last output:\n{crash_log}" if crash_log else ""
                raise XrayUpdateError(
                    f"New version failed to start or stay running, rolled back to {previous_version}{detail}"
                )

    if os.path.exists(backup_path):
        os.remove(backup_path)

    # This binary was just explicitly installed through the panel — stop
    # config.py's startup seeding from treating it as a placeholder it's
    # free to overwrite on the next image upgrade.
    if os.path.exists(XRAY_EXECUTABLE_SEEDED_MARKER):
        try:
            os.remove(XRAY_EXECUTABLE_SEEDED_MARKER)
        except OSError:
            pass

    if prepared.repository:
        try:
            xray_source.record_source(XRAY_EXECUTABLE_PATH, prepared.repository, prepared.tag)
        except OSError as exc:
            logger.warning(f"Could not save Xray source metadata: {exc}")

    logger.warning(f"Xray updated: {previous_version} -> {core.version}")
    return {"previous_version": previous_version, "new_version": core.version}
