"""Pinned scanners: download, verify by SHA-256, cache, and find them."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any

Lock = dict[str, Any]

_VERSION_ARGS = {"trivy": "version"}


class ChecksumMismatch(Exception):
    """The downloaded bytes do not match the SHA-256 in toolchain.lock."""


class ToolUnavailable(Exception):
    """A scanner cannot be found or installed."""


@dataclass
class ToolInfo:
    name: str
    path: Path
    version: str
    from_system: bool


def load_lock() -> Lock:
    text = (resources.files("trustbutaudit") / "toolchain.lock").read_text(encoding="utf-8")
    lock: Lock = json.loads(text)
    return lock


def platform_key() -> str:
    system = {"linux": "linux", "darwin": "darwin"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(
        machine, machine
    )
    return f"{system}-{arch}"


def cache_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "trustbutaudit"
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / "trustbutaudit"


def default_fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"refusing to download from a non-https address: {url}")
    # Only https is allowed above, so file: and custom schemes cannot reach urlopen.
    with urllib.request.urlopen(url, timeout=120) as response:  # nosec B310
        data: bytes = response.read()
    return data


def _unavailable(tool: str, why: str) -> ToolUnavailable:
    return ToolUnavailable(
        f"{tool} is not available on {platform_key()}: {why}. "
        "Run `trustbutaudit tools install` to download it."
    )


def _entry(tool: str, lock: Lock) -> dict[str, Any]:
    key = platform_key()
    try:
        entry: dict[str, Any] = lock[tool]["platforms"][key]
    except KeyError:
        raise _unavailable(tool, f"no pinned build for {key}") from None
    return entry


def _installed_path(tool: str, lock: Lock, cache: Path) -> Path:
    entry = _entry(tool, lock)
    return cache / tool / str(lock[tool]["version"]) / str(entry["binary"])


def _marker(path: Path) -> Path:
    return path.with_name(path.name + ".verified")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_name(name: str) -> bool:
    p = PurePosixPath(name.replace("\\", "/"))
    return not p.is_absolute() and ".." not in p.parts and not (len(name) > 1 and name[1] == ":")


def _extract_binary(tool: str, data: bytes, archive: str, binary: str) -> bytes:
    """Return the bytes of the binary inside the archive. Rejects unsafe member names."""
    if archive == "none":
        return data
    found: bytes | None = None
    if archive == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if not _safe_name(info.filename):
                    raise _unavailable(tool, f"archive has an unsafe path ({info.filename})")
                if not info.is_dir() and PurePosixPath(info.filename).name == binary:
                    found = zf.read(info)
    elif archive == "tar.gz":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not _safe_name(member.name):
                    raise _unavailable(tool, f"archive has an unsafe path ({member.name})")
                if member.isfile() and PurePosixPath(member.name).name == binary:
                    f = tf.extractfile(member)
                    if f is not None:
                        found = f.read()
    else:
        raise _unavailable(tool, f"unknown archive type {archive!r}")
    if found is None:
        raise _unavailable(tool, f"the archive does not contain {binary}")
    return found


def install(tool: str, lock: Lock, cache: Path, fetch: Callable[[str], bytes]) -> Path:
    """Download, verify, and place a scanner in the cache. Returns the binary path."""
    entry = _entry(tool, lock)
    try:
        data = fetch(str(entry["url"]))
    except Exception as exc:  # network errors vary by fetcher
        raise _unavailable(tool, f"download failed ({exc})") from exc
    actual = _sha256(data)
    expected = str(entry["sha256"]).lower()
    if actual != expected:
        raise ChecksumMismatch(
            f"{tool}: SHA-256 of the download is {actual}, expected {expected}. Nothing was saved."
        )
    binary_bytes = _extract_binary(
        tool, data, str(entry.get("archive", "tar.gz")), str(entry["binary"])
    )
    final = _installed_path(tool, lock, cache)
    final.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=".install-", dir=final.parent))
    try:
        tmp = tmp_dir / final.name
        tmp.write_bytes(binary_bytes)
        tmp.chmod(0o755)
        note = {"archive_sha256": actual, "binary_sha256": _sha256(binary_bytes)}
        tmp_note = tmp_dir / _marker(final).name
        tmp_note.write_text(json.dumps(note), encoding="utf-8")
        os.replace(tmp, final)
        os.replace(tmp_note, _marker(final))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return final


def _system_version(tool: str, path: Path) -> str:
    try:
        out = subprocess.run(
            [str(path), _VERSION_ARGS.get(tool, "--version")],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        line = (out.stdout or out.stderr).strip().splitlines()
        return line[0].strip() if line else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def resolve(tool: str, lock: Lock, cache: Path, system_tools: bool) -> ToolInfo | None:
    """Find a scanner: the verified cache first, then PATH only if system_tools is set."""
    try:
        cached = _installed_path(tool, lock, cache)
    except ToolUnavailable:
        cached = None
    if cached is not None and cached.is_file() and os.access(cached, os.X_OK):
        return ToolInfo(tool, cached, str(lock[tool]["version"]), False)
    if system_tools:
        found = shutil.which(tool)
        if found:
            path = Path(found)
            return ToolInfo(tool, path, _system_version(tool, path), True)
    return None


def _sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_cached(tool: str, lock: Lock, cache: Path) -> tuple[Path | None, str]:
    """The cached binary if it is safe to run, else None and the reason.

    Safe means: the install marker exists, the archive it records has the
    SHA-256 pinned in `lock`, and the binary still has the SHA-256 it had when
    it was unpacked.
    """
    try:
        path = _installed_path(tool, lock, cache)
        expected = str(_entry(tool, lock)["sha256"]).lower()
    except ToolUnavailable as exc:
        return None, str(exc)
    if not path.is_file():
        return None, "is not installed. Run `trustbutaudit tools install`."
    try:
        note = json.loads(_marker(path).read_text(encoding="utf-8"))
        ok = (
            isinstance(note, dict)
            and note.get("archive_sha256") == expected
            and _sha256_file(path) == note.get("binary_sha256")
        )
    except (OSError, ValueError):
        ok = False
    if not ok or not os.access(path, os.X_OK):
        return None, (
            "the cached copy failed its SHA-256 check, so it was not run. "
            "Run `trustbutaudit tools install` again."
        )
    return path, ""


def verified_path(tool: str, lock: Lock, cache: Path) -> Path | None:
    """The cached binary only if `check_cached` finds it safe."""
    return check_cached(tool, lock, cache)[0]


def system_tool(tool: str) -> ToolInfo | None:
    """A scanner from PATH, with the version it reports. Used only with --system-tools."""
    found = shutil.which(tool)
    if not found:
        return None
    path = Path(found)
    return ToolInfo(tool, path, _system_version(tool, path), True)


def verify_all(lock: Lock, cache: Path) -> dict[str, bool]:
    """For each tool, is the cached binary still the one that was verified at install?"""
    result: dict[str, bool] = {}
    for tool in lock:
        ok = False
        try:
            path = _installed_path(tool, lock, cache)
            note = json.loads(_marker(path).read_text(encoding="utf-8"))
            ok = path.is_file() and _sha256(path.read_bytes()) == note["binary_sha256"]
        except (ToolUnavailable, OSError, ValueError, KeyError):
            ok = False
        result[tool] = ok
    return result
