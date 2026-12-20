import hashlib
import importlib.resources
import io
import json
import os
import stat
import tarfile
from pathlib import Path

import pytest

from trustbutaudit import toolchain
from trustbutaudit.toolchain import (
    ChecksumMismatch,
    ToolUnavailable,
    install,
    resolve,
    verify_all,
)

SCRIPT = b"#!/bin/sh\necho fake 1.2.3\n"


def make_tar(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def make_lock(blob: bytes, sha: str | None = None, archive: str | None = None) -> dict:
    entry: dict = {
        "url": "https://example.invalid/fake",
        "sha256": sha or hashlib.sha256(blob).hexdigest(),
        "binary": "fake",
    }
    if archive:
        entry["archive"] = archive
    return {"fake": {"version": "1.2.3", "platforms": {toolchain.platform_key(): entry}}}


@pytest.fixture
def archive() -> bytes:
    return make_tar({"README": b"hi", "fake": SCRIPT})


def test_install_unpacks_when_checksum_matches(tmp_path: Path, archive: bytes) -> None:
    lock = make_lock(archive)
    path = install("fake", lock, tmp_path / "cache", lambda url: archive)
    assert path.exists()
    assert os.access(path, os.X_OK)
    assert path.read_bytes() == SCRIPT


def test_install_raw_binary_when_archive_is_none(tmp_path: Path) -> None:
    lock = make_lock(SCRIPT, archive="none")
    path = install("fake", lock, tmp_path / "cache", lambda url: SCRIPT)
    assert path.read_bytes() == SCRIPT
    assert path.stat().st_mode & stat.S_IXUSR


def test_raw_binary_checksum_mismatch_leaves_nothing(tmp_path: Path) -> None:
    lock = make_lock(SCRIPT, sha="0" * 64, archive="none")
    with pytest.raises(ChecksumMismatch):
        install("fake", lock, tmp_path / "cache", lambda url: SCRIPT)
    assert not any((tmp_path / "cache").rglob("fake"))


def test_install_refuses_and_leaves_nothing_when_checksum_differs(
    tmp_path: Path, archive: bytes
) -> None:
    bad = make_lock(archive, sha="0" * 64)
    with pytest.raises(ChecksumMismatch):
        install("fake", bad, tmp_path / "cache", lambda url: archive)
    assert not any((tmp_path / "cache").rglob("fake"))
    assert not any((tmp_path / "cache").rglob("*")) or all(
        p.is_dir() for p in (tmp_path / "cache").rglob("*")
    )


@pytest.mark.parametrize("name", ["/etc/evil", "../evil", "a/../../evil"])
def test_install_rejects_unsafe_archive_members(tmp_path: Path, name: str) -> None:
    blob = make_tar({name: b"x", "fake": SCRIPT})
    with pytest.raises(ToolUnavailable, match="unsafe"):
        install("fake", make_lock(blob), tmp_path / "cache", lambda url: blob)
    assert not any((tmp_path / "cache").rglob("fake"))
    assert not (tmp_path / "evil").exists()


def test_install_fails_when_binary_not_in_archive(tmp_path: Path) -> None:
    blob = make_tar({"other": b"x"})
    with pytest.raises(ToolUnavailable, match="fake"):
        install("fake", make_lock(blob), tmp_path / "cache", lambda url: blob)


def test_resolve_ignores_path_without_system_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "fake"
    script.write_bytes(SCRIPT)
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    lock = make_lock(b"x")
    assert resolve("fake", lock, tmp_path / "cache", system_tools=False) is None
    info = resolve("fake", lock, tmp_path / "cache", system_tools=True)
    assert info is not None
    assert info.from_system
    assert info.path == script
    assert info.version == "fake 1.2.3"


def test_resolve_prefers_cache(tmp_path: Path, archive: bytes) -> None:
    lock = make_lock(archive)
    cache = tmp_path / "cache"
    path = install("fake", lock, cache, lambda url: archive)
    info = resolve("fake", lock, cache, system_tools=True)
    assert info is not None
    assert info.path == path
    assert not info.from_system
    assert info.version == "1.2.3"


def test_verify_all(tmp_path: Path, archive: bytes) -> None:
    lock = make_lock(archive)
    cache = tmp_path / "cache"
    assert verify_all(lock, cache) == {"fake": False}
    install("fake", lock, cache, lambda url: archive)
    assert verify_all(lock, cache) == {"fake": True}


def test_unknown_platform_names_it(monkeypatch: pytest.MonkeyPatch, archive: bytes) -> None:
    lock = make_lock(archive)
    monkeypatch.setattr(toolchain, "platform_key", lambda: "plan9-mips")
    with pytest.raises(ToolUnavailable, match="plan9-mips"):
        install("fake", lock, Path("x"), lambda url: archive)


def test_fetch_failure_is_tool_unavailable(tmp_path: Path, archive: bytes) -> None:
    def offline(url: str) -> bytes:
        raise OSError("network unreachable")

    with pytest.raises(ToolUnavailable) as exc:
        install("fake", make_lock(archive), tmp_path, offline)
    msg = str(exc.value)
    assert "trustbutaudit tools install" in msg
    assert "fake" in msg
    assert toolchain.platform_key() in msg


def test_cache_dir_respects_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(toolchain.sys, "platform", "linux")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert toolchain.cache_dir() == tmp_path / "trustbutaudit"


def test_real_lock_loads_from_package() -> None:
    text = (importlib.resources.files("trustbutaudit") / "toolchain.lock").read_text()
    lock = json.loads(text)
    assert lock["gitleaks"]["version"] == "8.30.1"
    assert lock["trivy"]["version"] == "0.77.0"
    assert lock["opengrep"]["version"] == "2.2.0"
    for tool in lock.values():
        assert set(tool["platforms"]) == {
            "linux-x86_64",
            "linux-arm64",
            "darwin-x86_64",
            "darwin-arm64",
        }
        for entry in tool["platforms"].values():
            assert len(entry["sha256"]) == 64
            assert entry["url"].startswith("https://github.com/")
    og = lock["opengrep"]["platforms"]["linux-x86_64"]
    assert og["sha256"] == "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"
    assert og["archive"] == "none"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://example.com/x", "ftp://x/y"])
def test_default_fetch_refuses_non_https(url: str) -> None:
    from trustbutaudit.toolchain import default_fetch

    with pytest.raises(ValueError, match="non-https"):
        default_fetch(url)
