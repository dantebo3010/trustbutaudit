"""Fakes for scan, CLI and reporter tests. Nothing here downloads or runs a real scanner."""

import hashlib
import io
import sys
import tarfile
from dataclasses import replace
from pathlib import Path
from typing import Any

from trustbutaudit import toolchain
from trustbutaudit.adapters.base import Area
from trustbutaudit.findings import Finding, Location
from trustbutaudit.runner import ScannerError
from trustbutaudit.scan import ScanOptions, ScanReport
from trustbutaudit.toolchain import ToolInfo

FAKE = Path(__file__).parent / "fakes" / "fake_scanner.py"
PY = ToolInfo("python", Path(sys.executable), "1.0", False)

AREAS: dict[str, tuple[Area, ...]] = {
    "gitleaks": ("secrets",),
    "trivy": ("deps", "misconfig"),
    "bandit": ("code",),
    "privacy": ("privacy", "ai"),
}


class FakeAdapter:
    """Runs tests/fakes/fake_scanner.py and returns the findings it was given."""

    def __init__(self, name: str, findings: list[Finding] | None = None, mode: str = "ok") -> None:
        self.name = name
        self.areas = AREAS.get(name, ("secrets",))
        self.ok_exit_codes = frozenset({0})
        self.findings = list(findings or [])
        self.mode = mode
        self.targets: list[Path] = []

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        self.targets.append(target)
        return [sys.executable, str(FAKE), self.mode, str(out_dir)]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        return [replace(f) for f in self.findings]


def finding(
    id: str = "PD001",
    severity: str = "high",
    confidence: str = "medium",
    path: str = "app.py",
    line: int = 3,
    fp: str | None = None,
    category: str = "privacy",
    status: str = "new",
    message: str = "Personal data reaches a log call.",
    **extra: Any,
) -> Finding:
    return Finding(
        id=id,
        check_version=1,
        fingerprint=fp or f"v1:{id.lower()}{path}{line}",
        title=f"Title of {id}",
        category=category,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        location=Location(path, line, line),
        trace=[],
        data_categories=[],
        message=message,
        fix="Fix it.",
        sources=[],
        review_points=[],
        status=status,  # type: ignore[arg-type]
        **extra,
    )


def all_fakes(**findings: list[Finding]) -> list[FakeAdapter]:
    return [FakeAdapter(n, findings.get(n)) for n in ("gitleaks", "trivy", "bandit", "privacy")]


def opts(tmp: Path | None = None, adapters: list[Any] | None = None, **kw: Any) -> ScanOptions:
    """Options that never touch the network or the real cache."""
    if adapters is not None and "tools" not in kw:
        kw["tools"] = {a.name: PY for a in adapters}
    base = tmp or Path("/nonexistent-trustbutaudit-test")
    kw.setdefault("cache", base / "tool-cache")
    kw.setdefault("trivy_cache", base / "trivy-cache")
    return ScanOptions(adapters=adapters, **kw)


def report(**kw: Any) -> ScanReport:
    return ScanReport(**kw)


def missing(scanner: str) -> ScannerError:
    return ScannerError(scanner, "missing", "scanner is not installed")


def make_tar(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def fake_lock() -> tuple[dict[str, Any], dict[str, bytes]]:
    """A lock for fake gitleaks, trivy and opengrep builds, and the bytes to 'download'."""
    lock: dict[str, Any] = {}
    blobs: dict[str, bytes] = {}
    for tool, version in (("gitleaks", "8.30.1"), ("trivy", "0.77.0"), ("opengrep", "2.2.0")):
        blob = make_tar({tool: f"#!/bin/sh\necho {tool} {version}\n".encode()})
        url = f"https://example.invalid/{tool}"
        blobs[url] = blob
        lock[tool] = {
            "version": version,
            "platforms": {
                toolchain.platform_key(): {
                    "url": url,
                    "sha256": hashlib.sha256(blob).hexdigest(),
                    "binary": tool,
                }
            },
        }
    return lock, blobs


REQUIRE_SCANNERS_ENV = "TRUSTBUTAUDIT_REQUIRE_SCANNERS"


def scanner_missing(why: str) -> None:
    """Skip a real-scanner test, or fail it when TRUSTBUTAUDIT_REQUIRE_SCANNERS=1 (CI)."""
    import os

    import pytest

    if os.environ.get(REQUIRE_SCANNERS_ENV) == "1":
        pytest.fail(f"{why}, and {REQUIRE_SCANNERS_ENV}=1 says the scanners must be there")
    pytest.skip(why)
