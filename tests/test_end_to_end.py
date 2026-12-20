"""End to end: the real pinned scanners on the sample shops.

These tests run `main()` the way a user runs `trustbutaudit`. They need the
pinned Gitleaks and Trivy in the cache (`trustbutaudit tools install`) and
skip themselves when either is missing. Trivy downloads its vulnerability
database on the first scan.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path

import pytest
from scan_helpers import scanner_missing

from trustbutaudit import cli, scan, toolchain
from trustbutaudit.baseline import BASELINE_PATH
from trustbutaudit.cli import main

ROOT = Path(__file__).resolve().parent.parent
VULNERABLE = ROOT / "samples" / "vulnerable-shop"
CLEAN = ROOT / "samples" / "clean-shop"
INSTALLED = ("gitleaks", "trivy")

pytestmark = pytest.mark.integration


def _scanners_ready() -> bool:
    lock = toolchain.load_lock()
    cache = toolchain.cache_dir()
    return all(toolchain.check_cached(t, lock, cache)[0] is not None for t in INSTALLED)


@pytest.fixture(autouse=True)
def _need_scanners() -> None:
    if not _scanners_ready():
        scanner_missing("gitleaks and trivy are not installed (trustbutaudit tools install)")


def planted() -> set[tuple[str, str]]:
    """(check id, file) pairs from the table in PLANTED.md."""
    rows: set[tuple[str, str]] = set()
    for line in (VULNERABLE / "PLANTED.md").read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|") or len(cells) < 2 or cells[0] in ("Check id", "---"):
            continue
        rows.add((cells[0], cells[1]))
    return rows


def planted_secret() -> str:
    text = (VULNERABLE / "shop" / "payments.py").read_text(encoding="utf-8")
    match = re.search(r'payment_api_key = "([^"]+)"', text)
    assert match is not None
    return match.group(1)


def json_scan(path: Path, out: Path, *extra: str) -> tuple[int, dict[str, object]]:
    code = main(["scan", str(path), "--format", "json", "--output", str(out), *extra])
    data: dict[str, object] = json.loads(out.read_text(encoding="utf-8"))
    return code, data


def found(data: dict[str, object]) -> set[tuple[str, str]]:
    findings = data["findings"]
    assert isinstance(findings, list)
    return {(f["id"], f["location"]["path"]) for f in findings}


def copy_shop(tmp_path: Path) -> Path:
    repo = tmp_path / "shop"
    shutil.copytree(VULNERABLE, repo)
    return repo


def test_planted_table_is_read() -> None:
    rows = planted()
    assert len(rows) == 6
    assert {i for i, _ in rows} >= {"SECRET", "PD001", "PD002", "DS-0002", "BANDIT-B602"}


def test_vulnerable_shop_finds_every_planted_issue(tmp_path: Path) -> None:
    code, data = json_scan(VULNERABLE, tmp_path / "report.json")
    assert data["errors"] == []
    assert planted() <= found(data), planted() - found(data)
    assert code == 1


def test_clean_shop_exits_0(tmp_path: Path) -> None:
    """Nothing planted is found, and nothing but package advisories.

    Advisories against the clean shop's pins appear whenever Trivy's database
    learns of a new one, so they are left out here. The vulnerable shop's test
    proves the package check works (CVE-2022-29217).
    """
    code, data = json_scan(CLEAN, tmp_path / "report.json")
    assert data["errors"] == []
    findings = data["findings"]
    assert isinstance(findings, list)
    assert not (planted() & found(data))
    assert [f for f in findings if f["category"] != "dependency"] == []
    # Exit 1 is allowed only when it comes from those advisories.
    assert code == 0 or findings


def test_after_baseline_create_next_scan_exits_0(tmp_path: Path) -> None:
    repo = copy_shop(tmp_path)
    assert main(["baseline", "create", str(repo)]) == 0
    assert (repo / BASELINE_PATH).is_file()
    code, data = json_scan(repo, tmp_path / "report.json")
    assert data["errors"] == []
    assert code == 0


def test_new_issue_after_baseline_exits_1(tmp_path: Path) -> None:
    repo = copy_shop(tmp_path)
    assert main(["baseline", "create", str(repo)]) == 0
    with (repo / "shop" / "views.py").open("a", encoding="utf-8") as f:
        f.write(
            "\n\ndef refund(request, order_id):\n"
            "    order = Order.objects.get(pk=order_id)\n"
            '    logger.warning("Refund for %s", order.customer.email)\n'
        )
    code, data = json_scan(repo, tmp_path / "report.json")
    findings = data["findings"]
    assert isinstance(findings, list)
    new = [(f["id"], f["location"]["path"]) for f in findings if f["status"] == "new"]
    assert new == [("PD001", "shop/views.py")]
    assert code == 1


def test_planted_secret_in_no_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret = planted_secret()
    repo = copy_shop(tmp_path)
    assert main(["scan", str(repo)]) == 1
    terminal = capsys.readouterr()
    assert "SECRET" in terminal.out
    code, _ = json_scan(repo, tmp_path / "report.json")
    assert code == 1
    assert main(["baseline", "create", str(repo)]) == 0
    baseline_run = capsys.readouterr()
    outputs = {
        "terminal": terminal.out + terminal.err,
        "json": (tmp_path / "report.json").read_text(encoding="utf-8"),
        "baseline": (repo / BASELINE_PATH).read_text(encoding="utf-8"),
        "baseline command": baseline_run.out + baseline_run.err,
    }
    for name, text in outputs.items():
        assert secret not in text, name
        assert secret[:12] not in text, name


def test_missing_scanner_exits_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = tmp_path / "empty-cache"
    empty.mkdir()
    monkeypatch.setattr(cli, "cache_dir", lambda: empty)
    monkeypatch.setattr(scan, "cache_dir", lambda: empty)
    assert main(["scan", str(CLEAN)]) == 3
    out = capsys.readouterr().out
    assert "Secrets: not checked (gitleaks: missing)" in out
    assert "Packages and configuration: not checked (trivy: missing)" in out


@pytest.mark.slow
def test_big_repo_speed(tmp_path: Path) -> None:
    """A larger real project (decision 0001) is scanned in under 120 seconds.

    Set TRUSTBUTAUDIT_SPEED_REPO to a checkout of it; skipped otherwise.
    """
    repo = os.environ.get("TRUSTBUTAUDIT_SPEED_REPO")
    if not repo:
        pytest.skip("set TRUSTBUTAUDIT_SPEED_REPO to a large project to time a scan")
    start = time.monotonic()
    code, data = json_scan(Path(repo), tmp_path / "report.json")
    took = time.monotonic() - start
    print(f"scan took {took:.1f} s")
    assert data["errors"] == []
    assert code in (0, 1)
    assert took < 120
