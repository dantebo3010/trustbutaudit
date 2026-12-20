import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import make_finding

from trustbutaudit.findings import Finding
from trustbutaudit.runner import run_all
from trustbutaudit.toolchain import ToolInfo

FAKE = Path(__file__).parent / "fakes" / "fake_scanner.py"


class Fake:
    areas = ("secrets",)

    def __init__(self, mode: str, ok: frozenset[int] = frozenset({0}), name: str = "fake") -> None:
        self.mode = mode
        self.name = name
        self.ok_exit_codes = ok
        self.out_dirs: list[Path] = []
        self.raws: list[bytes] = []

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        self.out_dirs.append(out_dir)
        return [str(tool.path), str(FAKE), self.mode, str(out_dir)]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        self.raws.append(raw)
        json.loads(raw)
        return [make_finding()]


tool = ToolInfo("fake", Path(sys.executable), "1", True)


def test_ok_scanner_returns_findings(tmp_path: Path) -> None:
    r = run_all([(Fake("ok"), tool)], tmp_path)
    assert len(r.findings) == 1 and r.errors == [] and r.ran == ["fake"]
    assert "fake" in r.seconds


def test_crash_is_an_error_not_an_empty_result(tmp_path: Path) -> None:
    r = run_all([(Fake("crash"), tool)], tmp_path)
    assert r.findings == [] and r.errors[0].kind == "crashed"
    assert "boom" in r.errors[0].detail
    assert "SECRET-IN-STDOUT" not in r.errors[0].detail
    assert r.ran == []


def test_ok_exit_code_with_output_is_not_a_crash(tmp_path: Path) -> None:
    r = run_all([(Fake("leaks", frozenset({0, 1})), tool)], tmp_path)
    assert len(r.findings) == 1 and r.errors == []
    assert run_all([(Fake("leaks"), tool)], tmp_path).errors[0].kind == "crashed"


def test_timeout_is_reported(tmp_path: Path) -> None:
    r = run_all([(Fake("sleep"), tool)], tmp_path, timeout=0.5)
    assert r.errors[0].kind == "timeout" and r.ran == []


def test_unparseable_output_is_reported(tmp_path: Path) -> None:
    r = run_all([(Fake("garbage"), tool)], tmp_path)
    assert r.errors[0].kind == "unreadable" and r.ran == []


def test_missing_tool_is_reported(tmp_path: Path) -> None:
    r = run_all([(Fake("ok"), None)], tmp_path)
    assert r.errors[0].kind == "missing" and r.errors[0].scanner == "fake"


def test_unstartable_tool_is_reported(tmp_path: Path) -> None:
    gone = ToolInfo("fake", tmp_path / "nope", "1", True)
    assert run_all([(Fake("ok"), gone)], tmp_path).errors[0].kind == "missing"


def test_scanners_run_in_parallel(tmp_path: Path) -> None:
    started = time.monotonic()
    r = run_all(
        [(Fake("sleep", name="a"), tool), (Fake("sleep", name="b"), tool)], tmp_path, timeout=10
    )
    assert time.monotonic() - started < 9
    assert set(r.seconds) == {"a", "b"}


def test_output_file_is_preferred_over_stdout(tmp_path: Path) -> None:
    f = Fake("file")
    assert len(run_all([(f, tool)], tmp_path).findings) == 1
    assert f.raws == [JSON_BYTES]


def test_stdout_is_used_without_output_file(tmp_path: Path) -> None:
    f = Fake("ok")
    run_all([(f, tool)], tmp_path)
    assert f.raws[0].strip() == JSON_BYTES


JSON_BYTES = b'[{"id": "X1"}]'


def test_out_dir_is_removed_after_ok_crash_and_timeout(tmp_path: Path) -> None:
    fakes = [Fake("file", name="a"), Fake("crash", name="b"), Fake("sleep", name="c")]
    run_all([(f, tool) for f in fakes], tmp_path, timeout=0.5)
    for f in fakes:
        assert f.out_dirs and not f.out_dirs[0].exists()


def test_progress_reports_start_and_finish(tmp_path: Path) -> None:
    lines: list[str] = []
    run_all([(Fake("ok"), tool)], tmp_path, progress=lines.append)
    assert len(lines) == 2 and lines[0].startswith("fake: ") and "done" in lines[1]


def test_never_uses_a_shell(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[tuple[Any, Any]] = []
    real = subprocess.Popen

    class Spy(real):  # type: ignore[type-arg,misc]
        def __init__(self, args: Any, *a: Any, **kw: Any) -> None:
            seen.append((args, kw.get("shell")))
            super().__init__(args, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", Spy)
    run_all([(Fake("ok"), tool)], tmp_path)
    assert seen
    for args, shell in seen:
        assert shell is not True and isinstance(args, list)


class BadCommand(Fake):
    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        raise ValueError("secret-detail")


def test_command_that_raises_does_not_stop_other_scanners(tmp_path: Path) -> None:
    r = run_all([(BadCommand("ok", name="bad"), tool), (Fake("ok", name="good"), tool)], tmp_path)
    assert len(r.findings) == 1 and r.ran == ["good"]
    assert r.errors[0].scanner == "bad" and r.errors[0].kind == "crashed"
    assert "secret-detail" not in r.errors[0].detail


def test_scanner_runs_in_its_own_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    fake = Fake("cwd")
    run_all([(fake, tool)], tmp_path)
    assert Path(json.loads(fake.raws[0])["cwd"]).resolve() == Path(fake.out_dirs[0]).resolve()


def test_stderr_detail_hides_token_like_text(tmp_path: Path) -> None:
    from scan_helpers import report

    from trustbutaudit.reporters.json_report import render_json
    from trustbutaudit.reporters.terminal import render_terminal

    token = "ghp_abcdefghijklmnopqrstuvwx1234567890"
    r = run_all([(Fake("tokens"), tool)], tmp_path)
    (err,) = r.errors
    assert err.detail.startswith("exit code 2: auth failed for \u2026 at host ")
    assert token not in err.detail and "starting" not in err.detail
    assert len(err.detail) <= len("exit code 2: ") + 200
    rep = report(errors=r.errors)
    assert token not in render_terminal(rep, False) and token not in render_json(rep)
    assert "y" * 16 not in err.detail
