"""Bandit adapter tests. Fixtures are real Bandit 1.9.4 output (the scratch
folder in the file names was swapped for /work/repo)."""

import sys
from pathlib import Path

import pytest

from trustbutaudit.adapters.bandit import (
    BANDIT_CONFIDENCE,
    BANDIT_SEVERITY,
    BanditAdapter,
)
from trustbutaudit.findings import Finding
from trustbutaudit.toolchain import ToolInfo

FIXTURES = Path(__file__).parent / "fixtures" / "bandit"
TARGET = Path("/work/repo")
SOURCE = """import subprocess
import yaml


def run(cmd, data):
    subprocess.call(cmd, shell=True)
    return yaml.load(data)


def other(cmd):
    subprocess.call(cmd, shell=True)
"""


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def parse_in(target: Path) -> list[Finding]:
    raw = fixture("two.json").replace(b"/work/repo", str(target).encode())
    return BanditAdapter().parse(raw, target)


def test_bandit_maps_levels() -> None:
    assert BANDIT_SEVERITY == {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    assert BANDIT_CONFIDENCE == {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def test_areas_and_exit_codes() -> None:
    assert BanditAdapter().areas == ("code",)
    assert BanditAdapter().ok_exit_codes == frozenset({0, 1})


def test_fields(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SOURCE)
    found = parse_in(tmp_path)
    assert [f.id for f in found] == ["BANDIT-B404", "BANDIT-B602", "BANDIT-B506", "BANDIT-B602"]
    assert all(f.category == "code" for f in found)
    assert found[1].severity == "high" and found[1].confidence == "high"
    assert found[0].severity == "low"
    assert found[1].location.path == "app.py" and found[1].location.line == 6


def test_bandit_finding_has_no_code_snippet(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SOURCE)
    for f in parse_in(tmp_path):
        assert "code" not in f.to_dict()
        assert "subprocess.call" not in str(f.to_dict())


def test_same_line_in_different_functions_differs(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SOURCE)
    a, b = parse_in(tmp_path)[1], parse_in(tmp_path)[3]
    assert a.fingerprint != b.fingerprint


def test_fingerprint_survives_line_shift(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SOURCE)
    before = [f.fingerprint for f in parse_in(tmp_path)]
    raw = fixture("two.json").replace(b"/work/repo", str(tmp_path).encode())
    # same code, two blank lines added at the top: line numbers move by 2
    (tmp_path / "app.py").write_text("\n\n" + SOURCE)
    import json

    data = json.loads(raw)
    for r in data["results"]:
        r["line_number"] += 2
    after = BanditAdapter().parse(json.dumps(data).encode(), tmp_path)
    assert [f.fingerprint for f in after] == before


def test_repeated_line_in_one_function_gets_occurrence(tmp_path: Path) -> None:
    import json

    src = "import subprocess\n\n\ndef f(c):\n    subprocess.call(c, shell=True)\n    subprocess.call(c, shell=True)\n"
    (tmp_path / "a.py").write_text(src)
    base = json.loads(fixture("two.json"))["results"][1]
    results = []
    for line in (5, 6):
        r = dict(base, filename=str(tmp_path / "a.py"), line_number=line)
        results.append(r)
    raw = json.dumps({"results": results}).encode()
    a, b = BanditAdapter().parse(raw, tmp_path)
    assert a.fingerprint != b.fingerprint


def test_unreadable_file_still_gives_findings() -> None:
    found = BanditAdapter().parse(fixture("two.json"), TARGET)
    assert len(found) == 4 and found[1].location.path == "app.py"
    assert found[1].fingerprint != found[3].fingerprint  # occurrence still differs


def test_unparseable_file_uses_empty_function(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def broken(:\n")
    found = parse_in(tmp_path)
    assert len(found) == 4


def test_empty_output_is_no_findings() -> None:
    assert BanditAdapter().parse(fixture("empty.json"), TARGET) == []


def test_cut_off_outputs_raise() -> None:
    with pytest.raises(ValueError):
        BanditAdapter().parse(fixture("cut_off.json"), TARGET)
    with pytest.raises(ValueError):
        BanditAdapter().parse(b"[]", TARGET)


def test_command_uses_the_running_python(tmp_path: Path) -> None:
    tool = ToolInfo("bandit", Path(sys.executable), "1.9.4", False)
    args = BanditAdapter().command(tool, TARGET, tmp_path)
    assert args[:3] == [sys.executable, "-m", "bandit"]
    assert args[args.index("-o") + 1] == str(tmp_path / "output")
    assert args[args.index("-f") + 1] == "json"


def _one(test_id: str, text: str) -> bytes:
    import json

    item = json.loads(fixture("two.json"))["results"][1]
    item.update(test_id=test_id, issue_text=text)
    return json.dumps({"results": [item]}).encode()


@pytest.mark.parametrize("test_id", ["B105", "B106", "B107"])
def test_password_value_never_reaches_a_finding(test_id: str) -> None:
    raw = _one(test_id, "Possible hardcoded password: 'hunter2'")
    (f,) = BanditAdapter().parse(raw, TARGET)
    assert "hunter2" not in str(f.to_dict())
    assert f.title == "Possible hardcoded password"
    assert f.message.startswith("Possible hardcoded password")


def test_quoted_value_in_other_checks_is_replaced() -> None:
    raw = _one("B104", "Possible binding to all interfaces: 'secretvalue' and \"other1\"")
    (f,) = BanditAdapter().parse(raw, TARGET)
    assert "secretvalue" not in str(f.to_dict()) and "other1" not in str(f.to_dict())
    assert f.title == "Possible binding to all interfaces: \u2026 and \u2026"


def test_repo_bandit_file_is_not_used(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".bandit").write_text("[bandit]\nskips: B101\n")
    tool = ToolInfo("bandit", Path(sys.executable), "1.9.4", False)
    args = BanditAdapter().command(tool, repo, tmp_path)
    ini = Path(args[args.index("--ini") + 1])
    assert ini.parent == tmp_path and ini.read_text() == "[bandit]\n"


def test_real_bandit_ignores_repo_skips(tmp_path: Path) -> None:
    from trustbutaudit.runner import run_all

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".bandit").write_text("[bandit]\nskips: B101\n")
    (repo / "app.py").write_text("assert 1\n")
    tool = ToolInfo("bandit", Path(sys.executable), "1.9.4", False)
    result = run_all([(BanditAdapter(), tool)], repo)
    assert result.errors == []
    assert [f.id for f in result.findings] == ["BANDIT-B101"]


def _fp_for(test_id: str, line_text: str, tmp_path: Path) -> str:
    import json

    (tmp_path / "app.py").write_text(f"def f():\n    {line_text}\n")
    item = json.loads(fixture("two.json"))["results"][1]
    item.update(
        test_id=test_id,
        filename=str(tmp_path / "app.py"),
        line_number=2,
        line_range=[2],
        issue_text="x",
    )
    (f,) = BanditAdapter().parse(json.dumps({"results": [item]}).encode(), tmp_path)
    return f.fingerprint


@pytest.mark.parametrize("test_id", ["B105", "B106", "B107"])
def test_password_fingerprint_ignores_the_password(test_id: str, tmp_path: Path) -> None:
    a = _fp_for(test_id, 'password = "hunter2"', tmp_path)
    b = _fp_for(test_id, 'password = "correct horse"', tmp_path)
    assert a == b


@pytest.mark.parametrize("test_id", ["B105", "B602", "B608"])
def test_fingerprint_uses_no_line_text(test_id: str, tmp_path: Path) -> None:
    # A password can sit in a comment or a multi-line string on any flagged
    # line; a hash of it in a committed baseline could be guessed.
    a = _fp_for(test_id, "subprocess.call(cmd, shell=True)  # pw hunter2", tmp_path)
    b = _fp_for(test_id, "subprocess.call(cmd, shell=True)  # pw other999", tmp_path)
    c = _fp_for(test_id, 'q = """SELECT secret\nhunter2"""', tmp_path)
    d = _fp_for(test_id, 'subprocess.call("mysql -p hunter2", shell=False)', tmp_path)
    assert a == b == c == d


def test_same_check_twice_in_one_function_differs_by_occurrence(tmp_path: Path) -> None:
    import json

    (tmp_path / "app.py").write_text(
        "def f(a, b):\n    call(a, shell=True)\n    call(b, shell=True)\n"
    )
    base = json.loads(fixture("two.json"))["results"][1]
    items = [
        {
            **base,
            "test_id": "B602",
            "filename": str(tmp_path / "app.py"),
            "line_number": n,
            "line_range": [n],
            "issue_text": "x",
        }
        for n in (2, 3)
    ]
    found = BanditAdapter().parse(json.dumps({"results": items}).encode(), tmp_path)
    assert len({f.fingerprint for f in found}) == 2


def test_sources_name_the_bandit_check(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SOURCE)
    assert [f.sources for f in parse_in(tmp_path)] == [
        ["bandit:B404"],
        ["bandit:B602"],
        ["bandit:B506"],
        ["bandit:B602"],
    ]


def test_bandit_default_excludes_are_kept(tmp_path: Path) -> None:
    tool = ToolInfo("bandit", Path(sys.executable), "1.9.4", False)
    args = BanditAdapter(exclude=["vendor/*"], skip_dirs=["tests"]).command(
        tool, tmp_path, tmp_path
    )
    patterns = args[args.index("-x") + 1].split(",")
    for name in (".svn", "CVS", ".bzr", ".hg", ".git", "__pycache__", ".tox", ".eggs", "*.egg"):
        assert f"*/{name}/*" in patterns
    assert f"{tmp_path}/tests/*" in patterns and f"{tmp_path}/vendor/*" in patterns
