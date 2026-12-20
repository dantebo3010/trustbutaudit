"""Gitleaks adapter tests.

Every "secret" in the fixtures is fake test data (random letters, not a real
credential). `two_leaks.json` is Gitleaks output WITHOUT redaction on purpose:
it really contains the planted values, so these tests prove the parser never
reads them.
"""

import json
from pathlib import Path

import pytest

from trustbutaudit.adapters.gitleaks import GitleaksAdapter
from trustbutaudit.toolchain import ToolInfo

FIXTURES = Path(__file__).parent / "fixtures" / "gitleaks"
TARGET = Path("/work/repo")
PLANTED = ["x9Kq2LmV7pRtZ4wYb8NcJd3HsFa6GuE1", "q7Wn4TzXe2MbVr9LkP5Hd8CsYa3JfG6U"]


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_fixture_really_holds_the_planted_values() -> None:
    raw = fixture("two_leaks.json").decode()
    assert all(value in raw for value in PLANTED)


def test_parses_two_leaks() -> None:
    findings = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)
    assert [f.category for f in findings] == ["secret", "secret"]
    assert all(f.severity == "high" and f.confidence == "high" for f in findings)
    assert all(f.id == "SECRET" for f in findings)
    assert [f.location.line for f in findings] == [1, 2]
    assert all(f.sources == [] and f.trace == [] for f in findings)


def test_secret_value_appears_nowhere() -> None:
    for f in GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET):
        dumped = json.dumps(f.to_dict())
        assert not any(value in dumped for value in PLANTED)


def test_occurrence_is_counted_per_rule_and_path() -> None:
    a, b = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)
    assert a.fingerprint != b.fingerprint
    again = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)
    assert [f.fingerprint for f in again] == [a.fingerprint, b.fingerprint]


def test_fix_text() -> None:
    f = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)[0]
    assert f.fix == (
        "Remove it from the code, then replace (rotate) the secret: it is already exposed."
    )


def test_empty_output_is_no_findings() -> None:
    assert GitleaksAdapter().parse(fixture("empty.json"), TARGET) == []


def test_cut_off_output_raises() -> None:
    with pytest.raises(ValueError):
        GitleaksAdapter().parse(fixture("cut_off.json"), TARGET)


def test_paths_are_relative_to_target() -> None:
    raw = json.dumps(
        [
            {
                "RuleID": "private-key",
                "Description": "Identified a Private Key.",
                "StartLine": 3,
                "EndLine": 5,
                "File": "/work/repo/src/keys.pem",
            }
        ]
    ).encode()
    (f,) = GitleaksAdapter().parse(raw, TARGET)
    assert f.location.path == "src/keys.pem"
    assert (f.location.line, f.location.end_line) == (3, 5)


def test_command_redacts_and_writes_report_to_out_dir(tmp_path: Path) -> None:
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    args = GitleaksAdapter().command(tool, TARGET, tmp_path)
    assert args[:2] == ["/bin/gitleaks", "dir"]
    assert "--redact" in args
    assert "--verbose" not in args and "-v" not in args
    assert args[args.index("--report-path") + 1] == str(tmp_path / "output")


def test_repo_settings_are_overridden(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitleaks.toml").write_text("")
    (repo / ".gitleaksignore").write_text("conf.py:aws-access-token:1\n")
    out = tmp_path / "out"
    out.mkdir()
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    adapter = GitleaksAdapter()
    args = adapter.command(tool, repo, out)
    config = Path(args[args.index("--config") + 1])
    assert config.parent == out and "useDefault = true" in config.read_text()
    ignore = Path(args[args.index("--gitleaks-ignore-path") + 1])
    assert ignore.parent == out and ignore.read_text() == ""
    source = args[2]
    assert source.startswith(str(out)) and Path(source).resolve() == repo.resolve()
    raw = json.dumps(
        [{"RuleID": "r", "Description": "d", "StartLine": 1, "File": f"{out}/src/a/b.py"}]
    ).encode()
    assert adapter.parse(raw, repo)[0].location.path == "a/b.py"
