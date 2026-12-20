"""Trivy adapter tests. Fixtures are real Trivy 0.77.0 output."""

import json
from pathlib import Path

import pytest

from trustbutaudit.adapters.trivy import TRIVY_SEVERITY, TrivyAdapter
from trustbutaudit.findings import Finding
from trustbutaudit.toolchain import ToolInfo

FIXTURES = Path(__file__).parent / "fixtures" / "trivy"
TARGET = Path("/work/repo")


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def parsed(category: str) -> list[Finding]:
    found = TrivyAdapter().parse(fixture("deps.json"), TARGET)
    return [f for f in found if f.category == category]


def test_areas_and_exit_codes() -> None:
    assert TrivyAdapter().areas == ("deps", "misconfig")
    assert TrivyAdapter().ok_exit_codes == frozenset({0})


def test_trivy_dependency_finding_fields() -> None:
    deps = parsed("dependency")
    assert len(deps) == 11
    f = next(d for d in deps if d.advisory == "CVE-2019-10906")
    assert f.package == "jinja2" and f.installed_version == "2.10"
    assert f.fixed_version == "2.10.1"
    assert f.location.path == "requirements.txt"
    assert f.id == "CVE-2019-10906" and f.severity == "high" and f.confidence == "high"
    assert "2.10.1" in f.fix


def test_trivy_severity_table() -> None:
    assert TRIVY_SEVERITY == {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "UNKNOWN": "low",
    }


def test_trivy_misconfig_has_config_fingerprint() -> None:
    from trustbutaudit.fingerprint import config_fingerprint

    mis = parsed("misconfig")
    assert sorted(f.id for f in mis) == ["DS-0002", "DS-0026"]
    root = next(f for f in mis if f.id == "DS-0002")
    assert root.location.path == "Dockerfile"
    assert root.severity == "high"
    assert root.fingerprint == config_fingerprint("DS-0002", "Dockerfile", "")
    assert root.package is None and root.advisory is None


def test_dependency_fingerprint_is_stable_and_distinct() -> None:
    first = [f.fingerprint for f in parsed("dependency")]
    assert first == [f.fingerprint for f in parsed("dependency")]
    assert len(set(first)) == len(first)


def test_trivy_command_disables_secret_scanning(tmp_path: Path) -> None:
    tool = ToolInfo("trivy", Path("/bin/trivy"), "0.77.0", False)
    args = TrivyAdapter().command(tool, TARGET, tmp_path)
    assert "secret" not in " ".join(args)
    assert args[args.index("--scanners") + 1] == "vuln,misconfig"
    assert args[args.index("--output") + 1] == str(tmp_path / "output")
    assert args[args.index("--format") + 1] == "json"
    assert "--exit-code" not in args and args[-1] == str(TARGET)


def test_empty_output_is_no_findings() -> None:
    assert TrivyAdapter().parse(fixture("empty.json"), TARGET) == []


def test_cut_off_outputs_raise() -> None:
    with pytest.raises(ValueError):
        TrivyAdapter().parse(fixture("cut_off.json"), TARGET)
    with pytest.raises(ValueError):
        TrivyAdapter().parse(b'["not", "a", "report"]', TARGET)


def test_unknown_severity_is_low() -> None:
    raw = json.loads(fixture("deps.json"))
    raw["Results"][0]["Vulnerabilities"][0]["Severity"] = "UNKNOWN"
    found = TrivyAdapter().parse(json.dumps(raw).encode(), TARGET)
    assert found[0].severity == "low"


def test_repo_trivy_settings_are_not_loaded(tmp_path: Path) -> None:
    tool = ToolInfo("trivy", Path("/bin/trivy"), "0.77.0", False)
    args = TrivyAdapter().command(tool, tmp_path, tmp_path)
    assert args[args.index("--config") + 1] == ""
    assert args[args.index("--ignorefile") + 1] == ""


def test_sources_name_the_advisory_or_check() -> None:
    for f in parsed("dependency"):
        assert f.sources == [f"trivy:{f.advisory}"]
    for f in parsed("misconfig"):
        assert f.sources == [f"trivy:{f.id}"]
