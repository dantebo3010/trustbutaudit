"""Unit tests for the one-function personal data flow detector."""

import json
from pathlib import Path

import pytest

from trustbutaudit.adapters.privacy import PrivacyAdapter
from trustbutaudit.checks import CHECKS
from trustbutaudit.findings import Finding
from trustbutaudit.flow import detect
from trustbutaudit.personal_data import PersonalDataIndex, PersonalField
from trustbutaudit.toolchain import ToolInfo

PD002_MESSAGE = (
    "Personal data reaches an external AI model. Is it needed, and is it covered "
    "by your notice, lawful basis and vendor contract?"
)


def index_with(*pairs: tuple[str, str]) -> PersonalDataIndex:
    return PersonalDataIndex(
        fields=[PersonalField(c, f, "contact", "high", "models.py", 1) for c, f in pairs]
    )


def scan(tmp_path: Path, code: str, sanitizers: list[str] | None = None) -> list[Finding]:
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    index = index_with(("Customer", "phone"), ("Customer", "email"))
    return detect(index, sanitizers or [], tmp_path, [])


def lines(findings: list[Finding]) -> list[tuple[str, int]]:
    return sorted((f.id, f.location.line) for f in findings)


def test_checks_table() -> None:
    for check in ("PD001", "PD002"):
        info = CHECKS[check]
        assert (info.id, info.version, info.category) == (check, 1, "privacy")
        assert (info.severity, info.confidence) == ("high", "medium")
    assert CHECKS["PD002"].message == PD002_MESSAGE
    assert CHECKS["PD001"].message.endswith("?")


def test_sanitizer_stops_flow(tmp_path: Path) -> None:
    code = (
        "def f(c):\n"
        "    safe = utils.mask_phone(c.phone)\n"
        "    logger.info(safe)\n"
        "    logger.info(mask_phone(c.phone))\n"
    )
    assert scan(tmp_path, code, ["mask_phone"]) == []
    assert lines(scan(tmp_path, code)) == [("PD001", 3), ("PD001", 4)]


def test_reassignment_clears_taint(tmp_path: Path) -> None:
    code = "def f(c):\n    x = c.phone\n    x = 'none'\n    logger.info(x)\n"
    assert scan(tmp_path, code) == []


def test_fstring_carries(tmp_path: Path) -> None:
    code = "def f(c):\n    msg = f'call {c.phone}'\n    print(msg)\n"
    assert lines(scan(tmp_path, code)) == [("PD001", 3)]


def test_unknown_field_gives_nothing(tmp_path: Path) -> None:
    code = "def f(c):\n    logger.info(c.email_template)\n    print(c.id)\n"
    assert scan(tmp_path, code) == []


def test_logging_an_id_gives_nothing(tmp_path: Path) -> None:
    code = "def f(c):\n    logger.info('customer %s', c.id)\n"
    assert scan(tmp_path, code) == []


def test_pd002_message_and_sources(tmp_path: Path) -> None:
    code = "def f(c):\n    client.chat.completions.create(messages=[{'content': c.email}])\n"
    [finding] = scan(tmp_path, code)
    assert finding.id == "PD002"
    assert finding.message == PD002_MESSAGE
    assert finding.sources == ["trustbutaudit:PD002"]
    assert finding.data_categories == ["contact"]


def test_findings_carry_trace_and_no_snippet(tmp_path: Path) -> None:
    code = (
        "def notify(c):\n"
        "    raw = c.phone\n"
        "    msg = 'Phone 98765-43210 ' + raw\n"
        "    logger.info(msg)\n"
    )
    [finding] = scan(tmp_path, code)
    assert finding.location.line == 4
    assert finding.trace, "trace must not be empty"
    assert finding.trace[0].line == 2
    assert "Customer.phone" in finding.trace[0].note
    assert finding.trace[-1].line == 4
    assert [t.line for t in finding.trace] == [2, 2, 3, 4]
    text = json.dumps(finding.to_dict())
    for fragment in ("98765", "Phone 98765", "c.phone", "logger.info(msg)", "raw = "):
        assert fragment not in text


def test_fingerprint_counts_repeats(tmp_path: Path) -> None:
    code = "def f(c):\n    print(c.phone)\n    print(c.phone)\n"
    first, second = scan(tmp_path, code)
    assert first.fingerprint != second.fingerprint


def test_skips_tests_and_unparseable(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("def f(c):\n    print(c.phone)\n")
    (tmp_path / "broken.py").write_text("def f(:\n    print(c.phone)\n")
    assert detect(index_with(("Customer", "phone")), [], tmp_path, []) == []


def test_exclude_glob(tmp_path: Path) -> None:
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "a.py").write_text("def f(c):\n    print(c.phone)\n")
    assert detect(index_with(("Customer", "phone")), [], tmp_path, ["vendor"]) == []


def test_adapter_command_writes_config(tmp_path: Path) -> None:
    adapter = PrivacyAdapter(
        sanitizers=["mask_phone"], exclude=["vendor"], extra={"A.b": "contact"}, ignore=["C.d"]
    )
    tool = ToolInfo("python", Path("/usr/bin/python3"), "3", True)
    args = adapter.command(tool, Path("/repo"), tmp_path)
    assert args == ["/usr/bin/python3", "-m", "trustbutaudit.flow", str(tmp_path / "config.json")]
    config = json.loads((tmp_path / "config.json").read_text())
    assert config["root"] == "/repo"
    assert config["output"] == str(tmp_path / "output")
    assert config["sanitizers"] == ["mask_phone"]
    assert config["extra"] == {"A.b": "contact"}
    assert config["ignore"] == ["C.d"]
    assert config["exclude"] == ["vendor"]


@pytest.mark.parametrize("raw", [b"not json", b"{}", b'[{"id": "PD001"}]', b"[1]"])
def test_adapter_parse_rejects_bad_input(raw: bytes) -> None:
    adapter = PrivacyAdapter(sanitizers=[], exclude=[], extra={}, ignore=[])
    with pytest.raises(ValueError):
        adapter.parse(raw, Path("/repo"))
