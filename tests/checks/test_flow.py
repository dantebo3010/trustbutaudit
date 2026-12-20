"""Unit tests for the one-function personal data flow detector."""

import json
from pathlib import Path

import pytest

from trustbutaudit import flow
from trustbutaudit.adapters.privacy import PrivacyAdapter
from trustbutaudit.checks import CHECKS
from trustbutaudit.findings import Finding
from trustbutaudit.flow import detect, detect_with_incomplete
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
    # A listed sanitizer wins even over a call that would pass data on.
    passed_on = "def f(c):\n    logger.info(str(c.phone))\n"
    assert lines(scan(tmp_path, passed_on)) == [("PD001", 2)]
    assert scan(tmp_path, passed_on, ["builtins.str"]) == []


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


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"{}",
        b"[]",
        b'{"findings": {}}',
        b'{"findings": [1]}',
        b'{"findings": [{"id": "PD001"}]}',
        b'{"findings": [], "incomplete": "x"}',
    ],
)
def test_adapter_parse_rejects_bad_input(raw: bytes) -> None:
    adapter = PrivacyAdapter(sanitizers=[], exclude=[], extra={}, ignore=[])
    with pytest.raises(ValueError):
        adapter.parse(raw, Path("/repo"))


@pytest.mark.parametrize(
    "line",
    [
        "cust = Customer.objects.get(email=c.email)\n    logger.info('found %s', cust.id)",
        "ok = send_sms(c.phone)\n    logger.info('sent ok=%s', ok)",
        "logger.info('n %d', Customer.objects.filter(email=c.email).count())",
        "logger.info('key %s', hash(c.email))",
        "logger.info('x %s', helper(name=c.email))",
    ],
)
def test_unknown_call_results_are_clean(tmp_path: Path, line: str) -> None:
    assert scan(tmp_path, f"def f(c):\n    {line}\n") == []


@pytest.mark.parametrize(
    "line",
    [
        "logger.info('x %s', c.phone)",
        "logger.info(c.phone.strip().lower())",
        "logger.info(str(c.phone))",
        "logger.info('{}'.format(c.phone))",
        "logger.info('{p}'.format(p=c.phone))",
        "logger.info(', '.join([c.phone]))",
        "logger.info(json.dumps({'e': c.email}))",
        "logger.info('%s', *[c.phone])",
        "client.chat.completions.create(messages=[{'content': c.email}])",
    ],
)
def test_builders_and_direct_args_carry(tmp_path: Path, line: str) -> None:
    assert len(scan(tmp_path, f"def f(c):\n    {line}\n")) == 1


def test_recursion_error_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_run = flow._FileScan.run

    def run(self: flow._FileScan) -> list[flow._Hit]:
        if self.path == "deep.py":
            raise RecursionError
        return real_run(self)

    monkeypatch.setattr(flow._FileScan, "run", run)
    (tmp_path / "deep.py").write_text("def f(c):\n    print(c.phone)\n")
    (tmp_path / "ok.py").write_text("def f(c):\n    print(c.phone)\n")
    index = index_with(("Customer", "phone"))
    findings, incomplete = detect_with_incomplete(index, [], tmp_path, [])
    assert [f.location.path for f in findings] == ["ok.py"]
    assert incomplete == [("deep.py", "too deeply nested to check")]


def test_recursion_error_in_ast_parse_is_incomplete(tmp_path: Path) -> None:
    (tmp_path / "deep.py").write_text("x = 1" + "+1" * 200000 + "\n")
    (tmp_path / "ok.py").write_text("def f(c):\n    print(c.phone)\n")
    index = index_with(("Customer", "phone"))
    findings, incomplete = detect_with_incomplete(index, [], tmp_path, [])
    assert [f.location.path for f in findings] == ["ok.py"]
    assert incomplete == [("deep.py", "too deeply nested to check")]


def test_adapter_parse_exposes_incomplete() -> None:
    adapter = PrivacyAdapter(sanitizers=[], exclude=[], extra={}, ignore=[])
    raw = b'{"findings": [], "incomplete": [["a.py", "too deeply nested to check"]]}'
    assert adapter.parse(raw, Path("/repo")) == []
    assert adapter.incomplete == [("a.py", "too deeply nested to check")]


def test_privacy_parse_reads_model_counts_and_tolerates_their_absence() -> None:
    import json

    a = PrivacyAdapter(sanitizers=[], exclude=[], extra={}, ignore=[])
    root = Path("/work/repo")
    a.parse(json.dumps({"findings": [], "model_classes": 3, "personal_fields": 0}).encode(), root)
    assert (a.model_classes, a.personal_fields) == (3, 0)
    a.parse(json.dumps({"findings": []}).encode(), root)
    assert (a.model_classes, a.personal_fields) == (None, None)
    a.parse(
        json.dumps({"findings": [], "model_classes": True, "personal_fields": -1}).encode(), root
    )
    assert (a.model_classes, a.personal_fields) == (None, None)
