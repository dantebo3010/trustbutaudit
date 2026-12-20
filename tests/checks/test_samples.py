"""PD001 and PD002 against the bad and good samples.

The detector is our own Python code, so no external scanner is needed and
these tests are not marked integration.
"""

import re
import sys
from pathlib import Path

import pytest

from trustbutaudit.adapters.privacy import PrivacyAdapter
from trustbutaudit.findings import Finding
from trustbutaudit.flow import detect
from trustbutaudit.personal_data import build_index, load_vocab
from trustbutaudit.runner import run_all
from trustbutaudit.toolchain import ToolInfo

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "checks"
SANITIZERS = ["mask_phone"]
_EXPECT = re.compile(r"#\s*expect:\s*(PD\d{3})")


def expected_lines(root: Path, check: str) -> set[tuple[str, int]]:
    found: set[tuple[str, int]] = set()
    for path in sorted(root.rglob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = _EXPECT.search(line)
            if match and match.group(1) == check:
                found.add((path.relative_to(root).as_posix(), number))
    return found


def scan_samples(check: str) -> list[Finding]:
    root = SAMPLES / check
    index = build_index(root, load_vocab(), {}, set(), [])
    return detect(index, SANITIZERS, root, [])


@pytest.mark.parametrize("check", ["PD001", "PD002"])
def test_samples_match_expectations(check: str) -> None:
    root = SAMPLES / check
    expected = expected_lines(root, check)
    assert expected, "samples must mark at least one expected line"
    findings = scan_samples(check)
    found = {(f.location.path, f.location.line) for f in findings if f.id == check}
    assert found == expected
    assert not any(f.location.path.startswith("good/") for f in findings)


@pytest.mark.parametrize("check", ["PD001", "PD002"])
def test_samples_through_adapter_and_runner(check: str) -> None:
    root = SAMPLES / check
    adapter = PrivacyAdapter(sanitizers=SANITIZERS, exclude=[], extra={}, ignore=[])
    tool = ToolInfo("python", Path(sys.executable), sys.version.split()[0], True)
    result = run_all([(adapter, tool)], root, timeout=120)
    assert result.errors == []
    assert result.ran == ["privacy"]
    found = {(f.location.path, f.location.line) for f in result.findings if f.id == check}
    assert found == expected_lines(root, check)
    direct = sorted(f.fingerprint for f in scan_samples(check))
    assert sorted(f.fingerprint for f in result.findings) == direct
