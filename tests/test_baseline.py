import json
from dataclasses import replace
from datetime import date
from pathlib import Path

import pytest
from conftest import make_finding

from trustbutaudit.baseline import (
    Baseline,
    BaselineEntry,
    BaselineResult,
    accept,
    apply_baseline,
    load_baseline,
    save_baseline,
    scanner_for_id,
)
from trustbutaudit.findings import Finding

TODAY = date(2026, 12, 20)
_HEAD = '{"version": 1, "checks": {}, "entries": [{"fingerprint": "x", "id": "a", "path": "p", '
ENTRY_BAD_DATE = _HEAD + '"reason": "r", "expires": "not-a-date"}]}'
ENTRY_INT_DATE = _HEAD + '"reason": "r", "expires": 5}]}'


def entry_for(f: Finding, expires: date | None = None) -> BaselineEntry:
    return BaselineEntry(f.fingerprint, f.id, f.location.path, "existing", None, expires)


def baseline_with(
    *fs: Finding, expires: date | None = None, checks: dict[str, int] | None = None
) -> Baseline:
    return Baseline(
        1, checks if checks is not None else {"PD001": 1}, [entry_for(f, expires) for f in fs]
    )


def run(
    findings: list[Finding],
    baseline: Baseline | None,
    versions: dict[str, int] | None = None,
    failed: set[str] | None = None,
    previous: Baseline | None = None,
) -> BaselineResult:
    return apply_baseline(
        findings,
        baseline,
        versions if versions is not None else {"PD001": 1},
        TODAY,
        failed or set(),
        lambda e: scanner_for_id(e.id),
        previous,
    )


def status_of(f: Finding, b: Baseline | None, **kw: object) -> str:
    return run([f], b, **kw).findings[0].status  # type: ignore[arg-type]


def test_in_baseline_is_accepted() -> None:
    f = make_finding()
    assert status_of(f, baseline_with(f)) == "accepted"


def test_not_in_baseline_is_new() -> None:
    assert status_of(make_finding(), baseline_with()) == "new"


def test_newer_check_version_is_new_check() -> None:
    assert status_of(make_finding(), baseline_with(checks={"PD001": 0})) == "new_check"


def test_check_missing_from_baseline_counts_as_version_zero() -> None:
    assert status_of(make_finding(), baseline_with(checks={})) == "new_check"


def test_same_check_version_is_new() -> None:
    assert status_of(make_finding(), baseline_with(checks={"PD001": 1})) == "new"


def test_foreign_id_is_never_new_check() -> None:
    f = replace(make_finding(), id="SECRET", fingerprint="v1:s")
    assert status_of(f, baseline_with(checks={})) == "new"


def test_expired_entry() -> None:
    f = make_finding()
    assert status_of(f, baseline_with(f, expires=date(2026, 1, 1))) == "expired"


def test_entry_expiring_today_is_still_accepted() -> None:
    f = make_finding()
    assert status_of(f, baseline_with(f, expires=TODAY)) == "accepted"


def test_entry_matching_nothing_is_fixed() -> None:
    f = make_finding()
    assert run([], baseline_with(f)).fixed == [entry_for(f)]


def test_failed_scanner_keeps_entries_not_fixed() -> None:
    f = make_finding()
    assert run([], baseline_with(f), failed={"privacy"}).fixed == []


def test_failed_other_scanner_does_not_hide_fixed() -> None:
    f = make_finding()
    assert run([], baseline_with(f), failed={"trivy"}).fixed == [entry_for(f)]


def test_no_baseline_means_all_new() -> None:
    f = replace(make_finding(), status="accepted")
    r = run([f], None)
    assert [x.status for x in r.findings] == ["new"]
    assert r.fixed == [] and r.newly_accepted == []


def test_input_findings_are_not_changed() -> None:
    f = make_finding()
    run([f], baseline_with(f))
    assert f.status == "new"


def test_entries_added_since_previous_are_reported() -> None:
    a = make_finding()
    b = replace(a, fingerprint="v1:b")
    c = replace(a, fingerprint="v1:c")
    r = run([a, b, c], baseline_with(a, b, c), previous=baseline_with(a))
    assert sorted(e.fingerprint for e in r.newly_accepted) == ["v1:b", "v1:c"]


def test_accept_needs_reason_and_unique_prefix() -> None:
    a = make_finding()
    b = replace(a, fingerprint="v1:9f3d", id="PD002")
    base = baseline_with()
    with pytest.raises(ValueError, match="reason"):
        accept(base, "v1:9f2", "  ", None, [a, b])
    with pytest.raises(ValueError, match="No finding"):
        accept(base, "v1:zz", "ok", None, [a, b])
    with pytest.raises(ValueError, match="matches 2"):
        accept(base, "v1:9f", "ok", None, [a, b])
    with pytest.raises(ValueError):
        accept(base, "", "ok", None, [a, b])
    out = accept(base, "v1:9f2", "known, fix in Q1", date(2027, 3, 1), [a, b])
    assert out.entries == [
        BaselineEntry(
            "v1:9f2c", "PD001", "support/views.py", "known, fix in Q1", None, date(2027, 3, 1)
        )
    ]
    assert base.entries == []


def test_accept_same_finding_twice_replaces_entry() -> None:
    a = make_finding()
    once = accept(baseline_with(), "v1:9f2c", "first", None, [a])
    twice = accept(once, "v1:9f2c", "second", None, [a])
    assert [e.reason for e in twice.entries] == ["second"]


def test_save_load_round_trip_is_byte_stable(tmp_path: Path) -> None:
    a = make_finding()
    b = replace(a, fingerprint="v1:0001", id="PD002")
    base = Baseline(1, {"PD002": 1, "PD001": 1}, [entry_for(a), entry_for(b, date(2027, 1, 31))])
    p = tmp_path / ".trustbutaudit" / "baseline.json"
    save_baseline(base, p)
    first = p.read_bytes()
    loaded = load_baseline(p)
    assert loaded is not None
    save_baseline(loaded, p)
    assert p.read_bytes() == first
    assert first.endswith(b"}\n")
    lines = first.decode().splitlines()
    assert sum('"fingerprint"' in line for line in lines) == 2
    assert (
        json.loads(first)["entries"][0]["fingerprint"] == "v1:9f2c"
    )  # path "support/views.py" same; id PD001 < PD002
    assert '"expires": "2027-01-31"' in first.decode()


def test_missing_file_is_none(tmp_path: Path) -> None:
    assert load_baseline(tmp_path / "nope.json") is None


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        "[]",
        '{"version": 2, "checks": {}, "entries": []}',
        '{"version": 1, "checks": [], "entries": []}',
        '{"version": 1, "checks": {"PD001": "1"}, "entries": []}',
        '{"version": 1, "checks": {}, "entries": {}}',
        '{"version": 1, "checks": {}, "entries": [5]}',
        '{"version": 1, "checks": {}, "entries": [{"fingerprint": "x"}]}',
        ENTRY_BAD_DATE,
        ENTRY_INT_DATE,
    ],
)
def test_bad_file_raises_value_error_naming_file(tmp_path: Path, text: str) -> None:
    p = tmp_path / "baseline.json"
    p.write_text(text)
    with pytest.raises(ValueError, match="baseline.json"):
        load_baseline(p)


def test_scanner_for_id() -> None:
    assert scanner_for_id("SECRET") == "gitleaks"
    assert scanner_for_id("BANDIT-B105") == "bandit"
    assert scanner_for_id("PD001") == "privacy"
    assert scanner_for_id("AI003") == "privacy"
    assert scanner_for_id("CVE-2024-1") == "trivy"
    assert scanner_for_id("AVD-AWS-0001") == "trivy"


def test_aliases_round_trip_through_save_and_load(tmp_path: Path) -> None:
    e = BaselineEntry("v1:s", "SECRET", "a.py", "r", None, None, ["v1:z", "v1:b"])
    p = tmp_path / "baseline.json"
    save_baseline(Baseline(1, {}, [e, entry_for(make_finding())]), p)
    first = p.read_bytes()
    loaded = load_baseline(p)
    assert loaded is not None
    assert [x.aliases for x in loaded.entries] == [["v1:b", "v1:z"], []]
    assert b'"aliases"' in first and first.count(b'"aliases"') == 1
    save_baseline(loaded, p)
    assert p.read_bytes() == first


def test_bad_aliases_raise(tmp_path: Path) -> None:
    p = tmp_path / "baseline.json"
    p.write_text(ENTRY_INT_DATE.replace('"expires": 5', '"aliases": [1]'))
    with pytest.raises(ValueError, match="aliases"):
        load_baseline(p)
