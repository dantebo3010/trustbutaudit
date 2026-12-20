from dataclasses import replace
from datetime import date
from pathlib import Path

from conftest import make_finding

from trustbutaudit.baseline import Baseline, BaselineEntry, accept, apply_baseline, scanner_for_id
from trustbutaudit.findings import Finding, Location
from trustbutaudit.pipeline import merge, rank

TODAY = date(2026, 12, 20)


def at(f: Finding, path: str, line: int) -> Finding:
    return replace(f, location=Location(path, line, line))


def test_same_fingerprint_is_one_finding() -> None:
    a = make_finding()
    b = replace(a, sources=["other:X"], severity="critical")
    out = merge([a, b])
    assert len(out) == 1
    assert out[0].severity == "critical"
    assert out[0].sources == ["opengrep:PD001", "other:X"]
    assert out[0].aliases == []


def test_merge_same_line_two_tools_keeps_both_sources_and_higher_severity() -> None:
    a = replace(make_finding(), sources=["opengrep:PD001"], severity="medium", confidence="high")
    b = replace(
        a, id="X1", fingerprint="v1:other", sources=["bandit:B1"], severity="high", confidence="low"
    )
    out = merge([a, b])
    assert len(out) == 1
    assert out[0].sources == ["bandit:B1", "opengrep:PD001"]
    assert (out[0].severity, out[0].confidence) == ("high", "high")


def test_same_tool_same_line_stays_separate() -> None:
    a = make_finding()
    b = replace(a, id="PD002", fingerprint="v1:other")
    assert len(merge([a, b])) == 2


def test_different_category_or_line_stays_separate() -> None:
    a = replace(make_finding(), sources=["x:1"])
    b = replace(a, fingerprint="v1:b", sources=["y:1"], category="code")
    c = replace(at(a, "support/views.py", 59), fingerprint="v1:c", sources=["y:1"])
    assert len(merge([a, b, c])) == 3


def test_secret_beats_bandit_password_finding() -> None:
    secret = replace(
        make_finding(), id="SECRET", fingerprint="v1:s", category="secret", sources=["gitleaks:aws"]
    )
    bandit = replace(
        make_finding(),
        id="BANDIT-B105",
        fingerprint="v1:b",
        category="code",
        severity="critical",
        sources=["bandit:B105"],
    )
    for order in ([secret, bandit], [bandit, secret]):
        out = merge(order)
        assert len(out) == 1
        assert out[0].id == "SECRET" and out[0].category == "secret"
        assert sorted(out[0].sources) == ["bandit:B105", "gitleaks:aws"]
        assert out[0].severity == "critical"


def test_secret_and_bandit_on_different_lines_stay_separate() -> None:
    secret = replace(make_finding(), id="SECRET", fingerprint="v1:s", category="secret")
    bandit = replace(
        at(make_finding(), "support/views.py", 70), id="BANDIT-B105", fingerprint="v1:b"
    )
    assert len(merge([secret, bandit])) == 2


def test_empty_sources_use_scanner_of_id() -> None:
    secret = replace(make_finding(), id="SECRET", fingerprint="v1:s", category="secret", sources=[])
    bandit = replace(
        make_finding(), id="BANDIT-B101", fingerprint="v1:b", category="secret", sources=[]
    )
    assert len(merge([secret, bandit])) == 1


def test_same_advisory_in_two_lockfiles_stays_separate() -> None:
    a = replace(
        make_finding(), id="CVE-1", category="dependency", fingerprint="v1:a", sources=["trivy:x"]
    )
    b = replace(at(a, "other/lock.txt", 0), fingerprint="v1:b")
    assert len(merge([a, b])) == 2


def test_rank_order() -> None:
    base = make_finding()
    new_low = replace(base, fingerprint="1", severity="low", status="new")
    acc_crit = replace(base, fingerprint="2", severity="critical", status="accepted")
    new_high_med = replace(
        base, fingerprint="3", severity="high", confidence="medium", status="new"
    )
    new_high_hi = replace(
        base, fingerprint="4", severity="high", confidence="high", status="expired"
    )
    new_high_hi_a = at(
        replace(base, fingerprint="5", severity="high", confidence="high"), "a.py", 1
    )
    out = rank([acc_crit, new_low, new_high_med, new_high_hi, new_high_hi_a])
    assert [f.fingerprint for f in out] == ["5", "4", "3", "1", "2"]


def _secret_and_bandit() -> tuple[Finding, Finding]:
    secret = replace(
        make_finding(), id="SECRET", fingerprint="v1:s", category="secret", sources=["gitleaks:aws"]
    )
    bandit = replace(
        make_finding(),
        id="BANDIT-B105",
        fingerprint="v1:b",
        category="code",
        sources=["bandit:B105"],
    )
    return secret, bandit


def test_merge_is_identical_for_both_input_orders_and_keeps_alias() -> None:
    secret, bandit = _secret_and_bandit()
    assert merge([secret, bandit]) == merge([bandit, secret])
    assert merge([secret, bandit])[0].aliases == ["v1:b"]
    a = replace(make_finding(), sources=["opengrep:PD001"], severity="high")
    b = replace(a, id="X1", fingerprint="v1:other", sources=["bandit:B1"])
    assert merge([a, b]) == merge([b, a])
    assert merge([a, b])[0].id == "X1"  # same severity and confidence: tool name "bandit" first


def test_higher_severity_wins_regardless_of_order() -> None:
    a = replace(make_finding(), sources=["opengrep:PD001"], severity="low")
    b = replace(a, id="X1", fingerprint="v1:other", sources=["bandit:B1"], severity="high")
    assert merge([a, b])[0].id == "X1" and merge([b, a])[0].id == "X1"


def test_baseline_survives_a_second_scanner_firing_and_stopping() -> None:
    secret, bandit = _secret_and_bandit()
    merged = merge([secret, bandit])
    # Scenario 1: bandit was accepted alone; gitleaks now fires too.
    old = Baseline(1, {}, [BaselineEntry("v1:b", "BANDIT-B105", "support/views.py", "r")])
    r = apply_baseline(merged, old, {}, TODAY, set(), lambda e: scanner_for_id(e.id))
    assert [f.status for f in r.findings] == ["accepted"] and r.fixed == []
    # Scenario 2: baseline holds the merged finding; only bandit fires now.
    saved = accept(Baseline(1, {}, []), "v1:s", "r", None, merged)
    assert saved.entries[0].aliases == ["v1:b"]
    r = apply_baseline([bandit], saved, {}, TODAY, set(), lambda e: scanner_for_id(e.id))
    assert [f.status for f in r.findings] == ["accepted"] and r.fixed == []
    # And with only the secret firing.
    r = apply_baseline([secret], saved, {}, TODAY, set(), lambda e: scanner_for_id(e.id))
    assert [f.status for f in r.findings] == ["accepted"] and r.fixed == []


def test_overlapping_entries_are_all_matched_never_falsely_fixed() -> None:
    secret, bandit = _secret_and_bandit()
    merged = merge([secret, bandit])
    entries = [
        BaselineEntry("v1:b", "BANDIT-B105", "support/views.py", "r"),
        BaselineEntry("v1:s", "SECRET", "support/views.py", "r", aliases=["v1:b"]),
    ]
    for order in (entries, entries[::-1]):
        base = Baseline(1, {}, list(order))
        for found in (merged, [bandit]):
            r = apply_baseline(found, base, {}, TODAY, set(), lambda e: scanner_for_id(e.id))
            assert r.fixed == []
            assert [f.status for f in r.findings] == ["accepted"]


def test_overlap_status_expired_only_when_no_live_entry() -> None:
    secret, bandit = _secret_and_bandit()
    merged = merge([secret, bandit])
    old = date(2026, 1, 1)
    both = [
        BaselineEntry("v1:b", "BANDIT-B105", "p", "r", expires=old),
        BaselineEntry("v1:s", "SECRET", "p", "r", aliases=["v1:b"]),
    ]
    r = apply_baseline(merged, Baseline(1, {}, both), {}, TODAY, set(), lambda e: "x")
    assert r.findings[0].status == "accepted"
    both[1].expires = old
    r = apply_baseline(merged, Baseline(1, {}, both), {}, TODAY, set(), lambda e: "x")
    assert r.findings[0].status == "expired"


def test_accept_on_merged_finding_replaces_old_bandit_entry() -> None:
    secret, bandit = _secret_and_bandit()
    merged = merge([secret, bandit])
    old = Baseline(1, {}, [BaselineEntry("v1:b", "BANDIT-B105", "support/views.py", "r")])
    out = accept(old, "v1:s", "now both", None, merged)
    assert [e.fingerprint for e in out.entries] == ["v1:s"]


def test_adapter_findings_for_secret_and_b105_merge_with_both_sources() -> None:
    import json

    from trustbutaudit.adapters.bandit import BanditAdapter
    from trustbutaudit.adapters.gitleaks import GitleaksAdapter

    secret_raw = json.dumps(
        [{"RuleID": "generic-api-key", "Description": "d", "StartLine": 2, "File": "a.py"}]
    ).encode()
    bandit_raw = json.dumps(
        {
            "results": [
                {
                    "test_id": "B105",
                    "filename": "a.py",
                    "line_number": 2,
                    "issue_text": "Possible hardcoded password: 'x'",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                }
            ]
        }
    ).encode()
    secret = GitleaksAdapter().parse(secret_raw, Path("."))
    bandit = BanditAdapter().parse(bandit_raw, Path("."))
    for order in (secret + bandit, bandit + secret):
        (out,) = merge(order)
        assert out.id == "SECRET"
        assert out.sources == ["bandit:B105", "gitleaks:generic-api-key"]
