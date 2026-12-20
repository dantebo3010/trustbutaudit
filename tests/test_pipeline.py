from dataclasses import replace

from conftest import make_finding

from trustbutaudit.findings import Finding, Location
from trustbutaudit.pipeline import merge, rank


def at(f: Finding, path: str, line: int) -> Finding:
    return replace(f, location=Location(path, line, line))


def test_same_fingerprint_is_one_finding() -> None:
    a = make_finding()
    b = replace(a, sources=["other:X"], severity="critical")
    out = merge([a, b])
    assert len(out) == 1
    assert out[0].severity == "critical"
    assert out[0].sources == ["opengrep:PD001", "other:X"]


def test_merge_same_line_two_tools_keeps_both_sources_and_higher_severity() -> None:
    a = replace(make_finding(), sources=["opengrep:PD001"], severity="medium", confidence="high")
    b = replace(
        a, id="X1", fingerprint="v1:other", sources=["bandit:B1"], severity="high", confidence="low"
    )
    out = merge([a, b])
    assert len(out) == 1
    assert out[0].sources == ["opengrep:PD001", "bandit:B1"]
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
