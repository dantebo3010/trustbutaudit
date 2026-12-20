import json
import re
from datetime import date

from scan_helpers import finding, missing, report

from trustbutaudit.baseline import BaselineEntry
from trustbutaudit.reporters import FOOTER
from trustbutaudit.reporters.json_report import render_json
from trustbutaudit.reporters.terminal import render_terminal
from trustbutaudit.runner import ScannerError
from trustbutaudit.text import clean

BANNED = re.compile(r"\bcompliant\b|compliance score|\bviolat", re.IGNORECASE)


def full_report():  # type: ignore[no-untyped-def]
    return report(
        findings=[
            finding("SECRET", "critical", "high", "config/settings.py", 22, category="secret"),
            finding("PD001", "high", "medium", "bookings/views.py", 41),
            finding("BANDIT-B101", "low", "low", "app.py", 9, category="code"),
            finding(
                "CVE-2024-1",
                "high",
                "high",
                "requirements.txt",
                1,
                category="dependency",
                message="examplelib uses 100% of the CPU (CVE-2024-1)",
            ),
        ],
        errors=[ScannerError("trivy", "crashed", "exit code 2: boom")],
        newly_accepted=[BaselineEntry("v1:aa", "PD002", "ai.py", "vendor contract signed")],
        coverage=["Secrets: checked (gitleaks 8.30.1)"],
        not_parsed=[("broken.py", "syntax error")],
        repo_scanner_settings=[".gitleaks.toml"],
        tool_versions={"gitleaks": "8.30.1"},
    )


def test_report_has_footer_and_no_banned_words() -> None:
    r = full_report()
    for out in (render_terminal(r, False), render_json(r)):
        assert FOOTER in out
        assert not BANNED.search(out)
    assert "%" not in render_terminal(r, False)
    # JSON keeps scanner text as it is.
    assert "100% of the CPU" in render_json(r)


def test_footer_is_verbatim_and_last_line() -> None:
    assert FOOTER == "Flags points to review. Not legal advice and not proof of compliance."
    assert render_terminal(full_report(), False).rstrip("\n").splitlines()[-1] == FOOTER
    assert json.loads(render_json(full_report()))["footer"] == FOOTER


def test_low_confidence_hidden_unless_all() -> None:
    r = full_report()
    hidden = render_terminal(r, False)
    assert "BANDIT-B101" not in hidden
    assert "1 low-confidence finding hidden" in hidden and "--all" in hidden
    shown = render_terminal(r, True)
    assert "BANDIT-B101" in shown and "hidden" not in shown
    # JSON is for machines: it always has every finding.
    ids = [f["id"] for f in json.loads(render_json(r))["findings"]]
    assert "BANDIT-B101" in ids


def test_new_findings_listed_with_header_counts() -> None:
    out = render_terminal(full_report(), False)
    first = out.splitlines()[0]
    assert first.startswith("3 new issues")
    assert out.index("CRITICAL") < out.index("config/settings.py:22")
    assert "bookings/views.py:41" in out and "PD001" in out


def test_accepted_findings_counted_not_listed() -> None:
    r = report(findings=[finding(status="accepted"), finding("PD002", fp="v1:b")])
    out = render_terminal(r, False)
    assert out.splitlines()[0] == "1 new issue. 1 accepted earlier."
    assert "PD001" not in out


def test_new_check_and_expired_are_shown() -> None:
    r = report(
        findings=[finding(status="new_check"), finding("PD002", fp="v1:x", status="expired")]
    )
    out = render_terminal(r, False)
    assert "1 from a newer check" in out and "baseline update" in out
    assert "expired" in out.lower()


def test_newly_accepted_with_reasons() -> None:
    out = render_terminal(full_report(), False)
    assert "This change accepts 1 new finding" in out
    assert "vendor contract signed" in out
    assert "This change accepts" not in render_terminal(report(), False)


def test_coverage_names_what_was_not_checked() -> None:
    out = render_terminal(full_report(), False)
    assert "Not checked" in out and "trivy" in out and "boom" in out
    assert "Coverage" in out and "Secrets: checked" in out
    assert "broken.py" in out and "syntax error" in out


def test_hostile_file_names_are_cleaned() -> None:
    hostile = "a\x1b[31mb c é.py"
    r = report(
        findings=[finding(path=hostile, message="bad \x1b]0;title\x07 \u202emsg")],
        not_parsed=[(hostile, "syntax error")],
        errors=[ScannerError("bandit", "crashed", "exit 1: \x1b[2Jcleared")],
    )
    out = render_terminal(r, False)
    assert "\x1b" not in out and "\u202e" not in out and "\x07" not in out
    assert "ab c é.py" in out
    js = render_json(r)
    assert "\\u001b" not in js and "\x1b" not in js and "\\u202e" not in js


def test_clean_removes_control_characters() -> None:
    assert clean("a\x1b[31mb c é.py") == "ab c é.py"
    assert clean("x\x1b]8;;http://evil\x1b\\y") == "xy"
    assert clean("tab\there\nnew\x00\x7f") == "tabherenew"
    assert clean("left\u202eright\u200b") == "leftright"
    assert clean("plain text: ok") == "plain text: ok"


def test_repo_scanner_settings_are_mentioned_in_report() -> None:
    out = render_terminal(full_report(), False)
    assert ".gitleaks.toml" in out and "not used by this scan" in out
    assert "# nosec" in out and "gitleaks:allow" in out


def test_header_says_incomplete_when_required_scanner_did_not_run() -> None:
    r = report(errors=[missing("trivy")], required={"trivy", "gitleaks"})
    assert "Incomplete scan: trivy did not run." in render_terminal(r, False).splitlines()[0]
    r = report(errors=[missing("trivy")], required={"gitleaks"})
    assert "Incomplete" not in render_terminal(r, False)


def test_json_report_shape() -> None:
    r = full_report()
    r.fixed = [BaselineEntry("v1:f", "PD001", "old.py", "existing", expires=date(2027, 1, 31))]
    data = json.loads(render_json(r))
    assert data["schema_version"] == 1
    for key in (
        "findings",
        "errors",
        "fixed",
        "newly_accepted",
        "coverage",
        "not_parsed",
        "repo_scanner_settings",
        "tool_versions",
        "footer",
    ):
        assert key in data
    assert data["errors"] == [
        {"scanner": "trivy", "kind": "crashed", "detail": "exit code 2: boom"}
    ]
    assert data["fixed"][0]["expires"] == "2027-01-31"
    assert data["newly_accepted"][0]["reason"] == "vendor contract signed"
    assert data["not_parsed"] == [{"path": "broken.py", "reason": "syntax error"}]
    assert data["findings"][0]["location"]["path"] == "config/settings.py"


def test_not_blocking_advisories_are_a_warning() -> None:
    dep = finding("CVE-1", category="dependency", fp="v1:dep", path="requirements.txt")
    r = report(findings=[dep], not_blocking=["v1:dep"])
    out = render_terminal(r, False)
    assert "does not block" in out or "do not block" in out


def test_clean_scan_says_so() -> None:
    out = render_terminal(report(), False)
    assert out.splitlines()[0] == "0 new issues."
    assert out.rstrip().endswith(FOOTER)


def test_errors_alone_are_listed_even_without_findings() -> None:
    out = render_terminal(report(errors=[missing("gitleaks")]), False)
    assert "gitleaks" in out and "not installed" in out
