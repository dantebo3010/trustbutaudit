"""The terminal report (layout from docs/use-cases.md).

Order: a header line with counts, the findings to review (new first), the
findings this change accepts into the baseline, scanners that did not run,
coverage, notes, then FOOTER. Every piece of text from the repository or a
scanner goes through `plain` first.
"""

from trustbutaudit.findings import Finding
from trustbutaudit.reporters import FOOTER, plain
from trustbutaudit.scan import AREA_NAMES, ScanReport

_INDENT = " " * 10
_LIST_LIMIT = 20
_TAGS = {
    "expired": "  [acceptance expired]",
    "new_check": "  [newer check]",
    "accepted": "  [accepted]",
}


def _plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word if n == 1 else (many or word + 's')}"


def _finding_lines(f: Finding) -> list[str]:
    head = (
        f"{f.severity.upper():<9} {plain(f.title):<40} "
        f"{plain(f.location.path)}:{f.location.line}  {plain(f.id)}{_TAGS.get(f.status, '')}"
    )
    lines = [head, _INDENT + plain(f.message)]
    for step in f.trace:
        lines.append(f"{_INDENT}Path: {plain(step.path)}:{step.line} {plain(step.note)}")
    if f.fix:
        lines.append(f"{_INDENT}Fix: {plain(f.fix)}")
    return lines


def render_terminal(report: ScanReport, show_all: bool) -> str:
    waiting = set(report.not_blocking)
    listed: list[Finding] = []
    hidden = 0
    for f in report.findings:
        if f.status == "accepted" and not show_all:
            continue
        if f.confidence == "low" and not show_all:
            hidden += f.status != "accepted"
            continue
        listed.append(f)
    blocking = [f for f in listed if f.fingerprint not in waiting]
    warnings = [f for f in listed if f.fingerprint in waiting]

    new = sum(f.status == "new" for f in blocking)
    expired = sum(f.status == "expired" for f in blocking)
    new_check = sum(f.status == "new_check" for f in report.findings)
    accepted = sum(f.status == "accepted" for f in report.findings)

    header = _plural(new, "new issue") + "."
    if expired:
        header += f" {_plural(expired, 'accepted finding')} past {'its' if expired == 1 else 'their'} expiry date."
    if accepted:
        header += f" {accepted} accepted earlier."
    not_run = sorted({e.scanner for e in report.errors if e.scanner in report.required})
    if not_run:
        header += f" Incomplete scan: {', '.join(not_run)} did not run."
    lines = [header]
    if hidden:
        lines.append(
            f"{_plural(hidden, 'low-confidence finding')} hidden. "
            f"Use --all to see {'it' if hidden == 1 else 'them'}."
        )
    if new_check:
        lines.append(
            f"{new_check} from a newer check, not blocking until you run "
            "`trustbutaudit baseline update`."
        )

    if blocking:
        lines.append("")
        for f in blocking:
            lines += _finding_lines(f)

    if warnings:
        lines.append("")
        lines.append(
            f"Warning: {_plural(len(warnings), 'advisory', 'advisories')} for packages whose "
            f"lockfile this change did not touch. {'It does' if len(warnings) == 1 else 'They do'}"
            " not block this change."
        )
        for f in warnings:
            lines += _finding_lines(f)

    if report.newly_accepted:
        lines.append("")
        n = len(report.newly_accepted)
        lines.append(f"This change accepts {_plural(n, 'new finding')} into the baseline:")
        for e in report.newly_accepted:
            lines.append(f"  {plain(e.id)}  {plain(e.path)}  reason: {plain(e.reason)}")

    if report.fixed:
        lines.append("")
        lines.append(
            f"{_plural(len(report.fixed), 'baseline entry', 'baseline entries')} no longer "
            "match anything. Run `trustbutaudit baseline update` to remove them."
        )

    if report.errors:
        lines.append("")
        lines.append("Not checked:")
        for err in report.errors:
            area = AREA_NAMES.get(err.scanner, err.scanner)
            lines.append(f"  {plain(area)} ({plain(err.scanner)}, {err.kind}): {plain(err.detail)}")

    if report.coverage:
        lines.append("")
        lines.append("Coverage")
        lines += [f"  {plain(c)}" for c in report.coverage]

    if report.not_parsed:
        lines.append("")
        lines.append("Files that could not be parsed (not checked for privacy and AI):")
        shown = report.not_parsed[:_LIST_LIMIT]
        lines += [f"  {plain(p)} ({plain(r)})" for p, r in shown]
        if len(report.not_parsed) > _LIST_LIMIT:
            lines.append(f"  and {len(report.not_parsed) - _LIST_LIMIT} more (see --format json)")

    if report.repo_scanner_settings:
        names = ", ".join(plain(s) for s in report.repo_scanner_settings)
        lines.append("")
        lines.append(
            f"Note: the repository has its own scanner settings ({names}): present, "
            "not used by this scan. Inline ignore comments (# nosec, gitleaks:allow) are "
            "still honoured."
        )

    lines.append("")
    lines.append(FOOTER)
    # Belt and braces: no control character survives, whatever the source.
    return "\n".join(plain(line) for line in lines) + "\n"
