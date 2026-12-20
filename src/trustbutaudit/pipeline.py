"""Merge duplicate findings and put them in order (design section 9)."""

from dataclasses import replace

from trustbutaudit.baseline import scanner_for_id
from trustbutaudit.findings import CONFIDENCE_ORDER, SEVERITY_ORDER, Finding

_BANDIT_PASSWORD_IDS = {"BANDIT-B105", "BANDIT-B106", "BANDIT-B107"}


def _tools(f: Finding) -> set[str]:
    named = {s.split(":", 1)[0] for s in f.sources}
    return named or {scanner_for_id(f.id)}


def _combine(winner: Finding, other: Finding) -> Finding:
    severity = max(winner.severity, other.severity, key=lambda s: SEVERITY_ORDER[s])
    confidence = max(winner.confidence, other.confidence, key=lambda c: CONFIDENCE_ORDER[c])
    sources = list(winner.sources)
    sources += [s for s in other.sources if s not in sources]
    return replace(winner, severity=severity, confidence=confidence, sources=sources)


def _same_issue(a: Finding, b: Finding) -> Finding | None:
    """The winner if a and b describe one issue, else None."""
    if a.fingerprint == b.fingerprint:
        return a
    if a.location.path != b.location.path or a.location.line != b.location.line:
        return None
    for secret, bandit in ((a, b), (b, a)):
        if secret.id == "SECRET" and bandit.id in _BANDIT_PASSWORD_IDS:
            return secret
    if a.category == b.category and _tools(a).isdisjoint(_tools(b)):
        return a
    return None


def merge(findings: list[Finding]) -> list[Finding]:
    """Merge findings that describe the same issue, keeping every source."""
    result: list[Finding] = []
    for f in findings:
        for i, existing in enumerate(result):
            winner = _same_issue(existing, f)
            if winner is not None:
                loser = f if winner is existing else existing
                result[i] = _combine(winner, loser)
                break
        else:
            result.append(f)
    return result


def _is_new_side(f: Finding) -> int:
    return 1 if f.status == "accepted" else 0


def rank(findings: list[Finding]) -> list[Finding]:
    """New before accepted, then severity, confidence and path."""
    return sorted(
        findings,
        key=lambda f: (
            _is_new_side(f),
            -SEVERITY_ORDER[f.severity],
            -CONFIDENCE_ORDER[f.confidence],
            f.location.path,
            f.location.line,
        ),
    )
