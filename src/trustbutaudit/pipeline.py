"""Merge duplicate findings and put them in order (design section 9)."""

from dataclasses import replace

from trustbutaudit.baseline import scanner_for_id
from trustbutaudit.findings import CONFIDENCE_ORDER, SEVERITY_ORDER, Finding

_BANDIT_PASSWORD_IDS = {"BANDIT-B105", "BANDIT-B106", "BANDIT-B107"}


def _tools(f: Finding) -> set[str]:
    named = {s.split(":", 1)[0] for s in f.sources}
    return named or {scanner_for_id(f.id)}


def _is_secret_vs_bandit(secret: Finding, bandit: Finding) -> bool:
    return secret.id == "SECRET" and bandit.id in _BANDIT_PASSWORD_IDS


def _preferred(a: Finding, b: Finding) -> Finding:
    """The finding that survives a merge. Never depends on input order."""
    if _is_secret_vs_bandit(a, b):
        return a
    if _is_secret_vs_bandit(b, a):
        return b

    def key(f: Finding) -> tuple[int, int, list[str], str]:
        return (
            -SEVERITY_ORDER[f.severity],
            -CONFIDENCE_ORDER[f.confidence],
            sorted(_tools(f)),
            f.fingerprint,
        )

    return a if key(a) <= key(b) else b


def _combine(a: Finding, b: Finding) -> Finding:
    winner = _preferred(a, b)
    loser = b if winner is a else a
    severity = max(a.severity, b.severity, key=lambda s: SEVERITY_ORDER[s])
    confidence = max(a.confidence, b.confidence, key=lambda c: CONFIDENCE_ORDER[c])
    sources = sorted({*a.sources, *b.sources})
    aliases = {*winner.aliases, *loser.aliases, loser.fingerprint} - {winner.fingerprint}
    return replace(
        winner,
        severity=severity,
        confidence=confidence,
        sources=sources,
        aliases=sorted(aliases),
    )


def _same_issue(a: Finding, b: Finding) -> bool:
    if a.fingerprint == b.fingerprint:
        return True
    if a.location.path != b.location.path or a.location.line != b.location.line:
        return False
    if _is_secret_vs_bandit(a, b) or _is_secret_vs_bandit(b, a):
        return True
    return a.category == b.category and _tools(a).isdisjoint(_tools(b))


def merge(findings: list[Finding]) -> list[Finding]:
    """Merge findings that describe the same issue, keeping every source."""
    result: list[Finding] = []
    for f in findings:
        for i, existing in enumerate(result):
            if _same_issue(existing, f):
                result[i] = _combine(existing, f)
                break
        else:
            result.append(f)
    return result


def _accepted_last(f: Finding) -> int:
    return 1 if f.status == "accepted" else 0


def rank(findings: list[Finding]) -> list[Finding]:
    """New before accepted, then severity, confidence and path."""
    return sorted(
        findings,
        key=lambda f: (
            _accepted_last(f),
            -SEVERITY_ORDER[f.severity],
            -CONFIDENCE_ORDER[f.confidence],
            f.location.path,
            f.location.line,
        ),
    )
