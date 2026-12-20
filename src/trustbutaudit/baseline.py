"""The committed baseline: which findings are accepted (design section 12)."""

import json
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path
from typing import Any

from trustbutaudit.findings import Finding

BASELINE_PATH = Path(".trustbutaudit/baseline.json")
BASELINE_VERSION = 1


@dataclass
class BaselineEntry:
    fingerprint: str
    id: str
    path: str
    reason: str
    accepted_by: str | None = None
    expires: date | None = None
    aliases: list[str] = field(default_factory=list)


@dataclass
class Baseline:
    version: int
    checks: dict[str, int]
    entries: list[BaselineEntry]


@dataclass
class BaselineResult:
    findings: list[Finding]
    fixed: list[BaselineEntry]
    newly_accepted: list[BaselineEntry]


def scanner_for_id(finding_id: str) -> str:
    """Which scanner produces findings with this id."""
    if finding_id == "SECRET":
        return "gitleaks"
    if finding_id.startswith("BANDIT-"):
        return "bandit"
    if finding_id.startswith(("PD", "AI")):
        return "privacy"
    return "trivy"


def _bad(path: Path, why: str) -> ValueError:
    return ValueError(f"{path}: not a valid baseline file: {why}")


def _text(path: Path, d: dict[str, Any], key: str, optional: bool = False) -> str | None:
    value = d.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise _bad(path, f"entry field '{key}' must be text")
    return value


def load_baseline(path: Path) -> Baseline | None:
    """Read the baseline. A missing file gives None; a bad file raises ValueError."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        raise _bad(path, f"cannot read it ({exc})") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise _bad(path, f"bad JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise _bad(path, "top level must be an object")
    version = data.get("version")
    if version != BASELINE_VERSION or isinstance(version, bool):
        raise _bad(path, f"unknown version {version!r}")
    checks = data.get("checks")
    if not isinstance(checks, dict) or not all(
        isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
        for k, v in checks.items()
    ):
        raise _bad(path, "'checks' must map check ids to whole numbers")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise _bad(path, "'entries' must be a list")
    entries: list[BaselineEntry] = []
    for item in raw_entries:
        if not isinstance(item, dict):
            raise _bad(path, "each entry must be an object")
        expires_raw = item.get("expires")
        expires: date | None = None
        if expires_raw is not None:
            if not isinstance(expires_raw, str):
                raise _bad(path, "'expires' must be a date like 2027-01-31")
            try:
                expires = date.fromisoformat(expires_raw)
            except ValueError as exc:
                raise _bad(path, f"bad date {expires_raw!r}") from exc
        aliases_raw = item.get("aliases", [])
        if not isinstance(aliases_raw, list) or not all(isinstance(a, str) for a in aliases_raw):
            raise _bad(path, "'aliases' must be a list of fingerprints")
        entries.append(
            BaselineEntry(
                fingerprint=str(_text(path, item, "fingerprint")),
                id=str(_text(path, item, "id")),
                path=str(_text(path, item, "path")),
                reason=str(_text(path, item, "reason")),
                accepted_by=_text(path, item, "accepted_by", optional=True),
                expires=expires,
                aliases=list(aliases_raw),
            )
        )
    return Baseline(version=version, checks=dict(checks), entries=entries)


def _entry_json(e: BaselineEntry) -> str:
    data: dict[str, Any] = {
        "accepted_by": e.accepted_by,
        "expires": e.expires.isoformat() if e.expires else None,
        "fingerprint": e.fingerprint,
        "id": e.id,
        "path": e.path,
        "reason": e.reason,
    }
    if e.aliases:
        data["aliases"] = sorted(e.aliases)
    return json.dumps(dict(sorted(data.items())), ensure_ascii=False)


def save_baseline(b: Baseline, path: Path) -> None:
    """Write stable JSON: sorted keys, one entry per line, trailing newline."""
    entries = sorted(b.entries, key=lambda e: (e.path, e.id, e.fingerprint))
    checks = json.dumps(b.checks, sort_keys=True)
    lines = ["{", f'  "checks": {checks},']
    if entries:
        lines.append('  "entries": [')
        lines.append(",\n".join("    " + _entry_json(e) for e in entries))
        lines.append("  ],")
    else:
        lines.append('  "entries": [],')
    lines.append(f'  "version": {b.version}')
    lines.append("}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _is_expired(e: BaselineEntry, today: date) -> bool:
    return e.expires is not None and today > e.expires


def apply_baseline(
    findings: list[Finding],
    baseline: Baseline | None,
    check_versions: dict[str, int],
    today: date,
    failed_scanners: set[str],
    scanner_of: Callable[[BaselineEntry], str],
    previous: Baseline | None = None,
) -> BaselineResult:
    """Set each finding's status and work out which entries are fixed."""
    if baseline is None:
        return BaselineResult([replace(f, status="new") for f in findings], [], [])

    out: list[Finding] = []
    matched: set[int] = set()
    for f in findings:
        mine = {f.fingerprint, *f.aliases}
        hits = [i for i, e in enumerate(baseline.entries) if mine & {e.fingerprint, *e.aliases}]
        matched.update(hits)
        if hits:
            # Prefer an entry matched by primary fingerprint, then file order.
            ranked = sorted(
                hits, key=lambda i: (baseline.entries[i].fingerprint != f.fingerprint, i)
            )
            live = [i for i in ranked if not _is_expired(baseline.entries[i], today)]
            out.append(replace(f, status="accepted" if live else "expired"))
        elif f.id in check_versions and check_versions[f.id] > baseline.checks.get(f.id, 0):
            out.append(replace(f, status="new_check"))
        else:
            out.append(replace(f, status="new"))

    fixed = [
        e
        for i, e in enumerate(baseline.entries)
        if i not in matched and scanner_of(e) not in failed_scanners
    ]
    newly: list[BaselineEntry] = []
    if previous is not None:
        before = {e.fingerprint for e in previous.entries}
        newly = [e for e in baseline.entries if e.fingerprint not in before]
    return BaselineResult(out, fixed, newly)


def accept(
    b: Baseline,
    fingerprint_prefix: str,
    reason: str,
    expires: date | None,
    findings: list[Finding],
) -> Baseline:
    """Add one finding to the baseline. Needs a reason and a unique fingerprint prefix."""
    if not reason.strip():
        raise ValueError("A reason is required to accept a finding.")
    if not fingerprint_prefix:
        raise ValueError("Give the start of a finding's fingerprint.")
    matches = {f.fingerprint: f for f in findings if f.fingerprint.startswith(fingerprint_prefix)}
    if not matches:
        raise ValueError(f"No finding starts with '{fingerprint_prefix}'.")
    if len(matches) > 1:
        raise ValueError(
            f"'{fingerprint_prefix}' matches {len(matches)} findings. Use a longer prefix."
        )
    finding = next(iter(matches.values()))
    entry = BaselineEntry(
        fingerprint=finding.fingerprint,
        id=finding.id,
        path=finding.location.path,
        reason=reason.strip(),
        accepted_by=None,
        expires=expires,
        aliases=sorted(finding.aliases),
    )
    mine = {entry.fingerprint, *entry.aliases}
    kept = [e for e in b.entries if not mine & {e.fingerprint, *e.aliases}]
    return Baseline(version=b.version, checks=dict(b.checks), entries=[*kept, entry])
