"""The JSON report: every finding (low confidence too), plus what was not checked."""

import json
from typing import Any

from trustbutaudit.baseline import BaselineEntry
from trustbutaudit.findings import SCHEMA_VERSION
from trustbutaudit.reporters import FOOTER
from trustbutaudit.scan import ScanReport
from trustbutaudit.text import clean


def _entry(e: BaselineEntry) -> dict[str, Any]:
    return {
        "fingerprint": e.fingerprint,
        "id": e.id,
        "path": e.path,
        "reason": e.reason,
        "accepted_by": e.accepted_by,
        "expires": e.expires.isoformat() if e.expires else None,
    }


def _safe(value: Any) -> Any:
    """Clean every string, so the JSON is safe to print as it is. "%" is kept:
    JSON holds scanner text as it is, and no score is ever computed."""
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [_safe(v) for v in value]
    if isinstance(value, dict):
        return {clean(str(k)): _safe(v) for k, v in value.items()}
    return value


def render_json(report: ScanReport) -> str:
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "findings": [f.to_dict() for f in report.findings],
        "not_blocking": list(report.not_blocking),
        "errors": [
            {"scanner": e.scanner, "kind": e.kind, "detail": e.detail} for e in report.errors
        ],
        "required_scanners": sorted(report.required),
        "fixed": [_entry(e) for e in report.fixed],
        "newly_accepted": [_entry(e) for e in report.newly_accepted],
        "coverage": list(report.coverage),
        "not_parsed": [{"path": p, "reason": r} for p, r in report.not_parsed],
        "repo_scanner_settings": list(report.repo_scanner_settings),
        "tool_versions": dict(report.tool_versions),
        "footer": FOOTER,
    }
    return json.dumps(_safe(data), indent=2, ensure_ascii=False) + "\n"
