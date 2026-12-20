"""The Finding data model (design section 9)."""

from dataclasses import dataclass, field
from typing import Any, Literal, cast

Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
Category = Literal["secret", "dependency", "misconfig", "code", "privacy", "ai"]
Status = Literal["new", "new_check", "accepted", "expired"]

SCHEMA_VERSION = 1

SEVERITY_ORDER: dict[Severity, int] = {"critical": 3, "high": 2, "medium": 1, "low": 0}
CONFIDENCE_ORDER: dict[Confidence, int] = {"high": 2, "medium": 1, "low": 0}

_DEPENDENCY_FIELDS = ("package", "installed_version", "fixed_version", "advisory")


@dataclass(frozen=True)
class Location:
    path: str
    line: int
    end_line: int


@dataclass(frozen=True)
class TraceStep:
    path: str
    line: int
    note: str


@dataclass
class Finding:
    id: str
    check_version: int
    fingerprint: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    location: Location
    trace: list[TraceStep]
    data_categories: list[str]
    message: str
    fix: str
    sources: list[str]
    review_points: list[str]
    status: Status = "new"
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    advisory: str | None = None
    aliases: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "id": self.id,
            "check_version": self.check_version,
            "fingerprint": self.fingerprint,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "location": {
                "path": self.location.path,
                "line": self.location.line,
                "end_line": self.location.end_line,
            },
            "trace": [{"path": t.path, "line": t.line, "note": t.note} for t in self.trace],
            "data_categories": list(self.data_categories),
            "message": self.message,
            "fix": self.fix,
            "sources": list(self.sources),
            "review_points": list(self.review_points),
            "status": self.status,
        }
        for name in _DEPENDENCY_FIELDS:
            value = getattr(self, name)
            if value is not None:
                d[name] = value
        if self.aliases:
            d["aliases"] = list(self.aliases)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        loc = d["location"]
        return cls(
            id=d["id"],
            check_version=d["check_version"],
            fingerprint=d["fingerprint"],
            title=d["title"],
            category=cast(Category, d["category"]),
            severity=cast(Severity, d["severity"]),
            confidence=cast(Confidence, d["confidence"]),
            location=Location(loc["path"], loc["line"], loc["end_line"]),
            trace=[TraceStep(t["path"], t["line"], t["note"]) for t in d.get("trace", [])],
            data_categories=list(d.get("data_categories", [])),
            message=d["message"],
            fix=d["fix"],
            sources=list(d.get("sources", [])),
            review_points=list(d.get("review_points", [])),
            status=cast(Status, d.get("status", "new")),
            aliases=list(d.get("aliases", [])),
            **{name: d.get(name) for name in _DEPENDENCY_FIELDS},
        )
