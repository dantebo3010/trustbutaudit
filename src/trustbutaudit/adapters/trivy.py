"""Trivy wrapper: vulnerable dependencies and misconfigurations. Secret scanning is off.

Exact commands (Trivy 0.77.0):

* Fixture `deps.json` (a scratch folder holding `requirements.txt` with
  `requests==2.19.1` and `jinja2==2.10`, and a `Dockerfile` that runs as root)::

      trivy fs --cache-dir <scratch>/trivy-cache --scanners vuln,misconfig \\
          --format json --output deps.json --quiet <folder>

  `empty.json` is the same command on an empty folder.

* This adapter's real command (Trivy's default cache is used)::

      trivy fs --scanners vuln,misconfig --format json --quiet \\
          --output <out_dir>/output <target>

Options set by trustbutaudit (`TrivyAdapter(offline, skip, cache_dir)`):

* `--config "" --ignorefile ""`: Trivy otherwise loads `trivy.yaml` and
  `.trivyignore` from the working folder, which in CI is the scanned
  repository (ruling R15: repo scanner settings are never used). An empty
  value switches loading off. The runner also starts every scanner in its
  own temporary folder.
* `--cache-dir DIR` when given, so the database age can be read from
  `DIR/db/metadata.json`.
* `--offline`: `--skip-db-update --skip-java-db-update --skip-check-update
  --skip-vex-repo-update --offline-scan --skip-version-check`. Trivy 0.77.0
  refuses `--skip-db-update` when it has no database yet ("cannot be
  specified on the first run"), so the scan checks for the database first.
* Each `exclude` pattern from the config as both `--skip-dirs` and
  `--skip-files`.

Trivy exits 0 even when it finds problems (we do not set `--exit-code`),
so only 0 is fine.

Fingerprints: a dependency finding uses (advisory id, package, lockfile). A
misconfiguration uses (the Trivy `ID`, for example `DS-0002`, file,
`CauseMetadata.Resource` or ""). Trivy reports no line for dependencies,
so those get line 1.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from trustbutaudit.adapters.base import Area
from trustbutaudit.findings import Finding, Location, Severity
from trustbutaudit.fingerprint import config_fingerprint, dependency_fingerprint
from trustbutaudit.toolchain import ToolInfo

TRIVY_SEVERITY: dict[str, Severity] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "low",
}
# Version of our own mapping of Trivy output, not the Trivy version.
CHECK_VERSION = 1


def _relative(file: str, target: Path) -> str:
    path = Path(file)
    try:
        path = path.relative_to(target)
    except ValueError:
        pass
    return path.as_posix()


def _severity(item: dict[str, Any]) -> Severity:
    return TRIVY_SEVERITY.get(str(item.get("Severity", "UNKNOWN")).upper(), "low")


def _dependency(item: dict[str, Any], path: str) -> Finding:
    advisory = str(item["VulnerabilityID"])
    package = str(item["PkgName"])
    installed = str(item.get("InstalledVersion", ""))
    fixed = str(item["FixedVersion"]) if item.get("FixedVersion") else None
    title = str(item.get("Title") or advisory)
    if fixed:
        fix = f"Upgrade {package} to {fixed} or later."
    else:
        fix = f"No fixed version of {package} is known yet. Check the advisory for a workaround."
    return Finding(
        id=advisory,
        check_version=CHECK_VERSION,
        fingerprint=dependency_fingerprint(advisory, package, path),
        title=title,
        category="dependency",
        severity=_severity(item),
        confidence="high",
        location=Location(path, 1, 1),
        trace=[],
        data_categories=[],
        message=f"{package} {installed} has a known problem ({advisory}): {title}",
        fix=fix,
        sources=[f"trivy:{advisory}"],
        review_points=[],
        package=package,
        installed_version=installed,
        fixed_version=fixed,
        advisory=advisory,
    )


def _misconfig(item: dict[str, Any], path: str) -> Finding:
    check_id = str(item["ID"])
    cause = item.get("CauseMetadata") or {}
    resource = str(cause.get("Resource") or "")
    line = int(cause.get("StartLine") or 1)
    end_line = int(cause.get("EndLine") or line)
    title = str(item.get("Title") or check_id)
    return Finding(
        id=check_id,
        check_version=CHECK_VERSION,
        fingerprint=config_fingerprint(check_id, path, resource),
        title=title,
        category="misconfig",
        severity=_severity(item),
        confidence="high",
        location=Location(path, line, end_line),
        trace=[],
        data_categories=[],
        message=str(item.get("Message") or title),
        fix=str(item.get("Resolution") or "See the check's documentation."),
        sources=[f"trivy:{check_id}"],
        review_points=[],
    )


OFFLINE_OPTIONS = (
    "--skip-db-update",
    "--skip-java-db-update",
    "--skip-check-update",
    "--skip-vex-repo-update",
    "--offline-scan",
    "--skip-version-check",
)


class TrivyAdapter:
    name = "trivy"
    areas: tuple[Area, ...] = ("deps", "misconfig")
    ok_exit_codes = frozenset({0})

    def __init__(
        self,
        offline: bool = False,
        skip: Sequence[str] = (),
        cache_dir: Path | None = None,
    ) -> None:
        self.offline = offline
        self.skip = list(skip)
        self.cache_dir = cache_dir

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        args = [
            str(tool.path),
            "fs",
            "--scanners",
            "vuln,misconfig",
            "--config",
            "",
            "--ignorefile",
            "",
        ]
        if self.cache_dir is not None:
            args += ["--cache-dir", str(self.cache_dir)]
        if self.offline:
            args += OFFLINE_OPTIONS
        for pattern in self.skip:
            args += ["--skip-dirs", pattern, "--skip-files", pattern]
        return [
            *args,
            "--format",
            "json",
            "--quiet",
            "--output",
            str(out_dir / "output"),
            str(target),
        ]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        data: Any = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Trivy report is not an object")  # noqa: TRY004
        findings: list[Finding] = []
        for result in data.get("Results") or []:
            path = _relative(str(result["Target"]), target)
            findings.extend(_dependency(v, path) for v in result.get("Vulnerabilities") or [])
            findings.extend(
                _misconfig(m, path)
                for m in result.get("Misconfigurations") or []
                if m.get("Status", "FAIL") == "FAIL"
            )
        return findings
