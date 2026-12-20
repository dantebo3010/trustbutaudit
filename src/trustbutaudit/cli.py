"""The `trustbutaudit` command line (design section 13).

Exit codes: 0 finished and nothing new at or above --fail-on; 1 new findings
at or above it; 2 wrong usage or config; 3 incomplete scan (wins over 0 and 1).
Progress goes to stderr; the report goes to stdout or --output.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import date
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import cast

from trustbutaudit import scan
from trustbutaudit.baseline import (
    BASELINE_PATH,
    Baseline,
    BaselineEntry,
    accept,
    load_baseline,
    save_baseline,
    scanner_for_id,
)
from trustbutaudit.checks import CHECKS
from trustbutaudit.config import (
    ALL_SCANNERS,
    AREA_SCANNERS,
    CONFIG_PATH,
    FAIL_ON_VALUES,
    Config,
    ConfigError,
    FailOn,
    load_config,
)
from trustbutaudit.reporters import FOOTER, plain
from trustbutaudit.reporters.json_report import render_json
from trustbutaudit.reporters.terminal import render_terminal
from trustbutaudit.scan import AREA_NAMES, ScanOptions, ScanReport, exit_code
from trustbutaudit.toolchain import (
    ChecksumMismatch,
    ToolUnavailable,
    cache_dir,
    check_cached,
    default_fetch,
    install,
    load_lock,
)

__all__ = ["FOOTER", "main"]

# Scanners `tools install` downloads. Opengrep stays pinned in the lock but
# is not used yet (decision 0001).
INSTALLED_TOOLS = ("gitleaks", "trivy")
FORMATS = ("terminal", "json")
LATER_FORMATS = ("sarif", "markdown")


class UsageError(Exception):
    """Wrong usage: exit code 2."""


def _stdin_is_terminal() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def _err(text: str) -> None:
    print(plain(text), file=sys.stderr)


def _progress(text: str) -> None:
    print(plain(text), file=sys.stderr, flush=True)


def _version() -> str:
    try:
        return version("trustbutaudit")
    except PackageNotFoundError:  # running from a source tree that is not installed
        return "unknown"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="trustbutaudit",
        description="Audits a repository for leaked secrets, risky packages and code, "
        "and personal data reaching logs or AI models.",
    )
    p.add_argument("--version", action="version", version=f"trustbutaudit {_version()}")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("path", nargs="?", default=".", help="repository folder (default: .)")
        sp.add_argument("--offline", action="store_true", help="never download anything")
        sp.add_argument("--system-tools", action="store_true", help="use scanners found on PATH")

    s = sub.add_parser("scan", help="scan a repository")
    common(s)
    s.add_argument("--format", default="terminal", choices=FORMATS + LATER_FORMATS)
    s.add_argument("--output", metavar="FILE", help="write the report to FILE")
    s.add_argument("--base", metavar="REF", help="compare with this git commit or branch")
    s.add_argument("--fail-on", choices=FAIL_ON_VALUES, help="default: high, or the config")
    s.add_argument("--only", metavar="AREAS", help=",".join(AREA_SCANNERS))
    s.add_argument("--all", action="store_true", help="also show low-confidence findings")
    s.add_argument("--rules", metavar="DIR", help="extra rules (not available yet)")

    b = sub.add_parser("baseline", help="accept existing findings")
    bsub = b.add_subparsers(dest="action", metavar="ACTION")
    common(bsub.add_parser("create", help="accept every current finding"))
    common(bsub.add_parser("update", help="drop fixed entries and add current findings"))
    a = bsub.add_parser("accept", help="accept one finding")
    a.add_argument("fingerprint", help="a finding's fingerprint or a unique start of it")
    a.add_argument("--reason", required=True, help="why it is accepted (required)")
    a.add_argument("--expires", metavar="DATE", help="for example 2027-01-31")
    common(a)

    t = sub.add_parser("tools", help="install and check the pinned scanners")
    t.add_argument("action", choices=("install", "list", "verify"))

    e = sub.add_parser("explain", help="what a check finds and how to fix it")
    e.add_argument("check", help="for example PD002")

    d = sub.add_parser("doctor", help="what is installed, and what would not be checked")
    d.add_argument("path", nargs="?", default=".")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        args, rest = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
        # argparse cannot take PATH after options when another positional comes
        # first (`baseline accept FP --reason R PATH`), so pick it up here.
        if len(rest) == 1 and not rest[0].startswith("-") and getattr(args, "path", None) == ".":
            args.path = rest[0]
        elif rest:
            parser.error(f"unrecognized arguments: {' '.join(rest)}")
    except SystemExit as exc:  # argparse exits 2 on bad usage, 0 on --help
        return exc.code if isinstance(exc.code, int) else 2
    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "baseline":
            return _baseline(args, parser)
        if args.command == "tools":
            return _tools(args.action)
        if args.command == "explain":
            return _explain(args.check)
        if args.command == "doctor":
            return _doctor(Path(args.path))
        parser.print_help(sys.stderr)
        return 2
    except (UsageError, ConfigError) as exc:
        _err(f"Error: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 - never exit 0 or 1 after a crash
        _err(f"Error: trustbutaudit stopped unexpectedly ({type(exc).__name__}: {exc})")
        return 3


# --- scan ------------------------------------------------------------------


def _root_and_config(path: str) -> tuple[Path, Config]:
    root = Path(path)
    if not root.is_dir():
        raise UsageError(f"{path} is not a folder")
    return root, load_config(root / CONFIG_PATH)


def _parse_only(value: str | None) -> set[str] | None:
    if value is None:
        return None
    areas = {a.strip() for a in value.split(",") if a.strip()}
    unknown = sorted(areas - set(AREA_SCANNERS))
    if unknown or not areas:
        raise UsageError(
            f"unknown area in --only: {', '.join(unknown) or '(empty)'}. "
            f"Use: {','.join(AREA_SCANNERS)}"
        )
    return areas


def _options(args: argparse.Namespace, **extra: object) -> ScanOptions:
    o = ScanOptions(
        offline=args.offline,
        system_tools=args.system_tools,
        progress=_progress,
    )
    for key, value in extra.items():
        setattr(o, key, value)
    return o


def _scan(args: argparse.Namespace) -> int:
    if args.format in LATER_FORMATS:
        raise UsageError(f"--format {args.format} is not available yet. Use terminal or json.")
    if args.rules is not None:
        raise UsageError("--rules is not available yet.")
    only = _parse_only(args.only)
    root, cfg = _root_and_config(args.path)
    fail_on = cast(FailOn, args.fail_on or cfg.fail_on)
    report = scan.run_scan(root, cfg, _options(args, only=only, base=args.base))
    text = render_json(report) if args.format == "json" else render_terminal(report, args.all)
    if args.output:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise UsageError(f"cannot write {args.output} ({exc.strerror or exc})") from exc
    else:
        sys.stdout.write(text)
    return exit_code(report, fail_on, report.required)


# --- baseline ----------------------------------------------------------------


def _check_versions() -> dict[str, int]:
    return {cid: info.version for cid, info in CHECKS.items()}


def _entries(report: ScanReport) -> list[BaselineEntry]:
    return [
        BaselineEntry(
            fingerprint=f.fingerprint,
            id=f.id,
            path=f.location.path,
            reason="existing",
            aliases=sorted(f.aliases),
        )
        for f in report.findings
    ]


def _incomplete(report: ScanReport) -> bool:
    missing = sorted({e.scanner for e in report.errors if e.scanner in report.required})
    if missing:
        _err(
            f"The scan was incomplete ({', '.join(missing)} did not run), so findings from "
            "those scanners are not in the baseline."
        )
    return bool(missing)


def _warn_secrets(entries: list[BaselineEntry]) -> None:
    secrets = sum(scanner_for_id(e.id) == "gitleaks" for e in entries)
    if secrets:
        _err(
            f"Warning: {secrets} accepted secret(s) are still exposed. Accepting does not "
            "make a secret safe: replace each one, then remove it from the code."
        )


def _baseline(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.action is None:
        raise UsageError("choose an action: baseline create, update or accept")
    expires: date | None = None
    if args.action == "accept":
        if not args.reason.strip():
            raise UsageError('a reason is required: --reason "why this is accepted"')
        if args.expires:
            try:
                expires = date.fromisoformat(args.expires)
            except ValueError:
                raise UsageError(f"--expires must be a date like 2027-01-31, not {args.expires}")
    root, cfg = _root_and_config(args.path)
    path = root / BASELINE_PATH
    if args.action == "create" and path.exists():
        raise UsageError(
            f"{BASELINE_PATH} already exists. Use `trustbutaudit baseline update` "
            "to refresh it, so the reasons recorded in it are kept."
        )
    try:
        current = load_baseline(path)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    report = scan.run_scan(root, cfg, _options(args))

    if args.action == "accept":
        start = current or Baseline(1, _check_versions(), [])
        try:
            updated = accept(start, args.fingerprint, args.reason, expires, report.findings)
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        save_baseline(updated, path)
        _warn_secrets(updated.entries[-1:])
        print(f"Accepted {plain(updated.entries[-1].fingerprint)}. Saved {BASELINE_PATH}.")
        return 0

    incomplete = _incomplete(report)
    entries = _entries(report)
    if args.action == "update" and current is not None:
        kept_reasons = {}
        for e in current.entries:
            for fp in (e.fingerprint, *e.aliases):
                kept_reasons[fp] = e
        merged: list[BaselineEntry] = []
        for new in entries:
            old = next(
                (kept_reasons[fp] for fp in (new.fingerprint, *new.aliases) if fp in kept_reasons),
                None,
            )
            if old is not None:
                new.reason, new.accepted_by, new.expires = old.reason, old.accepted_by, old.expires
            merged.append(new)
        # Entries of scanners that did not run are kept, not treated as fixed.
        failed = {e.scanner for e in report.errors}
        merged_fps = {fp for e in merged for fp in (e.fingerprint, *e.aliases)}
        merged += [
            e
            for e in current.entries
            if scanner_for_id(e.id) in failed and e.fingerprint not in merged_fps
        ]
        entries = merged
    save_baseline(Baseline(1, _check_versions(), entries), path)
    _warn_secrets(entries)
    print(f"Saved {len(entries)} entries to {BASELINE_PATH}. Commit this file.")
    return 3 if incomplete else 0


# --- tools ---------------------------------------------------------------------


def _tools(action: str) -> int:
    lock = load_lock()
    cache = cache_dir()
    if action == "list":
        for tool in lock:
            version = lock[tool].get("version", "?")
            if tool not in INSTALLED_TOOLS:
                print(f"{tool:<10} {version:<10} not used yet")
                continue
            path, why = check_cached(tool, lock, cache)
            state = f"installed and verified ({path})" if path else why
            print(plain(f"{tool:<10} {version:<10} {state}"))
        bandit = scan.resolve_tools(["bandit"], ScanOptions(lock=lock, cache=cache))[0]
        print(f"{'bandit':<10} {bandit['bandit'].version:<10} installed with trustbutaudit")
        return 0
    if action == "verify":
        bad = 0
        for tool in INSTALLED_TOOLS:
            path, why = check_cached(tool, lock, cache)
            print(plain(f"{tool}: {'verified' if path else why}"))
            bad += path is None
        return 3 if bad else 0
    # install
    todo = [t for t in INSTALLED_TOOLS if check_cached(t, lock, cache)[0] is None]
    if not todo:
        print("All scanners are installed and verified.")
        return 0
    names = ", ".join(f"{t} {lock[t]['version']}" for t in todo)
    if _stdin_is_terminal() and not os.environ.get("CI"):
        answer = input(f"Download {names} from GitHub into {cache}? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("Nothing was downloaded.")
            return 3
    for tool in todo:
        _progress(f"{tool}: downloading {lock[tool]['version']}")
        try:
            path = install(tool, lock, cache, default_fetch)
        except ChecksumMismatch as exc:
            _err(f"Stopped: {exc}")
            return 3
        except ToolUnavailable as exc:
            _err(f"Error: {exc}")
            return 3
        print(plain(f"{tool} {lock[tool]['version']}: installed and verified ({path})"))
    return 0


# --- explain and doctor ----------------------------------------------------------


def _explain(check_id: str) -> int:
    info = CHECKS.get(check_id.upper())
    if info is None:
        raise UsageError(
            f"unknown check {check_id}. Known checks: {', '.join(sorted(CHECKS))}. "
            "Bandit and Trivy findings link to their own documentation in the message."
        )
    print(f"{info.id}  {info.title}  (version {info.version})")
    print()
    print(f"What it finds   {info.explain}")
    print(f"How to fix it   {info.fix}")
    print(f"Severity        {info.severity}, confidence {info.confidence}")
    print()
    print(FOOTER)
    return 0


def _doctor(path: Path) -> int:
    cfg = load_config(path / CONFIG_PATH) if path.is_dir() else Config()
    lock = load_lock()
    found, errors = scan.resolve_tools(
        list(ALL_SCANNERS), ScanOptions(lock=lock, cache=cache_dir())
    )
    for name in ALL_SCANNERS:
        if name in found:
            print(plain(f"{name:<10} {found[name].version:<10} ready"))
    missing_required = False
    for e in errors:
        required = e.scanner in cfg.required_scanners
        missing_required |= required
        print(plain(f"{e.scanner:<10} {'':<10} {e.detail}"))
        print(
            f"{'':<21} {AREA_NAMES[e.scanner]} would not be checked"
            f"{' (required, so a scan would exit with code 3)' if required else ''}."
        )
    built = scan.trivy_db_date(scan.trivy_cache_dir())
    if built is None:
        print(
            "Trivy has no vulnerability database yet. The first scan without --offline "
            "downloads it; with --offline, packages would not be checked."
        )
    else:
        print(scan.db_age_line(built, date.today()))
    return 3 if missing_required else 0
