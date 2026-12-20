"""Small git helpers. Arguments are lists, there is no shell, and any failure means None."""

import subprocess
from pathlib import Path

_TIMEOUT_SECONDS = 30


def _git(root: Path, args: list[str]) -> str | None:
    try:
        done = subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return done.stdout


def _ref_exists(root: Path, ref: str) -> bool:
    if not ref or ref.startswith("-"):
        return False
    return _git(root, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"]) is not None


def is_repo(root: Path) -> bool:
    """True if `root` is inside a git work tree."""
    out = _git(root, ["rev-parse", "--is-inside-work-tree"])
    return out is not None and out.strip() == "true"


def ref_exists(root: Path, ref: str) -> bool:
    """True if `ref` names a commit git can see (it may be missing in a shallow clone)."""
    return _ref_exists(root, ref)


def read_file_at(root: Path, ref: str, path: str) -> str | None:
    """The text of `path` as it was at `ref`, or None if git cannot tell."""
    if not _ref_exists(root, ref):
        return None
    return _git(root, ["show", f"{ref}:{path}"])


def lockfile_changed_since(root: Path, ref: str, lockfile: str) -> bool | None:
    """True if `lockfile` differs from its state at `ref`. None means unknown."""
    if not _ref_exists(root, ref):
        return None
    changed = _git(root, ["diff", "--name-only", ref, "--", lockfile])
    if changed is None:
        return None
    if changed.strip():
        return True
    untracked = _git(root, ["ls-files", "--others", "--exclude-standard", "--", lockfile])
    if untracked is None:
        return None
    return bool(untracked.strip())
