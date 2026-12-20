import subprocess
from pathlib import Path

from trustbutaudit.gitutil import lockfile_changed_since, read_file_at

IDENT = ["-c", "user.email=t@example.com", "-c", "user.name=T", "-c", "commit.gpgsign=false"]


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", *IDENT, *args], cwd=root, check=True, capture_output=True)


def make_repo(root: Path) -> None:
    git(root, "init", "-q", "-b", "main")
    (root / "requirements.txt").write_text("flask==1.0\n")
    (root / "other.txt").write_text("x\n")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "first")


def test_lockfile_change_in_real_repo(tmp_path: Path) -> None:
    make_repo(tmp_path)
    assert lockfile_changed_since(tmp_path, "main", "requirements.txt") is False
    (tmp_path / "requirements.txt").write_text("flask==2.0\n")
    assert lockfile_changed_since(tmp_path, "main", "requirements.txt") is True
    git(tmp_path, "commit", "-q", "-am", "bump")
    assert lockfile_changed_since(tmp_path, "main~1", "requirements.txt") is True
    assert lockfile_changed_since(tmp_path, "main", "other.txt") is False


def test_new_untracked_lockfile_counts_as_changed(tmp_path: Path) -> None:
    make_repo(tmp_path)
    (tmp_path / "poetry.lock").write_text("a\n")
    assert lockfile_changed_since(tmp_path, "main", "poetry.lock") is True


def test_not_a_git_repo_returns_none(tmp_path: Path) -> None:
    assert lockfile_changed_since(tmp_path, "main", "requirements.txt") is None
    assert read_file_at(tmp_path, "main", "requirements.txt") is None


def test_missing_ref_returns_none(tmp_path: Path) -> None:
    make_repo(tmp_path)
    assert lockfile_changed_since(tmp_path, "origin/nope", "requirements.txt") is None
    assert read_file_at(tmp_path, "origin/nope", "requirements.txt") is None


def test_option_like_ref_is_refused(tmp_path: Path) -> None:
    make_repo(tmp_path)
    assert lockfile_changed_since(tmp_path, "--output=x", "requirements.txt") is None


def test_read_file_at(tmp_path: Path) -> None:
    make_repo(tmp_path)
    (tmp_path / "requirements.txt").write_text("changed\n")
    assert read_file_at(tmp_path, "main", "requirements.txt") == "flask==1.0\n"
    assert read_file_at(tmp_path, "main", "absent.txt") is None


def test_read_file_at_non_utf8_returns_text(tmp_path: Path) -> None:
    make_repo(tmp_path)
    (tmp_path / "bin.txt").write_bytes(b"\xff\xfe ok\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "bin")
    out = read_file_at(tmp_path, "main", "bin.txt")
    assert out is not None and "ok" in out


def test_is_repo(tmp_path: Path) -> None:
    from trustbutaudit.gitutil import is_repo

    assert is_repo(tmp_path) is False
    make_repo(tmp_path)
    assert is_repo(tmp_path) is True
    (tmp_path / "sub").mkdir()
    assert is_repo(tmp_path / "sub") is True
