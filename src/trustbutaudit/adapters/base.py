"""The interface every scanner wrapper implements."""

from pathlib import Path
from typing import Literal, Protocol

from trustbutaudit.findings import Finding
from trustbutaudit.toolchain import ToolInfo

Area = Literal["secrets", "deps", "misconfig", "code", "privacy", "ai"]


class Adapter(Protocol):
    """One wrapper around one external scanner.

    Where `parse` gets its bytes: the runner makes a fresh temporary `out_dir`
    for each run and passes it to `command`. After the process exits, if the
    file `out_dir / "output"` exists, its bytes go to `parse`. Otherwise the
    process's stdout goes to `parse`. A scanner that writes a report file
    should be pointed at `out_dir / "output"`. The directory is removed after
    the run.
    """

    name: str
    areas: tuple[Area, ...]
    # Exit codes that still mean the output is valid (e.g. Gitleaks exits 1
    # when it finds leaks). Most adapters use frozenset({0}).
    ok_exit_codes: frozenset[int]

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]: ...

    def parse(self, raw: bytes, target: Path) -> list[Finding]: ...


class IsolationError(RuntimeError):
    """The scan cannot be kept apart from the repository's own scanner settings."""
