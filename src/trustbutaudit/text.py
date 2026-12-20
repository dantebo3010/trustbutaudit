"""Make text from a scanned repository safe to print.

File names, scanner messages and git output come from the repository, which
may be hostile. A file name can hold an ANSI escape that clears the screen,
hides lines or rewrites the window title, or a right-to-left override that
makes text read differently from what it is. `clean` removes them all.
"""

import re
import unicodedata

# ESC [ ... final byte (CSI), ESC ] ... BEL or ESC \ (OSC), and ESC + one byte.
_ESCAPES = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b[ -/]*[0-~]?"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
# Cc: control characters, Cf: invisible format characters such as bidi
# overrides and zero-width spaces, Cs: lone surrogates from undecodable names.
_REMOVE = frozenset({"Cc", "Cf", "Cs"})


def clean(text: str) -> str:
    """Remove escape sequences and control characters, including newlines and tabs."""
    text = _ESCAPES.sub("", text)
    return "".join(ch for ch in text if unicodedata.category(ch) not in _REMOVE)
