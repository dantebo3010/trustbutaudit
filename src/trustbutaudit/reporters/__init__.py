"""Reports for people (terminal) and machines (JSON). Both end with FOOTER."""

from trustbutaudit.text import clean

FOOTER = "Flags points to review. Not legal advice and not proof of compliance."


def plain(text: str) -> str:
    """Text safe to print: control characters removed, and no percent signs.

    Reports never show a percentage, so a "%" in a scanner's text is spelled out.
    """
    return clean(text).replace("%", " percent")
