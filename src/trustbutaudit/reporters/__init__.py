"""Reports for people (terminal) and machines (JSON). Both end with FOOTER."""

from trustbutaudit.text import clean

FOOTER = "Flags points to review. Not legal advice and not proof of compliance."


def plain(text: str) -> str:
    """Terminal text: control characters removed, and no percent signs.

    The terminal report never shows a percentage, so a "%" (even in a
    scanner's text) is spelled out. The JSON report keeps "%" as it is.
    """
    return clean(text).replace("%", " percent")
