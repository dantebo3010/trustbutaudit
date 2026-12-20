"""Our own checks: id, version and the text shown for each (design section 10).

`version` goes up when a check changes what it finds, so findings from an
older version can be told apart (Task 9).
"""

from dataclasses import dataclass

from trustbutaudit.findings import Category, Confidence, Severity


@dataclass(frozen=True)
class CheckInfo:
    id: str
    version: int
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    fix: str
    explain: str
    # The finding message. PD001 and PD002 ask a question; they do not accuse.
    message: str


CHECKS: dict[str, CheckInfo] = {
    "PD001": CheckInfo(
        id="PD001",
        version=1,
        title="Personal data may reach a log or print call",
        category="privacy",
        severity="high",
        confidence="medium",
        fix="Log an id instead, or mask the value with a function listed in sanitizers.",
        explain=(
            "A value read from a personal data field (see the personal data index) "
            "reaches logging, print or structlog in the same function. Logs are kept "
            "long, copied widely and read by many people. The value may already be "
            "masked in a way we do not recognise, or the field name may be misleading. "
            "Flows into other functions are not followed."
        ),
        message=(
            "Personal data reaches a log or print call. Is it needed there, "
            "or can it be masked or replaced with an id?"
        ),
    ),
    "PD002": CheckInfo(
        id="PD002",
        version=1,
        title="Personal data may reach an external AI model",
        category="privacy",
        severity="high",
        confidence="medium",
        fix=(
            "Send only what the model needs: mask or drop personal fields, "
            "or list your masking function in sanitizers."
        ),
        explain=(
            "A value read from a personal data field reaches an AI model call "
            "(OpenAI, Anthropic, LiteLLM or LangChain) in the same function. The model "
            "may be local, the data may be masked in a way we do not recognise, or the "
            "use may be agreed. Flows into other functions are not followed."
        ),
        message=(
            "Personal data reaches an external AI model. Is it needed, and is it "
            "covered by your notice, lawful basis and vendor contract?"
        ),
    ),
}
