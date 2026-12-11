"""Human-in-the-loop safeguards.

SentinelAI is built so that software can find and explain suspicious activity,
but only a named human can decide what it means and what to do about it.

Three rules are enforced in code, not just in documentation:

1. Only humans change incident state. Status, assignment, notes and the final
   disposition (for example "confirmed_malicious") require an actor that is a
   person. Names such as "system", "ai", "llm" or "template" are refused.
2. AI text never states guilt. Explanations that call someone guilty, name an
   "attacker", or claim a confirmed intrusion are dropped before anyone sees
   them. This is a keyword guardrail: it catches obvious conclusions but is not
   proof that an explanation is correct.
3. Nothing executes. Recommendations are text for an analyst. No code in this
   project blocks an IP, isolates a host or disables an account.
"""

from __future__ import annotations

import re

# Actors that are software, not people. They may create or group alerts but
# never make decisions.
NON_HUMAN_ACTORS = frozenset({
    "system", "ai", "llm", "model", "bot", "automation", "sentinelai",
    "template", "openai-compatible", "heuristic", "detector", "pipeline",
})

# The final judgement an analyst can record for an incident.
DISPOSITIONS = ("undetermined", "benign", "false_positive", "suspicious", "confirmed_malicious")

# Wording that states a conclusion about a person or intent rather than an indicator.
_CONCLUSION = re.compile(
    r"\b(?:guilty|culprit|perpetrator|criminal|responsible|attacker|hacker|committed"
    r"|confirmed\s+(?:attack|breach|intrusion|malicious))\b",
    re.IGNORECASE,
)


class GovernanceError(ValueError):
    """Raised when an action needs a human but was requested by software."""


def require_human_actor(actor: object) -> None:
    if not isinstance(actor, str) or not actor.strip():
        raise GovernanceError("an analyst name is required for this action")
    name = actor.strip().lower()
    if name in NON_HUMAN_ACTORS or name.startswith(("system", "bot-", "ai-")):
        raise GovernanceError(f"'{actor}' is not a human actor; an analyst must make this decision")


def contains_conclusion(text: str) -> bool:
    """True if the text states a verdict about a person or intent."""
    return _CONCLUSION.search(text) is not None
