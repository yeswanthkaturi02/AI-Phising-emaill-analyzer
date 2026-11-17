from __future__ import annotations

from math import prod

from .models import Finding

LIKELY_PHISHING = 70
SUSPICIOUS = 35

ACTION_BY_VERDICT = {
    "likely_phishing": "Quarantine the message, do not interact with its links or attachments, and notify the security team.",
    "suspicious": "Hold the message for analyst review and warn the recipient not to act on it until it is verified.",
    "low_risk": "No action beyond standard monitoring.",
}


def combine(weights: list[float]) -> float:
    """Noisy-OR: the probability that at least one indicator is genuinely malicious."""
    return 1 - prod(1 - w for w in weights) if weights else 0.0


def score_findings(findings: list[Finding]) -> tuple[int, str]:
    """Sets each finding's contribution in place and returns (score 0-100, verdict)."""
    weights = [f.weight for f in findings]
    total = combine(weights)

    for i, finding in enumerate(findings):
        without_this = combine(weights[:i] + weights[i + 1:])
        finding.contribution = round((total - without_this) * 100, 1)

    score = round(total * 100)
    if score >= LIKELY_PHISHING:
        verdict = "likely_phishing"
    elif score >= SUSPICIOUS:
        verdict = "suspicious"
    else:
        verdict = "low_risk"
    return score, verdict


def recommended_actions(findings: list[Finding], verdict: str) -> list[str]:
    actions = [ACTION_BY_VERDICT[verdict]]
    for finding in findings:
        if finding.contribution >= 5 and finding.action not in actions:
            actions.append(finding.action)
    return actions
