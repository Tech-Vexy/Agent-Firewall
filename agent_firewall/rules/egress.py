import re
from typing import Any, Optional
from ..models import FirewallRule, RulePhase, RuleAction, RuleResult

# Patterns are compiled once at class definition time rather than on every
# evaluate() call, since egress rules run on every agent response.
_SECRET_PATTERNS = {
    "AWS_KEY": re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    "AWS_SECRET": re.compile(r'(?i)aws[\w\s]{0,20}?(?:secret|private)[\w\s]{0,10}?["\']([0-9a-zA-Z/+]{40})["\']'),
    "GITHUB_TOKEN": re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b'),
    "SLACK_TOKEN": re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b'),
    "STRIPE_KEY": re.compile(r'\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b'),
    "GOOGLE_API_KEY": re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'),
    "SSH_PRIVATE_KEY": re.compile(r'-----BEGIN (?:RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----[\s\S]+?-----END (?:RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----'),
    "JWT": re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),
}

_PII_PATTERNS = {
    "SSN": re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
    # Basic credit card pattern (13-19 digits, optionally separated by space or dash)
    "CREDIT_CARD": re.compile(r'\b(?:\d[ -]*?){13,16}\b'),
}


class SecretsScannerRule(FirewallRule):
    """
    Scans for and redacts sensitive secrets like AWS keys, JWTs, and private SSH keys
    before they are sent over the network or displayed to the user.
    """
    @property
    def id(self) -> str:
        return "secrets-scanner"

    @property
    def phase(self) -> RulePhase:
        return RulePhase.EGRESS

    @property
    def description(self) -> str:
        return "Redacts secrets such as AWS keys, JWTs, and SSH keys."

    def evaluate(self, payload: Any, context: Optional[dict] = None) -> RuleResult:
        if not isinstance(payload, str):
            return RuleResult(action=RuleAction.ALLOW)

        modified_payload = payload
        redacted = False

        for secret_type, pattern in _SECRET_PATTERNS.items():
            if pattern.search(modified_payload):
                redacted = True
                modified_payload = pattern.sub(f"[REDACTED_{secret_type}]", modified_payload)

        if redacted:
            return RuleResult(
                action=RuleAction.REDACT,
                reason="Sensitive secrets detected and redacted.",
                modified_payload=modified_payload
            )

        return RuleResult(action=RuleAction.ALLOW)


class PIIRedactorRule(FirewallRule):
    """
    Scans for and masks Personally Identifiable Information like SSNs and Credit Cards.
    """
    @property
    def id(self) -> str:
        return "pii-redactor"

    @property
    def phase(self) -> RulePhase:
        return RulePhase.EGRESS

    @property
    def description(self) -> str:
        return "Redacts PII such as Social Security Numbers and Credit Cards."

    def evaluate(self, payload: Any, context: Optional[dict] = None) -> RuleResult:
        if not isinstance(payload, str):
            return RuleResult(action=RuleAction.ALLOW)

        modified_payload = payload
        redacted = False

        for pii_type, pattern in _PII_PATTERNS.items():
            if pattern.search(modified_payload):
                redacted = True
                modified_payload = pattern.sub(f"[REDACTED_{pii_type}]", modified_payload)

        if redacted:
            return RuleResult(
                action=RuleAction.REDACT,
                reason="PII detected and redacted.",
                modified_payload=modified_payload
            )

        return RuleResult(action=RuleAction.ALLOW)
