class FirewallException(Exception):
    """Base exception for all agent firewall errors."""
    pass

class ScannerError(FirewallException, RuntimeError):
    """Raised when the configured threat scanner fails to produce a result.

    Subclasses ``RuntimeError`` for backwards compatibility with code that
    caught the previous untyped scanner failure.
    """
    pass

class FirewallBlockedException(FirewallException):
    """Raised when the firewall detects a malicious intent and blocks the execution."""
    def __init__(
        self,
        intent: str,
        reason: str,
        rule_id: str | None = None,
        phase: str | None = None,
    ):
        self.intent = intent
        self.reason = reason
        self.rule_id = rule_id
        self.phase = phase
        super().__init__(f"Blocked due to malicious intent '{intent}': {reason}")
