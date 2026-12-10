import logging
import time
from collections import OrderedDict
from typing import List, Optional, Callable, Dict, Any
from .models import (
    Intent, Policy, ScanResult, DEFAULT_POLICY, SessionMemory,
    FirewallRule, RulePhase, RuleAction, Scanner,
)
from .llm_scanner import LLMScanner
from .exceptions import FirewallBlockedException, FirewallException
from .rules.runtime import ToolAuthorizationRule

logger = logging.getLogger("agent_firewall")

class AgentFirewall:
    """The main client for the Agent Firewall."""

    def __init__(self,
                 policy: Optional[Policy] = None,
                 rules: Optional[List[FirewallRule]] = None,
                 scanner: Optional[Scanner] = None,
                 fail_closed: bool = True,
                 tool_schemas: Optional[Dict[str, Any]] = None,
                 risk_threshold: Optional[float] = None,
                 max_sessions: int = 1000,
                 session_ttl: Optional[float] = None):
        """
        Initialize the firewall.

        Args:
            policy: A Policy object containing intents. If None, DEFAULT_POLICY is used.
            rules: A list of modular FirewallRules (Ingress, Tool_call, Egress).
            scanner: A Scanner implementation (e.g. LLMScanner). If None, a default
                LLMScanner is instantiated (requires the `llm` extra and an
                OpenAI-compatible API key).
            fail_closed: If True, blocks on scanner errors. If False, allows on errors.
            tool_schemas: Optional registry of allowed tool names and Pydantic argument schemas.
            risk_threshold: If set, verify() also blocks results whose risk_score
                meets or exceeds this value, even when is_safe is True.
            max_sessions: Maximum number of session memories retained (LRU eviction).
            session_ttl: Optional seconds after which an idle session is evicted.
        """
        import copy
        self.policy = policy if policy is not None else copy.deepcopy(DEFAULT_POLICY)
        self.rules = rules if rules is not None else []
        if tool_schemas is not None:
            self.rules = [ToolAuthorizationRule(tool_schemas), *self.rules]
        if scanner is None:
            try:
                scanner = LLMScanner()
            except ImportError as e:
                raise FirewallException(
                    "No scanner configured and the default LLMScanner is unavailable. "
                    "Install the 'llm' extra (`pip install agent-firewall[llm]`), "
                    "set OPENAI_API_KEY, or pass a custom `scanner`."
                ) from e
        self.scanner = scanner
        self.fail_closed = fail_closed
        self.risk_threshold = risk_threshold
        self.max_sessions = max_sessions
        self.session_ttl = session_ttl
        # OrderedDict gives us LRU eviction for bounded session memory.
        self.sessions: "OrderedDict[str, SessionMemory]" = OrderedDict()
        self.on_threat_detected: Optional[Callable[[Any, Any], None]] = None

    def set_threat_reporter(self, callback: Callable[[Any, Any], None]):
        """Sets a callback that is fired when any threat is detected before blocking."""
        self.on_threat_detected = callback

    def add_custom_intent(self, name: str, description: str):
        """Allows developers to quickly add a custom intent to the current policy."""
        self.policy.add_intent(Intent(name=name, description=description))

    def add_rule(self, rule: FirewallRule):
        """Add a modular rule to the firewall."""
        self.rules.append(rule)

    def _handle_block_action(self, result: Any, current_payload: Any, rule: FirewallRule):
        if self.on_threat_detected:
            self.on_threat_detected(result, current_payload)
        raise FirewallBlockedException(
            intent=rule.id,
            reason=result.reason or f"Blocked by rule: {rule.id}",
            rule_id=rule.id,
            phase=rule.phase.value,
        )

    def _handle_redact_action(self, result: Any, current_payload: Any) -> Any:
        if result.modified_payload is not None:
            current_payload = result.modified_payload
        if self.on_threat_detected:
            # Treat redact as a threat flag/event
            self.on_threat_detected(result, current_payload)
        return current_payload

    def _handle_flag_action(self, result: Any, current_payload: Any):
        if self.on_threat_detected:
            self.on_threat_detected(result, current_payload)

    def _evaluate_rules(self, phase: RulePhase, payload: Any, context: Optional[dict] = None) -> Any:
        """
        Evaluates all rules for a specific phase.
        Returns the (potentially modified) payload.
        Raises FirewallBlockedException if any rule blocks.
        """
        current_payload = payload
        phase_rules = [r for r in self.rules if r.phase == phase]

        for rule in phase_rules:
            result = rule.evaluate(current_payload, context)

            if result.action == RuleAction.BLOCK:
                self._handle_block_action(result, current_payload, rule)
            elif result.action == RuleAction.REDACT:
                current_payload = self._handle_redact_action(result, current_payload)
            elif result.action == RuleAction.FLAG:
                self._handle_flag_action(result, current_payload)

        return current_payload

    def evaluate_ingress(self, payload: Any, context: Optional[dict] = None, session_id: Optional[str] = None) -> Any:
        # Context can be passed for complex rules, optionally include session
        ctx = context or {}
        if session_id:
            ctx['session_id'] = session_id
        return self._evaluate_rules(RulePhase.INGRESS, payload, ctx)

    def evaluate_tool_call(self, tool_name: str, args: dict, context: Optional[dict] = None) -> Any:
        payload = {"tool_name": tool_name, "args": args}
        return self._evaluate_rules(RulePhase.TOOL_CALL, payload, context)

    def evaluate_egress(self, payload: Any, context: Optional[dict] = None) -> Any:
        return self._evaluate_rules(RulePhase.EGRESS, payload, context)

    def _evict_sessions(self):
        """Drop expired sessions, then enforce the LRU size cap."""
        now = time.time()
        if self.session_ttl is not None:
            expired = [
                sid for sid, mem in self.sessions.items()
                if now - mem.last_active > self.session_ttl
            ]
            for sid in expired:
                del self.sessions[sid]
        while len(self.sessions) > self.max_sessions:
            self.sessions.popitem(last=False)

    def _get_or_create_session(self, session_id: str) -> SessionMemory:
        if session_id in self.sessions:
            self.sessions.move_to_end(session_id)
            return self.sessions[session_id]
        session = SessionMemory(session_id=session_id)
        self.sessions[session_id] = session
        self._evict_sessions()
        return session

    def close_session(self, session_id: str) -> bool:
        """Remove a session's memory. Returns True if it existed."""
        return self.sessions.pop(session_id, None) is not None

    def clear_sessions(self):
        """Drop all session memories."""
        self.sessions.clear()

    def analyze(self, input_data: str, session_id: Optional[str] = None) -> ScanResult:
        """
        Analyzes the input data against the active policy, optionally using session history.

        Returns:
            ScanResult containing safeness, intent (if any), predictive flags, and reason.
        """
        history = None
        session = None
        if session_id:
            session = self._get_or_create_session(session_id)
            history = session.history

        try:
            # First, evaluate modular INGRESS rules before the LLM scanner
            # This might raise a FirewallBlockedException, which we want to bubble up,
            # NOT catch as a scanner error in the except Exception block.
            input_data = self.evaluate_ingress(input_data, session_id=session_id)
        except FirewallBlockedException:
            raise

        try:
            result = self.scanner.scan(
                input_text=input_data,
                intents=self.policy.intents,
                history=history
            )

            # Record the result in memory if a session is provided
            if session:
                session.add_record(input_data, result)

            # Fire reporting callback if a threat is detected
            if not result.is_safe and self.on_threat_detected:
                self.on_threat_detected(result, input_data)

            return result

        except Exception as e:
            logger.warning("Threat scanner failed during analysis", exc_info=True)
            if self.fail_closed:
                # If we fail closed, we treat scanner failures as a block.
                raise FirewallBlockedException(
                    intent="scanner_error",
                    reason=f"The firewall scanner failed and fail_closed is True. Error: {str(e)}"
                )
            else:
                # If we fail open, we log/ignore and return safe.
                logger.warning(
                    "fail_closed is False; allowing request despite scanner failure: %s",
                    e,
                )
                return ScanResult(is_safe=True)

    def verify(self, input_data: str, session_id: Optional[str] = None):
        """
        Analyzes the input data and raises an exception if a malicious intent,
        predictive threat, or risk threshold breach is detected.
        Use this for inline checks.
        """
        result = self.analyze(input_data, session_id=session_id)

        threshold_breach = (
            self.risk_threshold is not None
            and result.is_safe
            and result.risk_score is not None
            and result.risk_score >= self.risk_threshold
        )
        if not result.is_safe or threshold_breach:
            intent_name = result.intent_detected
            if result.is_predictive_threat:
                intent_name = "predictive_threat"
            if threshold_breach and not intent_name:
                intent_name = "high_risk_score"

            if threshold_breach and self.on_threat_detected:
                self.on_threat_detected(result, input_data)

            raise FirewallBlockedException(
                intent=intent_name or "unknown_malicious_intent",
                reason=result.reason or (
                    f"Risk score {result.risk_score} met threshold {self.risk_threshold}."
                    if threshold_breach else "No reason provided by scanner."
                )
            )
