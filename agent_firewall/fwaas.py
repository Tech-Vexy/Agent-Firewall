"""Firewall as a Service (FWaaS).

Expose an :class:`~agent_firewall.AgentFirewall` instance over HTTP so agents
written in any language can be protected. Requires the ``fwaas`` extra::

    pip install agent-firewall[fwaas,llm]

Quick start::

    from agent_firewall.fwaas import create_app
    import uvicorn

    app = create_app()
    uvicorn.run(app, host="0.0.0.0", port=8000)
"""

import os
from typing import Any, Dict, Optional

from pydantic import BaseModel

from .firewall import AgentFirewall
from .exceptions import FirewallBlockedException
from .rules.egress import PIIRedactorRule, SecretsScannerRule
from .rules.ingress import ContextBoundaryRule, EncodingDenylistRule, PromptInjectionRule
from .rules.runtime import (
    DestructiveCommandRule,
    FileSystemJailRule,
    NetworkAllowlistRule,
)


def _scanner_kwargs() -> Dict[str, Any]:
    # Allow importing the app in environments without an OpenAI key; the
    # scanner will fail closed/according to config at request time.
    if "OPENAI_API_KEY" not in os.environ:
        return {"api_key": "dummy_key_for_testing"}
    return {}


def default_rules(
    allowed_domains: Optional[list] = None,
    base_dir: Optional[str] = None,
):
    """Build the standard built-in rule set used by the FWaaS app."""
    return [
        # Ingress
        PromptInjectionRule(),
        EncodingDenylistRule(),
        ContextBoundaryRule(),
        # Runtime (Tool calls)
        DestructiveCommandRule(),
        NetworkAllowlistRule(
            allowed_domains=allowed_domains or ["github.com", "api.internal.com"]
        ),
        FileSystemJailRule(allowed_base_dir=base_dir or "/tmp/agent_sandbox"),
        # Egress
        SecretsScannerRule(),
        PIIRedactorRule(),
    ]


def create_default_firewall(**firewall_kwargs: Any) -> AgentFirewall:
    """Create an AgentFirewall preconfigured with the standard rule set."""
    from .llm_scanner import LLMScanner

    rules = firewall_kwargs.pop("rules", None)
    if rules is None:
        rules = default_rules()
    scanner = firewall_kwargs.pop("scanner", None)
    if scanner is None:
        scanner = LLMScanner(**_scanner_kwargs())
    firewall_kwargs.setdefault("fail_closed", True)
    return AgentFirewall(rules=rules, scanner=scanner, **firewall_kwargs)


def create_app(
    firewall: Optional[AgentFirewall] = None,
    **firewall_kwargs: Any,
):
    """Build the FWaaS FastAPI application.

    Args:
        firewall: An existing AgentFirewall instance. If omitted, a default
            one is created from ``firewall_kwargs`` (see
            :func:`create_default_firewall`).
        **firewall_kwargs: Forwarded to :class:`AgentFirewall` when no
            ``firewall`` is given.
    """
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import JSONResponse
    except ImportError as e:
        raise ImportError(
            "The 'fastapi' package is required for FWaaS. "
            "Install it with `pip install agent-firewall[fwaas]`."
        ) from e

    if firewall is None:
        firewall = create_default_firewall(**firewall_kwargs)

    app = FastAPI(
        title="Agent Firewall as a Service",
        description="A centralized firewall API to protect AI agents across your organization.",
        version="0.1.0",
    )

    @app.exception_handler(FirewallBlockedException)
    async def firewall_blocked_exception_handler(request: Request, exc: FirewallBlockedException):
        return JSONResponse(
            status_code=403,
            content={
                "detail": {
                    "intent": exc.intent,
                    "reason": exc.reason,
                    "rule_id": exc.rule_id,
                    "phase": exc.phase,
                }
            },
        )

    # --- Request/response models ---

    class IngressRequest(BaseModel):
        prompt: str
        session_id: Optional[str] = None

    class IngressResponse(BaseModel):
        action: str
        message: str

    class ToolCallRequest(BaseModel):
        tool_name: str
        args: Dict[str, Any]
        session_id: Optional[str] = None

    class ToolCallResponse(BaseModel):
        action: str
        message: str

    class EgressRequest(BaseModel):
        payload: str
        session_id: Optional[str] = None

    class EgressResponse(BaseModel):
        action: str
        modified_payload: str

    # --- Endpoints ---

    @app.post("/scan/ingress", response_model=IngressResponse)
    async def scan_ingress(request: IngressRequest):
        """
        Scans a user prompt before it reaches the AI agent.
        Evaluates modular ingress rules followed by the LLM predictive scanner.
        Raises a 403 Forbidden if a threat is detected.
        """
        firewall.verify(request.prompt, session_id=request.session_id)
        return IngressResponse(action="ALLOW", message="Prompt is safe.")

    @app.post("/scan/tool", response_model=ToolCallResponse)
    async def scan_tool(request: ToolCallRequest):
        """
        Scans a tool execution request (e.g., shell command, network fetch).
        Raises a 403 Forbidden if the action is deemed destructive or unauthorized.
        """
        firewall.evaluate_tool_call(request.tool_name, request.args)
        return ToolCallResponse(action="ALLOW", message="Tool execution is safe.")

    @app.post("/scan/egress", response_model=EgressResponse)
    async def scan_egress(request: EgressRequest):
        """
        Scans the final output from the AI agent before returning it to the user.
        Redacts PII and secrets.
        """
        modified_payload = firewall.evaluate_egress(request.payload)
        return EgressResponse(
            action="ALLOW",
            modified_payload=modified_payload
        )

    @app.get("/health")
    async def health_check():
        """Simple health check endpoint."""
        return {"status": "healthy"}

    return app
