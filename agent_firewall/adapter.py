"""Framework-neutral hooks for agent lifecycle integrations.

Framework adapters should call ``before_agent`` before model execution,
``before_tool_call`` immediately before invoking a tool, and ``after_agent``
before returning the final response to the caller.
"""

import asyncio
from collections.abc import Mapping
from typing import Any

from .firewall import AgentFirewall


class AgentFirewallAdapter:
    """Expose the firewall as framework-independent agent lifecycle hooks.

    The hooks deliberately use plain Python values and have no dependency on a
    particular agent framework. Framework-specific callbacks can translate
    their event objects to these methods and apply the returned value.
    """

    def __init__(self, firewall: AgentFirewall):
        self.firewall = firewall

    def before_agent(self, prompt: str, session_id: str | None = None) -> str:
        """Check a prompt before it is sent to the model; return it unchanged."""
        self.firewall.verify(prompt, session_id=session_id)
        return prompt

    def before_tool_call(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        context: dict | None = None,
    ) -> dict[str, Any]:
        """Check a tool call and return its possibly modified arguments.

        Integrations must invoke the tool with the returned ``args``. This
        carries any modifications made by TOOL_CALL rules through to execution.
        """
        payload = self.firewall.evaluate_tool_call(
            tool_name, dict(args), context=context
        )
        if not isinstance(payload, Mapping) or not isinstance(payload.get("args"), Mapping):
            raise ValueError("Tool-call rules must preserve a mapping payload with mapping args.")
        return dict(payload["args"])

    def after_agent(self, output: Any, context: dict | None = None) -> Any:
        """Check final output and return its possibly redacted form."""
        return self.firewall.evaluate_egress(output, context=context)

    async def async_before_agent(
        self, prompt: str, session_id: str | None = None
    ) -> str:
        """Async-safe form of :meth:`before_agent`."""
        return await asyncio.to_thread(self.before_agent, prompt, session_id)

    async def async_before_tool_call(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        context: dict | None = None,
    ) -> dict[str, Any]:
        """Async-safe form of :meth:`before_tool_call`."""
        return await asyncio.to_thread(self.before_tool_call, tool_name, args, context)

    async def async_after_agent(self, output: Any, context: dict | None = None) -> Any:
        """Async-safe form of :meth:`after_agent`."""
        return await asyncio.to_thread(self.after_agent, output, context)
