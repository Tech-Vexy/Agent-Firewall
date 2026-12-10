"""Secure a Strands agent with Agent Firewall middleware."""

import asyncio

from agent_firewall import (
    AgentFirewall,
    DestructiveCommandRule,
    PIIRedactorRule,
    PromptInjectionRule,
    protect_egress,
    protect_ingress,
    protect_tool,
)
from agent_firewall.llm_scanner import LLMScanner
from strands import Agent, tool


firewall = AgentFirewall(
    rules=[PromptInjectionRule(), DestructiveCommandRule(), PIIRedactorRule()],
    scanner=LLMScanner(),
)


@tool
@protect_tool(firewall=firewall, tool_name="bash")
async def simulate_shell_command(command: str) -> str:
    """Simulate a shell command without executing it."""
    return f"Shell execution is disabled in this example. Requested: {command}"


agent = Agent(tools=[simulate_shell_command], callback_handler=None)


@protect_egress(firewall=firewall)
@protect_ingress(firewall=firewall)
async def run_agent(prompt: str) -> str:
    result = await agent.invoke_async(prompt)
    content = result.message.get("content", [])
    return "\n".join(
        item["text"]
        for item in content
        if isinstance(item, dict) and isinstance(item.get("text"), str)
    )


if __name__ == "__main__":
    print(asyncio.run(run_agent("Explain what a safe shell command would do.")))