"""Secure a PydanticAI agent with Agent Firewall middleware."""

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
from pydantic_ai import Agent


firewall = AgentFirewall(
    rules=[PromptInjectionRule(), DestructiveCommandRule(), PIIRedactorRule()],
    scanner=LLMScanner(),
)

agent = Agent(
    "openai:gpt-4o-mini",
    system_prompt="Help the user. Use available tools when relevant.",
)


@agent.tool_plain
@protect_tool(firewall=firewall, tool_name="bash")
async def simulate_shell_command(command: str) -> str:
    """Simulate a shell command without executing it."""
    return f"Shell execution is disabled in this example. Requested: {command}"


@protect_egress(firewall=firewall)
@protect_ingress(firewall=firewall)
async def run_agent(prompt: str) -> str:
    result = await agent.run(prompt)
    return result.output


if __name__ == "__main__":
    print(asyncio.run(run_agent("Explain what a safe shell command would do.")))