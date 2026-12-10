import pytest
from pydantic import BaseModel, ConfigDict

from agent_firewall import AgentFirewall, FirewallBlockedException, protect_tool
from agent_firewall.models import ScanResult


class _StubScanner:
    """Scanner-protocol stub so these unit tests don't need LLM credentials."""

    def scan(self, input_text, intents, history=None):
        return ScanResult(is_safe=True)


class SearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    limit: int


def test_tool_registry_allows_schema_valid_calls():
    firewall = AgentFirewall(tool_schemas={"search": SearchArgs}, scanner=_StubScanner())

    firewall.evaluate_tool_call("search", {"query": "weather", "limit": 5})


def test_tool_registry_blocks_unknown_tools():
    firewall = AgentFirewall(tool_schemas={"search": SearchArgs}, scanner=_StubScanner())

    with pytest.raises(FirewallBlockedException) as excinfo:
        firewall.evaluate_tool_call("shell", {"command": "echo safe"})

    assert excinfo.value.intent == "tool-authorization"


@pytest.mark.parametrize(
    "args",
    [
        {"query": "weather"},
        {"query": "weather", "limit": "five"},
        {"query": "weather", "limit": 5, "admin": True},
    ],
)
def test_tool_registry_blocks_invalid_arguments(args):
    firewall = AgentFirewall(tool_schemas={"search": SearchArgs}, scanner=_StubScanner())

    with pytest.raises(FirewallBlockedException) as excinfo:
        firewall.evaluate_tool_call("search", args)

    assert excinfo.value.intent == "tool-authorization"


def test_tool_registry_blocks_malformed_argument_payloads():
    firewall = AgentFirewall(tool_schemas={"search": SearchArgs}, scanner=_StubScanner())

    with pytest.raises(FirewallBlockedException, match="Arguments must be a mapping"):
        firewall.evaluate_tool_call("search", ["weather", 5])


def test_tool_registry_blocks_before_protected_tool_executes():
    firewall = AgentFirewall(tool_schemas={"search": SearchArgs}, scanner=_StubScanner())
    executed = False

    @protect_tool(firewall=firewall, tool_name="shell")
    def shell(command: str):
        nonlocal executed
        executed = True

    with pytest.raises(FirewallBlockedException):
        shell("echo safe")

    assert executed is False