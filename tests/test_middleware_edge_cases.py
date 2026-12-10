import asyncio
import pytest
from agent_firewall import AgentFirewall, protect_tool, protect_egress
from agent_firewall.llm_scanner import LLMScanner
from agent_firewall.models import ScanResult
from unittest.mock import MagicMock

@pytest.fixture
def mock_scanner(mocker):
    scanner = LLMScanner(api_key="fake")
    mocker.patch.object(scanner, 'scan', return_value=ScanResult(is_safe=True))
    return scanner

def test_protect_ingress_fallback_extractor(mock_scanner):
    """Test the fallback mechanism of default_extractor in protect_ingress."""
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.verify = MagicMock()

    from agent_firewall import protect_ingress

    @protect_ingress(firewall=firewall)
    def dummy_agent(*args, **kwargs):
        return "ok"

    # Test kwarg 'prompt'
    dummy_agent(prompt="test prompt")
    firewall.verify.assert_called_with("test prompt", session_id=None)

    # Test kwarg 'input'
    dummy_agent(input="test input")
    firewall.verify.assert_called_with("test input", session_id=None)

    # Test kwarg 'code'
    dummy_agent(code="test code")
    firewall.verify.assert_called_with("test code", session_id=None)

    # Test positional arg fallback
    dummy_agent("generic positional arg")
    firewall.verify.assert_called_with("generic positional arg", session_id=None)

    # Test no args (should return empty string and not call verify)
    firewall.verify.reset_mock()
    dummy_agent()
    firewall.verify.assert_not_called()

def test_protect_tool_fallback_extractor(mock_scanner):
    """Test the fallback mechanism of default_args_extractor when inspect.signature fails."""
    firewall = AgentFirewall(scanner=mock_scanner)

    # We mock the evaluate_tool_call so it doesn't raise, we just want to see the args extracted
    firewall.evaluate_tool_call = MagicMock()

    @protect_tool(firewall=firewall, tool_name="dummy")
    def tool_kwargs(**kwargs):
        return "ok"

    # With kwargs
    # The signature inspection resolves **kwargs to a param named 'kwargs' containing a dict: {"kwargs": {"cmd": "test"}}
    tool_kwargs(cmd="test")
    firewall.evaluate_tool_call.assert_called_with("dummy", {"kwargs": {"cmd": "test"}})

    @protect_tool(firewall=firewall, tool_name="dummy")
    def tool_dict_arg(*args):
        return "ok"

    # With dict arg
    tool_dict_arg({"path": "/foo"})
    firewall.evaluate_tool_call.assert_called_with("dummy", {"args": ({"path": "/foo"},)})

    # With empty
    tool_dict_arg()
    firewall.evaluate_tool_call.assert_called_with("dummy", {"args": ()})

def test_protect_egress_custom_extractor_returns_none(mock_scanner):
    """Test that protect_egress skips evaluation if extractor returns None."""
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.evaluate_egress = MagicMock()

    def extractor_none(result):
        return None

    @protect_egress(firewall=firewall, extract_output=extractor_none)
    def my_agent():
        return "complex_object"

    res = my_agent()
    assert res == "complex_object"
    firewall.evaluate_egress.assert_not_called()

def test_protect_egress_fails_closed_for_modified_non_string_result(mock_scanner):
    """Test that structured output cannot bypass a requested redaction."""
    firewall = AgentFirewall(scanner=mock_scanner)
    # mock evaluate_egress to simulate a REDACT modification
    firewall.evaluate_egress = MagicMock(return_value="REDACTED")

    @protect_egress(firewall=firewall)
    def my_agent_dict():
        return {"data": "secret"}

    with pytest.raises(ValueError, match="replace_output callback"):
        my_agent_dict()

    firewall.evaluate_egress.assert_called_once_with({"data": "secret"})


def test_protect_egress_preserves_unmodified_structured_result(mock_scanner):
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.evaluate_egress = MagicMock(side_effect=lambda payload: payload)

    @protect_egress(firewall=firewall)
    def my_agent():
        return {"data": "safe"}

    assert my_agent() == {"data": "safe"}


def test_protect_egress_replaces_extracted_structured_output(mock_scanner):
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.evaluate_egress = MagicMock(return_value="redacted secret")

    @protect_egress(
        firewall=firewall,
        extract_output=lambda result: result["data"],
        replace_output=lambda result, payload: {**result, "data": payload},
    )
    def my_agent():
        return {"data": "secret", "status": "ok"}

    assert my_agent() == {"data": "redacted secret", "status": "ok"}
    firewall.evaluate_egress.assert_called_once_with("secret")


def test_async_protect_ingress(mock_scanner):
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.verify = MagicMock()

    from agent_firewall import protect_ingress

    @protect_ingress(firewall=firewall)
    async def async_agent(prompt: str):
        return f"processed: {prompt}"

    result = asyncio.run(async_agent("safe prompt"))

    assert result == "processed: safe prompt"
    firewall.verify.assert_called_once_with("safe prompt", session_id=None)


def test_async_protect_tool_blocks_before_execution(mock_scanner):
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.evaluate_tool_call = MagicMock(side_effect=RuntimeError("blocked"))
    executed = False

    @protect_tool(firewall=firewall, tool_name="async_tool")
    async def async_tool(command: str):
        nonlocal executed
        executed = True
        return "executed"

    with pytest.raises(RuntimeError, match="blocked"):
        asyncio.run(async_tool("dangerous command"))

    assert executed is False
    firewall.evaluate_tool_call.assert_called_once_with(
        "async_tool", {"command": "dangerous command"}
    )


def test_async_protect_egress_redacts_result(mock_scanner):
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.evaluate_egress = MagicMock(return_value="redacted output")

    @protect_egress(firewall=firewall)
    async def async_agent():
        return "original output"

    result = asyncio.run(async_agent())

    assert result == "redacted output"
    firewall.evaluate_egress.assert_called_once_with("original output")


def test_async_protect_egress_replaces_extracted_structured_output(mock_scanner):
    firewall = AgentFirewall(scanner=mock_scanner)
    firewall.evaluate_egress = MagicMock(return_value="redacted secret")

    @protect_egress(
        firewall=firewall,
        extract_output=lambda result: result["data"],
        replace_output=lambda result, payload: {**result, "data": payload},
    )
    async def async_agent():
        return {"data": "secret", "status": "ok"}

    result = asyncio.run(async_agent())

    assert result == {"data": "redacted secret", "status": "ok"}
    firewall.evaluate_egress.assert_called_once_with("secret")
