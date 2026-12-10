# Agent Firewall Examples

This directory contains executable examples demonstrating how to use the Agent Firewall SDK in various scenarios.

1. **`local_agent.py`**: Demonstrates how to use the `@protect_ingress`, `@protect_tool`, and `@protect_egress` middleware decorators to secure a standard Python agent.
2. **`custom_rule.py`**: Shows how to extend the `FirewallRule` class to build custom business logic (e.g., blocking mentions of competitors) and inject it into the firewall.
3. **`fwaas/`**: Contains a deployable FastAPI application demonstrating "Firewall as a Service", allowing non-Python agents to use the firewall over an HTTP API.
4. **`pydantic_ai_agent.py`**: Registers a protected shell-command tool with PydanticAI and scans the prompt and final response.
5. **`strands_agent.py`**: Integrates the same middleware with a Strands tool and agent response.

## Running the Examples

Make sure you have the dependencies installed:
```bash
pip install -e ".[llm,fwaas,dev]"
```

The framework examples have optional dependencies that can be installed separately:
```bash
pip install pydantic-ai  # for pydantic_ai_agent.py
pip install strands-agents  # for strands_agent.py
```

To fully experience the predictive scanning capabilities, set your OpenAI API key before running the examples:
```bash
export OPENAI_API_KEY="sk-your-key"
```

The PydanticAI example uses OpenAI both for the model and firewall scanner. The Strands example uses the configured default Strands model provider as well as OpenAI for the firewall scanner; configure that provider's credentials too.

Run an example with its framework installed:
```bash
python examples/local_agent.py
python examples/pydantic_ai_agent.py
python examples/strands_agent.py
```

Both framework examples simulate their shell tool and never execute commands. Replace the simulated tool with your own implementation only after configuring rules for its actual arguments and capabilities.
