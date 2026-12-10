# Middleware Integration

The easiest way to integrate the Agent Firewall into a Python-based agent framework is by using our provided middleware decorators.

These decorators automatically extract payloads, pass them to the firewall, and handle blocking/redaction without cluttering your core agent logic.

## Framework-neutral lifecycle hooks

For frameworks that provide their own callback, middleware, or tool-execution hooks, use `AgentFirewallAdapter`. It has no framework dependencies. Map the framework's events to three points in the agent lifecycle:

1. Call `before_agent(prompt, session_id=...)` before sending user input to the model. A blocked prompt raises `FirewallBlockedException`.
2. Call `before_tool_call(name, args)` immediately before running each tool. Pass its returned argument mapping to the tool; rules may modify it.
3. Call `after_agent(output)` before returning the final response. Use the returned output because egress rules may redact it.

```python
from agent_firewall import AgentFirewallAdapter

hooks = AgentFirewallAdapter(firewall)

def on_user_message(event):
    prompt = hooks.before_agent(event.prompt, session_id=event.session_id)
    return agent.invoke(prompt)

def on_tool_call(event):
    safe_args = hooks.before_tool_call(event.name, event.args)
    return tools[event.name](**safe_args)

def on_agent_response(event):
    return hooks.after_agent(event.output)
```

Async frameworks can use `async_before_agent`, `async_before_tool_call`, and `async_after_agent`; these run synchronous firewall work in a worker thread. The lifecycle methods use plain strings and mappings, so an integration only needs to translate its framework's event shape. For agents outside Python, use the language-neutral [FWaaS HTTP API](fwaas.md).

## 1. Protecting Ingress (User Prompts)

Use `@protect_ingress` to wrap the function that receives user input. It will run all `INGRESS` rules and the LLM predictive scanner.

```python
from agent_firewall import protect_ingress

# Assuming `firewall` is already initialized

@protect_ingress(firewall=firewall)
def generate_response(prompt: str):
    # This function will only execute if the prompt is deemed safe.
    # Otherwise, a FirewallBlockedException is raised.
    return llm.predict(prompt)
```

If your function signature is complex, use a custom extractor to tell the middleware where to find the string to scan:

```python
def extract_message(payload: dict) -> str:
    return payload.get("message", "")

@protect_ingress(firewall=firewall, extract_input=extract_message)
def handle_socket_event(payload: dict):
    pass
```

## 2. Protecting Tool Calls (Runtime)

Use `@protect_tool` to secure the execution of tools. This runs all `TOOL_CALL` rules. The decorator automatically inspects the function signature to capture keyword and positional arguments into a dictionary payload.

```python
from agent_firewall import protect_tool

@protect_tool(firewall=firewall, tool_name="bash")
def run_shell_command(command: str, timeout: int = 30):
    import subprocess
    return subprocess.check_output(command, shell=True)

# Calling run_shell_command("rm -rf /") will be blocked by DestructiveCommandRule
```

For default-deny tool authorization, pass a schema registry when creating the firewall. Only registered tools are allowed, and their arguments must satisfy the corresponding Pydantic model; unknown tools, missing or mistyped fields, and extra fields are blocked before the decorated function runs.

```python
from pydantic import BaseModel, ConfigDict
from agent_firewall import AgentFirewall

class SearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    limit: int

firewall = AgentFirewall(tool_schemas={"web_search": SearchArgs})
```

The registry can also be added explicitly as `ToolAuthorizationRule(tool_schemas)` in `rules`. Set `extra="forbid"` on each schema so undeclared arguments are rejected. This is an opt-in authorization boundary; callers that do not configure a registry retain the existing rule behavior.

## 3. Protecting Egress (Data Exfiltration)

Use `@protect_egress` to wrap the final output of your agent. This runs `EGRESS` rules, which can `BLOCK` or `REDACT` the data.

If a rule returns `REDACT`, the decorator will **modify the return value** of your function before it reaches the caller.
For string outputs, the redacted string is returned directly. For structured outputs, provide both an extractor and a `replace_output` callback; if a rule modifies the extracted value and no callback is supplied, the decorator raises `ValueError` rather than returning potentially sensitive original data.

```python
from agent_firewall import protect_egress

@protect_egress(firewall=firewall)
def query_database(user_id: str):
    # Imagine this returns: "User profile: SSN 123-45-6789"
    return db.get_profile(user_id)

# If PIIRedactorRule is active, the caller receives:
# "User profile: SSN [REDACTED_SSN]"
profile = query_database("user_1")
```

For a structured result, extract the content to scan and provide a callback that safely puts the modified content back into the result:

```python
@protect_egress(
    firewall=firewall,
    extract_output=lambda result: result["message"],
    replace_output=lambda result, message: {**result, "message": message},
)
def generate_response(prompt: str):
    return {"message": agent.invoke(prompt), "metadata": {"source": "agent"}}
```

## Async Agent Functions

The same decorators can wrap `async def` functions, so they can be used with asynchronous agent frameworks without adding a framework-specific adapter. Firewall checks run in a worker thread to avoid blocking the event loop, and tool checks complete before the tool executes.

Configure rules for the tool names and argument shapes used by your framework; decorators enforce the rules you provide but do not infer framework-specific tool schemas.

```python
@protect_ingress(firewall=firewall)
async def generate_response(prompt: str):
    return await llm.ainvoke(prompt)

@protect_tool(firewall=firewall, tool_name="web_search")
async def search_web(query: str):
    return await search_client.search(query)

@protect_egress(firewall=firewall)
async def answer(prompt: str):
    return await agent.ainvoke(prompt)
```
