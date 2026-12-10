import asyncio
import inspect
from collections.abc import Mapping
from functools import wraps
from typing import Callable, Any
from .firewall import AgentFirewall

def protect_ingress(
    firewall: AgentFirewall,
    extract_input: Callable[..., str] = None,
    extract_session_id: Callable[..., str | None] = None
):
    """
    A generic Python decorator (middleware) to protect an ingress function (e.g., handling user prompts).
    This will run both the modular INGRESS rules and the LLM scanner.

    Args:
        firewall: An instance of AgentFirewall.
        extract_input: A callable that takes the decorated function's args and kwargs,
                       and returns a single string to be scanned by the firewall.
                       If None, the decorator will attempt to cast the first positional
                       argument or the 'prompt' / 'input' kwarg to a string.
        extract_session_id: A callable that returns the session ID string to maintain
                            predictive memory across calls.
    """
    def default_extractor(*args, **kwargs) -> str:
        # Try to find something that looks like an input prompt or code
        if 'prompt' in kwargs:
            return str(kwargs['prompt'])
        if 'input' in kwargs:
            return str(kwargs['input'])
        if 'code' in kwargs:
            return str(kwargs['code'])
        if args:
            return str(args[0])
        return ""

    def default_session_extractor(*args, **kwargs) -> str | None:
        if 'session_id' in kwargs:
            return str(kwargs['session_id'])
        return None

    extractor = extract_input if extract_input else default_extractor
    session_extractor = extract_session_id if extract_session_id else default_session_extractor

    def decorator(func: Callable) -> Callable:
        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args, **kwargs) -> Any:
                text_to_scan = extractor(*args, **kwargs)
                session_id = session_extractor(*args, **kwargs)

                if text_to_scan:
                    await asyncio.to_thread(firewall.verify, text_to_scan, session_id=session_id)

                return await func(*args, **kwargs)

            return async_wrapper

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            text_to_scan = extractor(*args, **kwargs)
            session_id = session_extractor(*args, **kwargs)

            # Verify with the firewall (raises FirewallBlockedException if unsafe)
            # Note: `verify` will also run the modular ingress rules under the hood
            if text_to_scan:
                firewall.verify(text_to_scan, session_id=session_id)

            return func(*args, **kwargs)
        return wrapper
    return decorator


def _modified_tool_args(evaluated_payload: Any, original_args: dict) -> dict | None:
    """Extract redacted arguments from an evaluated tool-call payload.

    Returns the new args dict when a TOOL_CALL rule modified them, else None.
    """
    if not isinstance(evaluated_payload, Mapping):
        return None
    new_args = evaluated_payload.get("args")
    if not isinstance(new_args, Mapping):
        return None
    new_args = dict(new_args)
    return new_args if new_args != original_args else None


def _bind_modified_args(func: Callable, new_args: dict) -> tuple:
    """Re-bind firewall-modified arguments through the function signature.

    ``new_args`` maps parameter names to values (as produced by the args
    extractor). Returns an ``(args, kwargs)`` pair suitable for calling
    ``func``. Falls back to a plain keyword call when the modified args don't
    map cleanly onto the signature.
    """
    try:
        bound = inspect.signature(func).bind(**new_args)
        bound.apply_defaults()
        return bound.args, bound.kwargs
    except TypeError:
        return (), dict(new_args)


def protect_tool(
    firewall: AgentFirewall,
    tool_name: str,
    extract_args: Callable[..., dict] = None
):
    """
    Decorator to protect a tool execution function. Runs TOOL_CALL rules.

    If a rule redacts the tool arguments, the wrapped function is invoked with
    the modified arguments rather than the originals.
    """

    def decorator(func: Callable) -> Callable:

        def default_args_extractor(*args, **kwargs) -> dict:
            # Bind arguments to the function signature to capture positional and keyword args
            # accurately into a single dictionary
            try:
                sig = inspect.signature(func)
                bound_args = sig.bind(*args, **kwargs)
                bound_args.apply_defaults()
                return dict(bound_args.arguments)
            except Exception:
                # Fallback
                if kwargs:
                    return kwargs
                if args and isinstance(args[0], dict):
                    return args[0]
                return {}

        extractor = extract_args if extract_args else default_args_extractor

        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args, **kwargs) -> Any:
                tool_args = extractor(*args, **kwargs)
                evaluated = await asyncio.to_thread(
                    firewall.evaluate_tool_call, tool_name, tool_args
                )
                new_args = _modified_tool_args(evaluated, tool_args)
                if new_args is not None:
                    bound_args, bound_kwargs = _bind_modified_args(func, new_args)
                    return await func(*bound_args, **bound_kwargs)
                return await func(*args, **kwargs)

            return async_wrapper

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            tool_args = extractor(*args, **kwargs)

            # Evaluate tool call rules (raises exception if blocked)
            evaluated = firewall.evaluate_tool_call(tool_name, tool_args)
            new_args = _modified_tool_args(evaluated, tool_args)
            if new_args is not None:
                bound_args, bound_kwargs = _bind_modified_args(func, new_args)
                return func(*bound_args, **bound_kwargs)

            return func(*args, **kwargs)
        return wrapper
    return decorator


def protect_egress(
    firewall: AgentFirewall,
    extract_output: Callable[[Any], Any] = None,
    replace_output: Callable[[Any, Any], Any] = None
):
    """
    Decorator to protect agent output. Runs EGRESS rules and redacts output if necessary.

    `replace_output` reinserts a modified extracted payload into a complex result.
    """
    def default_extractor(result: Any) -> Any:
        return result

    extractor = extract_output if extract_output else default_extractor

    def apply_modified_payload(result: Any, payload: Any, modified_payload: Any) -> Any:
        try:
            unchanged = bool(modified_payload == payload)
        except Exception:
            unchanged = modified_payload is payload

        if unchanged:
            return result
        if replace_output:
            return replace_output(result, modified_payload)
        if isinstance(result, str):
            return modified_payload
        raise ValueError(
            "Egress output was modified, but it cannot be applied to this result. "
            "Provide a replace_output callback to safely update structured outputs."
        )

    def decorator(func: Callable) -> Callable:
        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args, **kwargs) -> Any:
                result = await func(*args, **kwargs)
                payload_to_scan = extractor(result)

                if payload_to_scan is not None:
                    modified_payload = await asyncio.to_thread(firewall.evaluate_egress, payload_to_scan)
                    return apply_modified_payload(result, payload_to_scan, modified_payload)

                return result

            return async_wrapper

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # 1. Run the actual agent function
            result = func(*args, **kwargs)

            # 2. Extract the string/payload to scan
            payload_to_scan = extractor(result)

            # 3. Evaluate EGRESS rules
            if payload_to_scan is not None:
                modified_payload = firewall.evaluate_egress(payload_to_scan)
                return apply_modified_payload(result, payload_to_scan, modified_payload)

            return result
        return wrapper
    return decorator
