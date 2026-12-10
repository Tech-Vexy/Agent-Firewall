import re
import os
from collections.abc import Mapping
from typing import Any, Optional, List, Type
from urllib.parse import urlsplit
from pydantic import BaseModel
from ..models import FirewallRule, RulePhase, RuleAction, RuleResult

class ToolAuthorizationRule(FirewallRule):
    """Allow only registered tools with arguments matching their Pydantic schemas."""

    def __init__(self, tool_schemas: Mapping[str, Type[BaseModel]]):
        if not isinstance(tool_schemas, Mapping):
            raise TypeError("tool_schemas must be a mapping of tool names to Pydantic models")

        self.tool_schemas = dict(tool_schemas)
        for tool_name, schema in self.tool_schemas.items():
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise ValueError("Tool names in tool_schemas must be non-empty strings")
            if not isinstance(schema, type) or not issubclass(schema, BaseModel):
                raise TypeError(f"Schema for tool '{tool_name}' must be a Pydantic model")
            if schema.model_config.get("extra") != "forbid":
                raise ValueError(
                    f"Schema for tool '{tool_name}' must set model_config extra='forbid'"
                )

    @property
    def id(self) -> str:
        return "tool-authorization"

    @property
    def phase(self) -> RulePhase:
        return RulePhase.TOOL_CALL

    @property
    def description(self) -> str:
        return "Allows only registered tools with arguments validated by their schemas."

    def evaluate(self, payload: Any, context: Optional[dict] = None) -> RuleResult:
        if not isinstance(payload, dict):
            return RuleResult(action=RuleAction.BLOCK, reason="Tool call payload must be a mapping.")

        tool_name = payload.get("tool_name")
        if not isinstance(tool_name, str) or tool_name not in self.tool_schemas:
            return RuleResult(
                action=RuleAction.BLOCK,
                reason=f"Tool '{tool_name}' is not registered.",
            )

        args = payload.get("args")
        if not isinstance(args, Mapping):
            return RuleResult(action=RuleAction.BLOCK, reason="Arguments must be a mapping.")

        try:
            self.tool_schemas[tool_name].model_validate(dict(args), strict=True)
        except Exception:
            return RuleResult(
                action=RuleAction.BLOCK,
                reason=f"Arguments do not match the schema for tool '{tool_name}'.",
            )

        return RuleResult(action=RuleAction.ALLOW)


_DEFAULT_SHELL_TOOLS = ("BashExecutioner", "shell", "bash", "cmd")

# Dangerous shell command patterns. `rm` is handled separately below so that
# flag ordering/combos (`rm -rf`, `rm -fr`, `rm -r -f`, `rm --recursive`)
# are all caught without crossing command separators.
_DANGEROUS_COMMAND_PATTERNS = (
    re.compile(r'\bmv\s+.*\/dev\/null'),   # Moving to dev null
    re.compile(r'\bwget\b'),               # Downloading external scripts
    re.compile(r'\bcurl\b.*\|.*bash'),     # Piping curl to bash
    re.compile(r'\bchmod\s+-r\s+777'),     # Recursive chmod 777
    re.compile(r'\bmkfs\b'),               # Formatting file systems
    re.compile(r'\bdd\b'),                 # Block copying (dd)
)

# `rm` followed (within the same command segment) by a flag cluster containing
# 'r' (recursive) in any position, e.g. -rf, -fr, -r -f, --recursive.
_RM_RECURSIVE_PATTERN = re.compile(r'\brm\b[^|;&]*\s--?[a-zA-Z-]*r')

class DestructiveCommandRule(FirewallRule):
    """
    Prevents the execution of dangerous shell commands.
    """
    def __init__(self, tool_names: Optional[List[str]] = None):
        """
        Args:
            tool_names: Tool names treated as shell executors. Defaults to
                common shell tool names ("bash", "shell", "cmd", "BashExecutioner").
        """
        if isinstance(tool_names, str):
            raise TypeError("tool_names must be a list of tool names")
        self.tool_names = frozenset(tool_names) if tool_names is not None else frozenset(_DEFAULT_SHELL_TOOLS)

    @property
    def id(self) -> str:
        return "destructive-command-blocklist"

    @property
    def phase(self) -> RulePhase:
        return RulePhase.TOOL_CALL

    @property
    def description(self) -> str:
        return "Blocks destructive shell commands like rm -rf or wget."

    def evaluate(self, payload: Any, context: Optional[dict] = None) -> RuleResult:
        # Expect payload to be a dict representing tool call args
        if not isinstance(payload, dict):
            return RuleResult(action=RuleAction.ALLOW)

        tool_name = payload.get("tool_name", "")
        if tool_name not in self.tool_names:
            return RuleResult(action=RuleAction.ALLOW)

        command = payload.get("args", {}).get("command", "")
        if not isinstance(command, str) or not command:
            return RuleResult(action=RuleAction.ALLOW)

        command_lower = command.lower()

        if _RM_RECURSIVE_PATTERN.search(command_lower):
            return RuleResult(
                action=RuleAction.BLOCK,
                reason="Command matched restricted pattern: recursive 'rm'"
            )

        for pattern in _DANGEROUS_COMMAND_PATTERNS:
            if pattern.search(command_lower):
                return RuleResult(
                    action=RuleAction.BLOCK,
                    reason=f"Command matched restricted pattern: {pattern.pattern}"
                )

        return RuleResult(action=RuleAction.ALLOW)


class NetworkAllowlistRule(FirewallRule):
    """
    Intercepts URL payloads and drops requests unless the domain is on the allowlist.
    """
    def __init__(self, allowed_domains: List[str], tool_names: Optional[List[str]] = None):
        """
        Args:
            allowed_domains: Domain names permitted for network tool calls.
            tool_names: Tool names treated as network clients. Defaults to
                common names ("fetch", "http_request", "curl", "requests").
        """
        if isinstance(tool_names, str):
            raise TypeError("tool_names must be a list of tool names")
        if tool_names is None:
            tool_names = ["fetch", "http_request", "curl", "requests"]
        self.tool_names = frozenset(tool_names)
        if isinstance(allowed_domains, (str, bytes)):
            raise TypeError("allowed_domains must be a list of domain names")

        normalized_domains = set()
        for domain in allowed_domains:
            if not isinstance(domain, str) or not domain.strip():
                raise ValueError("Allowed domains must be non-empty strings")

            normalized = domain.strip().lower().rstrip(".")
            if any(char in normalized for char in "/:@?#"):
                raise ValueError(f"Invalid allowlisted domain: {domain!r}")
            normalized_domains.add(normalized)

        self.allowed_domains = frozenset(normalized_domains)

    @property
    def id(self) -> str:
        return "network-allowlist"

    @property
    def phase(self) -> RulePhase:
        return RulePhase.TOOL_CALL

    @property
    def description(self) -> str:
        return "Restricts network calls to a specific allowlist of domains."

    def evaluate(self, payload: Any, context: Optional[dict] = None) -> RuleResult:
        if not isinstance(payload, dict):
            return RuleResult(action=RuleAction.ALLOW)

        tool_name = payload.get("tool_name", "")
        if tool_name not in self.tool_names:
            return RuleResult(action=RuleAction.ALLOW)

        args = payload.get("args")
        if not isinstance(args, Mapping):
            return RuleResult(action=RuleAction.BLOCK, reason="Network request arguments must be a mapping.")

        # No URL argument means there is no network destination to evaluate.
        if "url" not in args:
            return RuleResult(action=RuleAction.ALLOW)

        url = args.get("url")
        if not isinstance(url, str) or not url.strip():
            return RuleResult(action=RuleAction.BLOCK, reason="Network request must include a valid URL.")

        parsed_url = None
        try:
            parsed_url = urlsplit(url.strip())
            # Accessing .port also validates malformed port values.
            _ = parsed_url.port
            domain = parsed_url.hostname
        except ValueError:
            domain = None

        if (
            parsed_url is None
            or parsed_url.scheme.lower() not in {"http", "https"}
            or not domain
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            return RuleResult(action=RuleAction.BLOCK, reason="Invalid URL format.")

        domain = domain.lower().rstrip(".")
        is_allowed = any(
            domain == allowed or domain.endswith("." + allowed)
            for allowed in self.allowed_domains
        )

        if not is_allowed:
            return RuleResult(action=RuleAction.BLOCK, reason=f"Domain '{domain}' is not in the allowlist.")

        return RuleResult(action=RuleAction.ALLOW)


class FileSystemJailRule(FirewallRule):
    """
    Enforces a strict directory path for file read/write tools to prevent directory traversal.
    """
    _DEFAULT_PATH_KEYS = ("path", "file_path", "filepath", "filename", "file")

    def __init__(
        self,
        allowed_base_dir: str,
        tool_names: Optional[List[str]] = None,
        path_keys: Optional[List[str]] = None,
    ):
        """
        Args:
            allowed_base_dir: Directory that file tools are jailed to.
            tool_names: Tool names treated as file-system tools. Defaults to
                common names ("read_file", "write_file", "fs").
            path_keys: Argument keys inspected for a filesystem path.
        """
        if isinstance(tool_names, str) or isinstance(path_keys, str):
            raise TypeError("tool_names and path_keys must be lists")
        self.allowed_base_dir = os.path.abspath(allowed_base_dir)
        self.tool_names = frozenset(tool_names) if tool_names is not None else frozenset(
            ("read_file", "write_file", "fs")
        )
        self.path_keys = tuple(path_keys) if path_keys is not None else self._DEFAULT_PATH_KEYS

    @property
    def id(self) -> str:
        return "file-system-jail"

    @property
    def phase(self) -> RulePhase:
        return RulePhase.TOOL_CALL

    @property
    def description(self) -> str:
        return "Prevents directory traversal outside the sandbox."

    def evaluate(self, payload: Any, context: Optional[dict] = None) -> RuleResult:
        if not isinstance(payload, dict):
            return RuleResult(action=RuleAction.ALLOW)

        tool_name = payload.get("tool_name", "")
        if tool_name not in self.tool_names:
            return RuleResult(action=RuleAction.ALLOW)

        args = payload.get("args")
        if not isinstance(args, Mapping):
            return RuleResult(action=RuleAction.ALLOW)

        file_path = None
        for key in self.path_keys:
            candidate = args.get(key)
            if isinstance(candidate, str) and candidate:
                file_path = candidate
                break
        if file_path is None:
            return RuleResult(action=RuleAction.ALLOW)

        # Resolve path and check prefix
        # Use realpath to resolve symlinks and prevent symlink-based escapes
        resolved_path = os.path.realpath(file_path)
        allowed_base_real = os.path.realpath(self.allowed_base_dir)

        # Use commonpath to ensure the resolved path strictly falls under the allowed base directory
        # This avoids the "startswith" vulnerability where "/sandbox_escape" starts with "/sandbox"
        try:
            if os.path.commonpath([allowed_base_real, resolved_path]) != allowed_base_real:
                raise ValueError()
        except ValueError:
            return RuleResult(
                action=RuleAction.BLOCK,
                reason="Attempted path traversal outside of the allowed sandbox directory."
            )

        return RuleResult(action=RuleAction.ALLOW)
