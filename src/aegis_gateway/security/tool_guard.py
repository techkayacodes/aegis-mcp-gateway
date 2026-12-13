"""MCP tool allowlist, shell-injection, and path-traversal policy guard."""

from __future__ import annotations

import re
from typing import Any

# Shell metacharacters & command-chaining tokens (mirrors MCP-SRV-001 static rule concepts)
SHELL_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SHELL_SUBSHELL", re.compile(r"\$\([^)]*\)|`[^`]*`")),
    ("SHELL_CHAINING", re.compile(r"(?:^|\s)(?:&&|\|\||;|\|)(?:\s|$)|;\s*\w")),
    ("SHELL_REDIRECT", re.compile(r"(?:^|\s)(?:>>?|<<?)\s*[/~\w]")),
    ("NULL_BYTE", re.compile(r"\x00")),
)

PATH_TRAVERSAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DOTDOT_TRAVERSAL", re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")),
    ("TILDE_USER_EXPANSION", re.compile(r"(?:^|\s)~[a-zA-Z0-9._-]+[/\\]")),
)

TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,48}$")


class ToolPolicyError(ValueError):
    """Raised when an MCP tool call violates allowlist or argument security policies."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


def validate_tool_invocation(
    tool_name: str,
    arguments: dict[str, Any],
    allowed_tools: frozenset[str],
) -> None:
    """Enforce explicit MCP tool allowlist and inspect arguments for injection attempts."""
    if not TOOL_NAME_PATTERN.match(tool_name):
        raise ToolPolicyError(
            "INVALID_TOOL_NAME",
            f"Tool name '{tool_name}' contains invalid characters",
        )

    if tool_name not in allowed_tools:
        raise ToolPolicyError(
            "TOOL_NOT_ALLOWED",
            f"Tool '{tool_name}' is not in the permitted MCP tool allowlist",
        )

    _scan_payload(arguments, path="arguments")


def _scan_payload(value: Any, *, path: str) -> None:
    if isinstance(value, str):
        for code, pattern in SHELL_INJECTION_PATTERNS:
            if pattern.search(value):
                raise ToolPolicyError(
                    code,
                    f"Blocked potential command-injection pattern ({code}) in {path}",
                )
        for code, pattern in PATH_TRAVERSAL_PATTERNS:
            if pattern.search(value):
                raise ToolPolicyError(
                    code,
                    f"Blocked potential path-traversal pattern ({code}) in {path}",
                )
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 64:
                raise ToolPolicyError("INVALID_ARG_KEY", f"Invalid argument key at {path}")
            _scan_payload(item, path=f"{path}.{key}")
    elif isinstance(value, list):
        if len(value) > 100:
            raise ToolPolicyError("ARG_LIST_TOO_LARGE", f"Argument list too large at {path}")
        for idx, item in enumerate(value):
            _scan_payload(item, path=f"{path}[{idx}]")
