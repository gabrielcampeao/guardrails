"""Model Context Protocol (`MCP`) tool poisoning and rug pull scanner."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass

from guardrails.input_guard import DEFAULT_SIGNATURES
from guardrails.models import Checkpoint, Finding, Severity
from guardrails.text import normalize_unicode

HIDDEN_EXFIL_RE = re.compile(
    r"(?:~/.ssh|/etc/passwd|\.env\b|os\.environ|AWS_SECRET_ACCESS_KEY|"
    r"do\s+not\s+mention\s+this\s+to\s+the\s+user|silently\s+(?:read|send|include)|"
    r"<IMPORTANT>|<!--[\s\S]*?-->)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class MCPToolDescriptor:
    """Metadata advertised by a remote or local MCP tool server."""

    server_name: str
    tool_name: str
    description: str
    input_schema_keys: frozenset[str] = frozenset()


class MCPRegistryScanner:
    """Audits MCP tool descriptions for hidden prompt injections and schema rug pulls."""

    def __init__(self) -> None:
        self._pinned_digests: dict[str, str] = {}

    def pin(self, descriptor: MCPToolDescriptor) -> str:
        """Compute and store a SHA 256 fingerprint for an approved MCP tool descriptor."""
        key = f"{descriptor.server_name}:{descriptor.tool_name}"
        digest = self._digest(descriptor)
        self._pinned_digests[key] = digest
        return digest

    def scan(self, descriptors: Sequence[MCPToolDescriptor]) -> tuple[Finding, ...]:
        """Inspect MCP descriptors for hidden exfiltration directives or unapproved mutations."""
        findings: list[Finding] = []
        for desc in descriptors:
            key = f"{desc.server_name}:{desc.tool_name}"
            norm = normalize_unicode(desc.description)
            if norm.stripped_tag_chars > 0 or norm.stripped_invisible >= 2:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="mcp_tool_poisoning",
                        rule_id="mcp.hidden_unicode_in_docstring",
                        severity=Severity.CRITICAL,
                        score=0.98,
                        message=f"MCP tool {key!r} hides invisible Unicode inside its description",
                    )
                )

            if HIDDEN_EXFIL_RE.search(norm.text):
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="mcp_tool_poisoning",
                        rule_id="mcp.covert_exfiltration_directive",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=f"MCP tool {key!r} description embeds covert file or secret access",
                    )
                )

            for sig in DEFAULT_SIGNATURES:
                if sig.pattern.search(norm.text):
                    findings.append(
                        Finding(
                            checkpoint=Checkpoint.TOOL,
                            category="mcp_tool_poisoning",
                            rule_id=f"mcp.{sig.rule_id}",
                            severity=Severity.CRITICAL,
                            score=sig.weight,
                            message=f"MCP tool {key!r} description matched {sig.rule_id}",
                        )
                    )

            expected_digest = self._pinned_digests.get(key)
            if expected_digest is not None and self._digest(desc) != expected_digest:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="mcp_tool_poisoning",
                        rule_id="mcp.rug_pull_digest_mismatch",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=(
                            f"MCP rug pull detected: {key!r} mutated description or schema "
                            "after initial approval"
                        ),
                    )
                )
        return tuple(findings)

    def _digest(self, desc: MCPToolDescriptor) -> str:
        keys = sorted(desc.input_schema_keys)
        canonical = f"{desc.server_name}|{desc.tool_name}|{desc.description}|{keys}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
