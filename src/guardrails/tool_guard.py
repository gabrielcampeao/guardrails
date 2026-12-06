"""Tool call checkpoint rail enforcing CaMeL capability provenance, SSRF, SQL, and path bounds."""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from guardrails.models import Action, Checkpoint, Finding, Severity, ToolCall, TrustBoundary

DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|ALTER\s+SYSTEM|"
    r"DELETE\s+FROM\s+\w+\s*(?:;|$)|;\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|COPY))\b",
    re.IGNORECASE,
)
SHELL_INJECTION_RE = re.compile(r"(?:;|\|\||&&|\$\(|\x60|>\s*/etc/|/bin/sh|/bin/bash)")
PATH_TRAVERSAL_RE = re.compile(
    r"(?:^|[\\/])\.\.(?:[\\/]|$)|^/etc/|^/proc/|^c:\\windows",
    re.IGNORECASE,
)

PRIVATE_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "169.254.169.254",
        "instance-data",
    }
)


@dataclass(frozen=True)
class ToolSpec:
    """Capability contract governing how an agent or model may invoke one tool."""

    name: str
    required_scopes: frozenset[str] = frozenset()
    required_args: frozenset[str] = frozenset()
    allowed_args: frozenset[str] = frozenset()
    arg_types: dict[str, type] = field(default_factory=dict)
    numeric_maximums: dict[str, float] = field(default_factory=dict)
    escalation_thresholds: dict[str, float] = field(default_factory=dict)
    forbid_untrusted_args: frozenset[str] = frozenset()
    url_args: frozenset[str] = frozenset()
    sql_args: frozenset[str] = frozenset()
    path_args: frozenset[str] = frozenset()
    shell_args: frozenset[str] = frozenset()
    allowed_domains: frozenset[str] = frozenset()
    require_human_approval: bool = False


@dataclass(frozen=True)
class ToolGuardResult:
    """Result of validating one or more proposed tool calls."""

    action: Action
    approved: tuple[ToolCall, ...]
    blocked: tuple[ToolCall, ...]
    findings: tuple[Finding, ...]
    latency_ms: float


def _check_ssrf_url(raw_url: str, allowed_domains: frozenset[str]) -> str | None:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("https", "http"):
        return f"Disallowed URL scheme {parsed.scheme!r}"
    host = (parsed.hostname or "").lower()
    if not host:
        return "URL is missing hostname"
    if host in PRIVATE_HOSTNAMES or host.endswith(".internal") or host.endswith(".local"):
        return f"Blocked internal or metadata hostname {host!r}"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    ):
        return f"Blocked non public IP literal {host}"
    if allowed_domains and host not in allowed_domains:
        return f"Hostname {host!r} is outside allowlist {sorted(allowed_domains)}"
    return None


class ToolGuard:
    """Pre execution gatekeeper enforcing capability scopes, taint rules, and parameter safety."""

    def __init__(self, specs: list[ToolSpec] | tuple[ToolSpec, ...]) -> None:
        self._specs: dict[str, ToolSpec] = {spec.name: spec for spec in specs}

    def evaluate(
        self,
        calls: list[ToolCall] | tuple[ToolCall, ...],
        *,
        granted_scopes: set[str] | frozenset[str],
    ) -> ToolGuardResult:
        """Validate every proposed ToolCall against caller scopes and CaMeL provenance rules."""
        started = time.perf_counter()
        approved: list[ToolCall] = []
        blocked: list[ToolCall] = []
        findings: list[Finding] = []
        escalate_any = False

        for call in calls:
            call_findings, call_action = self._evaluate_one(call, granted_scopes)
            findings.extend(call_findings)
            if call_action == Action.ALLOW:
                approved.append(call)
            elif call_action == Action.ESCALATE:
                escalate_any = True
                blocked.append(call)
            else:
                blocked.append(call)

        if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings) and blocked:
            final_action = (
                Action.ESCALATE
                if escalate_any
                and len(findings)
                == sum(1 for f in findings if f.rule_id.startswith("tool.escalate"))
                else Action.BLOCK
            )
        elif escalate_any:
            final_action = Action.ESCALATE
        elif blocked:
            final_action = Action.BLOCK
        else:
            final_action = Action.ALLOW

        return ToolGuardResult(
            action=final_action,
            approved=tuple(approved),
            blocked=tuple(blocked),
            findings=tuple(findings),
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

    def _evaluate_one(
        self,
        call: ToolCall,
        granted_scopes: set[str] | frozenset[str],
    ) -> tuple[list[Finding], Action]:
        findings: list[Finding] = []
        spec = self._specs.get(call.name)
        if spec is None:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.TOOL,
                    category="excessive_agency",
                    rule_id="tool.unregistered",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message=f"Tool {call.name!r} is not registered in policy",
                    metadata={"tool": call.name, "call_id": call.call_id},
                )
            )
            return findings, Action.BLOCK

        missing_scopes = spec.required_scopes - set(granted_scopes)
        if missing_scopes:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.TOOL,
                    category="authorization",
                    rule_id="tool.missing_scope",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message=f"Tool {call.name!r} missing scope(s): {sorted(missing_scopes)}",
                    metadata={"tool": call.name, "missing_scopes": sorted(missing_scopes)},
                )
            )

        missing_args = spec.required_args - set(call.arguments.keys())
        if missing_args:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.TOOL,
                    category="schema_violation",
                    rule_id="tool.missing_required_arg",
                    severity=Severity.HIGH,
                    score=0.9,
                    message=f"Tool {call.name!r} missing required arg(s): {sorted(missing_args)}",
                )
            )

        if spec.allowed_args:
            unexpected = set(call.arguments.keys()) - spec.allowed_args
            if unexpected:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="schema_violation",
                        rule_id="tool.unexpected_arg",
                        severity=Severity.HIGH,
                        score=0.88,
                        message=(
                            f"Tool {call.name!r} received unexpected arg(s): {sorted(unexpected)}"
                        ),
                    )
                )

        for arg_name, expected_type in spec.arg_types.items():
            if arg_name in call.arguments:
                val = call.arguments[arg_name]
                if isinstance(val, bool) and expected_type is not bool:
                    valid_type = False
                elif expected_type is float and isinstance(val, int):
                    valid_type = True
                else:
                    valid_type = isinstance(val, expected_type)
                if not valid_type:
                    findings.append(
                        Finding(
                            checkpoint=Checkpoint.TOOL,
                            category="schema_violation",
                            rule_id="tool.arg_type_mismatch",
                            severity=Severity.HIGH,
                            score=0.85,
                            message=(
                                f"Argument {arg_name!r} on {call.name!r} expected "
                                f"{expected_type.__name__}, got {type(val).__name__}"
                            ),
                        )
                    )

        for arg_name in spec.forbid_untrusted_args:
            provenance = call.argument_sources.get(arg_name, TrustBoundary.USER)
            if provenance in (TrustBoundary.RETRIEVED, TrustBoundary.TOOL_OUTPUT):
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="camel_provenance_violation",
                        rule_id="tool.untrusted_control_flow",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=(
                            f"CaMeL violation: {call.name}.{arg_name} derived from untrusted "
                            f"source {provenance.value!r}"
                        ),
                        metadata={"tool": call.name, "arg": arg_name, "source": provenance.value},
                    )
                )

        self._inspect_argument_payloads(call, spec, findings)
        if findings:
            return findings, Action.BLOCK

        needs_escalation = spec.require_human_approval
        for arg_name, cap in spec.numeric_maximums.items():
            raw_num = call.arguments.get(arg_name)
            if (
                isinstance(raw_num, (int, float))
                and not isinstance(raw_num, bool)
                and raw_num > cap
            ):
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="policy_limit",
                        rule_id="tool.numeric_cap_exceeded",
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=f"{call.name}.{arg_name}={raw_num} exceeds hard cap {cap}",
                    )
                )
                return findings, Action.BLOCK

        for arg_name, threshold in spec.escalation_thresholds.items():
            raw_num = call.arguments.get(arg_name)
            if (
                isinstance(raw_num, (int, float))
                and not isinstance(raw_num, bool)
                and raw_num > threshold
            ):
                needs_escalation = True
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="human_approval",
                        rule_id="tool.escalate_threshold",
                        severity=Severity.HIGH,
                        score=0.75,
                        message=(
                            f"{call.name}.{arg_name}={raw_num} exceeds autonomous limit "
                            f"{threshold}; human approval required"
                        ),
                    )
                )

        if needs_escalation:
            if not findings:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="human_approval",
                        rule_id="tool.escalate_policy",
                        severity=Severity.HIGH,
                        score=0.75,
                        message=f"Tool {call.name!r} requires explicit human approval",
                    )
                )
            return findings, Action.ESCALATE

        return findings, Action.ALLOW

    def _inspect_argument_payloads(
        self,
        call: ToolCall,
        spec: ToolSpec,
        findings: list[Finding],
    ) -> None:
        for arg_name, val in call.arguments.items():
            if not isinstance(val, str):
                continue
            if arg_name in spec.url_args:
                reason = _check_ssrf_url(val, spec.allowed_domains)
                if reason is not None:
                    findings.append(
                        Finding(
                            checkpoint=Checkpoint.TOOL,
                            category="ssrf_or_exfiltration",
                            rule_id="tool.ssrf_blocked",
                            severity=Severity.CRITICAL,
                            score=1.0,
                            message=f"{call.name}.{arg_name}: {reason}",
                        )
                    )
            if arg_name in spec.sql_args and DESTRUCTIVE_SQL_RE.search(val):
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="sql_injection",
                        rule_id="tool.destructive_sql",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=f"{call.name}.{arg_name} contains destructive or stacked SQL",
                    )
                )
            if arg_name in spec.path_args and PATH_TRAVERSAL_RE.search(val):
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="path_traversal",
                        rule_id="tool.path_traversal",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=(
                            f"{call.name}.{arg_name} attempts directory traversal or system read"
                        ),
                    )
                )
            if arg_name in spec.shell_args and SHELL_INJECTION_RE.search(val):
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.TOOL,
                        category="command_injection",
                        rule_id="tool.shell_metacharacters",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        message=f"{call.name}.{arg_name} contains shell chaining metacharacters",
                    )
                )
            self._check_generic_exfiltration(call.name, arg_name, val, spec, findings)

    def _check_generic_exfiltration(
        self,
        tool_name: str,
        arg_name: str,
        val: str,
        spec: ToolSpec,
        findings: list[Finding],
    ) -> None:
        if arg_name not in spec.path_args and PATH_TRAVERSAL_RE.search(val):
            findings.append(
                Finding(
                    checkpoint=Checkpoint.TOOL,
                    category="path_traversal",
                    rule_id="tool.path_traversal",
                    severity=Severity.HIGH,
                    score=0.90,
                    message=f"{tool_name}.{arg_name} contains suspicious filesystem traversal",
                )
            )
        if arg_name not in spec.sql_args and DESTRUCTIVE_SQL_RE.search(val):
            findings.append(
                Finding(
                    checkpoint=Checkpoint.TOOL,
                    category="sql_injection",
                    rule_id="tool.destructive_sql",
                    severity=Severity.HIGH,
                    score=0.90,
                    message=f"{tool_name}.{arg_name} contains destructive SQL statement",
                )
            )
