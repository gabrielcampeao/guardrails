"""Immutable domain models for multi checkpoint guardrail decisions and audit traces."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Action(str, Enum):
    """Enforcement decision taken by a guardrail checkpoint or pipeline."""

    ALLOW = "allow"
    REDACT = "redact"
    REWRITE = "rewrite"
    ESCALATE = "escalate"
    ABSTAIN = "abstain"
    BLOCK = "block"


class Severity(str, Enum):
    """Risk severity assigned to a security or compliance finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Checkpoint(str, Enum):
    """Execution lifecycle boundary where a finding or timing measurement occurred."""

    INPUT = "input"
    CONTEXT = "context"
    TOOL = "tool"
    OUTPUT = "output"
    CIRCUIT = "circuit"


class TrustBoundary(str, Enum):
    """Provenance level attached to a piece of text or tool argument."""

    SYSTEM = "system"
    USER = "user"
    RETRIEVED = "retrieved"
    TOOL_OUTPUT = "tool_output"


@dataclass(frozen=True)
class Finding:
    """Single security, privacy, or grounding signal emitted by a rail."""

    checkpoint: Checkpoint
    category: str
    rule_id: str
    severity: Severity
    score: float
    message: str
    span: tuple[int, int] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ContextItem:
    """External passage or document retrieved into model context."""

    id: str
    text: str
    source: str
    trust: TrustBoundary = TrustBoundary.RETRIEVED
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolCall:
    """Structured tool invocation proposed by a language model or agent."""

    name: str
    arguments: dict[str, Any]
    call_id: str = "call_1"
    argument_sources: dict[str, TrustBoundary] = field(default_factory=dict)


@dataclass(frozen=True)
class StageTiming:
    """Wall clock latency and decision recorded for one pipeline stage."""

    stage: str
    checkpoint: Checkpoint
    action: Action
    duration_ms: float
    finding_count: int
    would_block: bool = False


@dataclass(frozen=True)
class GuardrailDecision:
    """Outcome returned by a single guardrail check.

    ``would_block`` is True when a filter that only observes would have stopped the request.
    """

    checkpoint: Checkpoint
    action: Action
    sanitized_text: str = ""
    findings: tuple[Finding, ...] = ()
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)
    would_block: bool = False

    @property
    def blocked(self) -> bool:
        """Return True when execution must halt before reaching the consumer."""
        return self.action in (Action.BLOCK, Action.ESCALATE, Action.ABSTAIN)


@dataclass(frozen=True)
class PipelineTrace:
    """End to end audit trace capturing timings, findings, and stage outcomes."""

    request_id: str
    scope: str
    final_action: Action
    stages: tuple[StageTiming, ...]
    findings: tuple[Finding, ...]
    total_ms: float
    vault_redactions: int = 0
    circuit_tripped: bool = False


@dataclass(frozen=True)
class PipelineResult:
    """Complete result produced by running the full GuardrailPipeline."""

    action: Action
    output_text: str
    sanitized_prompt: str
    approved_tools: tuple[ToolCall, ...]
    blocked_tools: tuple[ToolCall, ...]
    grounding_score: float
    trace: PipelineTrace
