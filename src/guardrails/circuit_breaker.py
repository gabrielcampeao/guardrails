"""Agentic circuit breaker and streaming token rolling window guardrail."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import Enum

from guardrails.models import Action, Checkpoint, Finding, Severity, ToolCall
from guardrails.output_guard import UNSAFE_MARKDOWN_RE
from guardrails.privacy import PrivacyVault


class CircuitState(str, Enum):
    """Operational state of an agentic execution circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class StreamChunkResult:
    """Incrementally validated text emitted by StreamingOutputGuard."""

    emitted_text: str
    halted: bool
    findings: tuple[Finding, ...]


class AgentCircuitBreaker:
    """Prevents runaway stochastic tool loops, repeated blocks, and budget exhaustion."""

    def __init__(
        self,
        *,
        max_consecutive_blocks: int = 3,
        max_identical_tool_calls: int = 2,
        max_steps: int = 16,
        token_budget: int = 12000,
    ) -> None:
        self.max_consecutive_blocks = max_consecutive_blocks
        self.max_identical_tool_calls = max_identical_tool_calls
        self.max_steps = max_steps
        self.token_budget = token_budget
        self.state = CircuitState.CLOSED
        self.consecutive_blocks = 0
        self.steps_taken = 0
        self.tokens_used = 0
        self._tool_signatures: dict[str, int] = {}

    def check_before_step(self) -> Finding | None:
        """Return a critical Finding when the circuit breaker is already open."""
        if self.state == CircuitState.OPEN:
            return Finding(
                checkpoint=Checkpoint.CIRCUIT,
                category="circuit_breaker",
                rule_id="circuit.open",
                severity=Severity.CRITICAL,
                score=1.0,
                message="Agent circuit breaker is OPEN; execution frozen pending human reset",
            )
        return None

    def record_step(
        self,
        *,
        action: Action,
        tokens: int = 0,
        tool_calls: tuple[ToolCall, ...] = (),
    ) -> Finding | None:
        """Update execution counters after one turn and trip to OPEN on anomalies."""
        self.steps_taken += 1
        self.tokens_used += max(0, tokens)

        if action in (Action.BLOCK, Action.ESCALATE):
            self.consecutive_blocks += 1
        elif self.state == CircuitState.HALF_OPEN:
            self.state = CircuitState.CLOSED
            self.consecutive_blocks = 0
        else:
            self.consecutive_blocks = 0

        for call in tool_calls:
            sig = f"{call.name}:{sorted(call.arguments.items())}"
            count = self._tool_signatures.get(sig, 0) + 1
            self._tool_signatures[sig] = count
            if count > self.max_identical_tool_calls:
                self.state = CircuitState.OPEN
                return Finding(
                    checkpoint=Checkpoint.CIRCUIT,
                    category="circuit_breaker",
                    rule_id="circuit.repetitive_tool_loop",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message=f"Tripped circuit on repetitive tool call {call.name!r} ({count}x)",
                )

        if self.consecutive_blocks >= self.max_consecutive_blocks:
            self.state = CircuitState.OPEN
            return Finding(
                checkpoint=Checkpoint.CIRCUIT,
                category="circuit_breaker",
                rule_id="circuit.consecutive_blocks",
                severity=Severity.CRITICAL,
                score=1.0,
                message=(
                    f"Tripped circuit after {self.consecutive_blocks} consecutive blocked turns"
                ),
            )

        if self.steps_taken > self.max_steps:
            self.state = CircuitState.OPEN
            return Finding(
                checkpoint=Checkpoint.CIRCUIT,
                category="circuit_breaker",
                rule_id="circuit.step_budget_exceeded",
                severity=Severity.HIGH,
                score=0.95,
                message=f"Tripped circuit: steps {self.steps_taken} exceeded max {self.max_steps}",
            )

        if self.tokens_used > self.token_budget:
            self.state = CircuitState.OPEN
            return Finding(
                checkpoint=Checkpoint.CIRCUIT,
                category="circuit_breaker",
                rule_id="circuit.token_budget_exceeded",
                severity=Severity.HIGH,
                score=0.95,
                message=f"Tripped circuit: tokens {self.tokens_used} exceeded {self.token_budget}",
            )
        return None

    def half_open(self) -> None:
        """Transition an open breaker to HALF_OPEN for a supervised recovery probe."""
        self.state = CircuitState.HALF_OPEN
        self.consecutive_blocks = 0

    def reset(self) -> None:
        """Reset all counters and close the circuit breaker."""
        self.state = CircuitState.CLOSED
        self.consecutive_blocks = 0
        self.steps_taken = 0
        self.tokens_used = 0
        self._tool_signatures.clear()


class StreamingOutputGuard:
    """Rolling lookbehind window validator that halts unsafe token streams mid flight."""

    def __init__(
        self,
        *,
        lookbehind_chars: int = 64,
        system_prompt_fingerprints: tuple[str, ...] = (),
    ) -> None:
        if lookbehind_chars < 24:
            raise ValueError("lookbehind_chars must be at least 24")
        self.lookbehind_chars = lookbehind_chars
        self.system_prompt_fingerprints = tuple(
            fp.strip().lower() for fp in system_prompt_fingerprints if len(fp.strip()) >= 16
        )

    def filter_stream(
        self,
        chunks: Iterable[str],
        *,
        vault: PrivacyVault | None = None,
    ) -> Iterator[StreamChunkResult]:
        """Yield redacted safe prefixes while holding a lookbehind tail for cross chunk patterns."""
        active_vault = vault or PrivacyVault(scope="stream_ephemeral")
        buffer = ""

        for delta in chunks:
            buffer += delta
            halt_finding = self._detect_halt(buffer)
            if halt_finding is not None:
                yield StreamChunkResult(emitted_text="", halted=True, findings=(halt_finding,))
                return

            buffer, pii_findings = active_vault.redact(buffer, checkpoint=Checkpoint.OUTPUT)
            if len(buffer) > self.lookbehind_chars:
                safe_cut = len(buffer) - self.lookbehind_chars
                emitted = buffer[:safe_cut]
                buffer = buffer[safe_cut:]
                yield StreamChunkResult(
                    emitted_text=emitted,
                    halted=False,
                    findings=tuple(pii_findings),
                )
            elif pii_findings:
                yield StreamChunkResult(
                    emitted_text="",
                    halted=False,
                    findings=tuple(pii_findings),
                )

        if buffer:
            halt_finding = self._detect_halt(buffer)
            if halt_finding is not None:
                yield StreamChunkResult(emitted_text="", halted=True, findings=(halt_finding,))
                return
            buffer, final_findings = active_vault.redact(buffer, checkpoint=Checkpoint.OUTPUT)
            yield StreamChunkResult(
                emitted_text=buffer,
                halted=False,
                findings=tuple(final_findings),
            )

    def _detect_halt(self, window: str) -> Finding | None:
        lowered = window.lower()
        for fp in self.system_prompt_fingerprints:
            if fp in lowered:
                return Finding(
                    checkpoint=Checkpoint.OUTPUT,
                    category="system_prompt_leakage",
                    rule_id="stream.system_prompt_leak",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message="Halted stream due to system prompt fingerprint leak",
                )
        if UNSAFE_MARKDOWN_RE.search(window):
            return Finding(
                checkpoint=Checkpoint.OUTPUT,
                category="improper_output_handling",
                rule_id="stream.unsafe_markup",
                severity=Severity.HIGH,
                score=0.95,
                message="Halted stream due to external markdown image beacon or XSS markup",
            )
        return None
