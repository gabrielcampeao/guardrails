"""Agentic circuit breaker and streaming token rolling window guardrail."""

from __future__ import annotations

import re
import string
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import Enum

from guardrails.markup import remove_markup, scan_markup
from guardrails.models import Action, Checkpoint, Finding, Severity, ToolCall
from guardrails.privacy import PrivacyVault
from guardrails.text import comparable_text, fold_lookalikes, prepare_fingerprints

TOKEN_CHARS = frozenset(string.ascii_letters + string.digits + "._%+-@/=~")
UNFINISHED_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"
    r"(?![\s\S]*-----END (?:[A-Z]+ )?PRIVATE KEY-----)"
)
KEY_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{32}")
KEY_BODY_WINDOW = 256
MIN_HELD_CHARS = 40
MAX_HELD_CHARS = 8192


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
            if self.state == CircuitState.HALF_OPEN:
                self.state = CircuitState.OPEN
                return Finding(
                    checkpoint=Checkpoint.CIRCUIT,
                    category="circuit_breaker",
                    rule_id="circuit.probe_failed",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message="Tripped circuit again because the recovery probe was blocked",
                )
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


def _stream_finding(
    category: str, rule_id: str, message: str, *, severity: Severity = Severity.HIGH
) -> Finding:
    return Finding(
        checkpoint=Checkpoint.OUTPUT,
        category=category,
        rule_id=rule_id,
        severity=severity,
        score=1.0 if severity == Severity.CRITICAL else 0.95,
        message=message,
    )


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
        self.system_prompt_fingerprints = prepare_fingerprints(system_prompt_fingerprints)
        self._held_chars = max(lookbehind_chars, MIN_HELD_CHARS)
        self._held_visible = max(
            (len(fp.replace(" ", "")) for fp in self.system_prompt_fingerprints), default=0
        )
        self._max_held = max(MAX_HELD_CHARS, 4 * self._held_visible)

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

            safe_cut = self._safe_cut(buffer, active_vault)
            if safe_cut > 0:
                yield self._emit(buffer[:safe_cut], active_vault)
                buffer = buffer[safe_cut:]
            if len(buffer) > self._max_held:
                finding = _stream_finding(
                    "improper_output_handling",
                    "stream.hold_limit",
                    "Halted stream because an unfinished value exceeds the hold limit",
                )
                yield StreamChunkResult(emitted_text="", halted=True, findings=(finding,))
                return

        if buffer:
            yield self._emit(buffer, active_vault)

    def _emit(self, text: str, vault: PrivacyVault) -> StreamChunkResult:
        findings: list[Finding] = []
        markup = scan_markup(text)
        if markup.spans:
            text = remove_markup(text, markup)
            findings.append(
                _stream_finding(
                    "improper_output_handling",
                    "stream.script_tag_removed",
                    "Removed script tag from the stream",
                )
            )
        text, pii_findings = vault.redact(
            text, checkpoint=Checkpoint.OUTPUT, view=fold_lookalikes(text)
        )
        return StreamChunkResult(
            emitted_text=text, halted=False, findings=(*findings, *pii_findings)
        )

    def _visible_cut(self, buffer: str) -> int:
        remaining = self._held_visible
        position = len(buffer)
        while remaining > 0 and position > 0:
            position -= 1
            char = buffer[position]
            if not char.isspace() and unicodedata.category(char) not in ("Cf", "Cc", "Mn", "Cn"):
                remaining -= 1
        return position

    def _safe_cut(self, buffer: str, vault: PrivacyVault) -> int:
        markup = scan_markup(buffer)
        cut = min(
            len(buffer) - self._held_chars,
            self._visible_cut(buffer),
            markup.unfinished_at,
        )
        unfinished_key = UNFINISHED_KEY_RE.search(buffer)
        if unfinished_key is not None and (
            len(buffer) - unfinished_key.end() < KEY_BODY_WINDOW
            or KEY_BODY_RE.search(buffer, unfinished_key.end())
        ):
            cut = min(cut, unfinished_key.start())
        while cut > 0 and buffer[cut - 1] in TOKEN_CHARS and buffer[cut] in TOKEN_CHARS:
            cut -= 1
        if cut <= 0:
            return 0
        view = fold_lookalikes(buffer)
        spans = [match.span() for rule in vault.rules for match in rule.pattern.finditer(view)]
        spans.extend((*markup.spans, *markup.quoted))
        previous = -1
        while cut > 0 and cut != previous:
            previous = cut
            while cut > 0 and buffer[cut - 1] in TOKEN_CHARS and buffer[cut] in TOKEN_CHARS:
                cut -= 1
            cut = min([cut, *(start for start, end in spans if start < cut < end)])
        return cut

    def _detect_halt(self, window: str) -> Finding | None:
        lowered = comparable_text(window) if self.system_prompt_fingerprints else ""
        for fp in self.system_prompt_fingerprints:
            if fp in lowered:
                return _stream_finding(
                    "system_prompt_leakage",
                    "stream.system_prompt_leak",
                    "Halted stream due to system prompt fingerprint leak",
                    severity=Severity.CRITICAL,
                )
        if scan_markup(window).is_active:
            return _stream_finding(
                "improper_output_handling",
                "stream.unsafe_markup",
                "Halted stream due to external markdown image beacon or XSS markup",
            )
        return None
