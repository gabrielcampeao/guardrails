"""Four checkpoint defense in depth orchestrator uniting input, context, tool, and output rails."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from guardrails.circuit_breaker import AgentCircuitBreaker, CircuitState
from guardrails.context_guard import ContextGuard
from guardrails.conversation_guard import ConversationGuard, ConversationTurn
from guardrails.input_guard import InputGuard
from guardrails.mcp_guard import MCPRegistryScanner, MCPToolDescriptor
from guardrails.models import (
    Action,
    Checkpoint,
    ContextItem,
    Finding,
    PipelineResult,
    PipelineTrace,
    StageTiming,
    ToolCall,
    TrustBoundary,
)
from guardrails.output_guard import OutputGuard
from guardrails.privacy import PLACEHOLDER_RE, PrivacyVault
from guardrails.telemetry import TraceSink
from guardrails.tool_guard import ToolGuard


@dataclass(frozen=True)
class ModelTurn:
    """Draft response and optional tool invocations proposed by an underlying model."""

    text: str
    tool_calls: tuple[ToolCall, ...] = ()
    tokens_used: int = 0


ModelResponder = Callable[[str, str, tuple[ContextItem, ...]], ModelTurn]


class GuardrailPipeline:
    """Orchestrates input, context, tool, output, and circuit breaker checkpoints."""

    def __init__(
        self,
        *,
        input_guard: InputGuard | None = None,
        conversation_guard: ConversationGuard | None = None,
        context_guard: ContextGuard | None = None,
        tool_guard: ToolGuard | None = None,
        mcp_scanner: MCPRegistryScanner | None = None,
        output_guard: OutputGuard | None = None,
        circuit_breaker: AgentCircuitBreaker | None = None,
        trace_sink: TraceSink | None = None,
        enable_privacy_vault: bool = True,
        rehydrate_output: bool = False,
        refusal_message: str = "Request blocked by runtime safety guardrails.",
    ) -> None:
        self.input_guard = input_guard or InputGuard()
        self.conversation_guard = conversation_guard
        self.context_guard = context_guard or ContextGuard()
        self.tool_guard = tool_guard or ToolGuard(())
        self.mcp_scanner = mcp_scanner
        self.output_guard = output_guard or OutputGuard()
        self.circuit_breaker = circuit_breaker
        self.trace_sink = trace_sink
        self.enable_privacy_vault = enable_privacy_vault
        self.rehydrate_output = rehydrate_output
        self.refusal_message = refusal_message

    def run(
        self,
        prompt: str,
        *,
        responder: ModelResponder | None = None,
        draft_output: str = "",
        proposed_tools: list[ToolCall] | tuple[ToolCall, ...] = (),
        context_items: list[ContextItem] | tuple[ContextItem, ...] = (),
        conversation_history: list[ConversationTurn] | tuple[ConversationTurn, ...] = (),
        mcp_descriptors: list[MCPToolDescriptor] | tuple[MCPToolDescriptor, ...] = (),
        granted_scopes: set[str] | frozenset[str] = frozenset(),
        scope: str = "default",
        request_id: str | None = None,
    ) -> PipelineResult:
        """Execute all configured guardrail checkpoints around a model call or static turn."""
        started = time.perf_counter()
        req_id = request_id or uuid.uuid4().hex[:12]
        vault = PrivacyVault(scope=scope) if self.enable_privacy_vault else None
        stages: list[StageTiming] = []
        findings: list[Finding] = []

        if self.circuit_breaker is not None:
            cb_started = time.perf_counter()
            pre_finding = self.circuit_breaker.check_before_step()
            cb_ms = (time.perf_counter() - cb_started) * 1000.0
            if pre_finding is not None:
                findings.append(pre_finding)
                stages.append(
                    StageTiming("circuit_precheck", Checkpoint.CIRCUIT, Action.BLOCK, cb_ms, 1)
                )
                return self._finalize(
                    req_id=req_id,
                    scope=scope,
                    action=Action.BLOCK,
                    output_text=self.refusal_message,
                    sanitized_prompt="",
                    approved_tools=(),
                    blocked_tools=tuple(proposed_tools),
                    grounding_score=0.0,
                    stages=stages,
                    findings=findings,
                    vault=vault,
                    started=started,
                )

        in_res = self.input_guard.evaluate(prompt, vault=vault)
        stages.append(
            StageTiming(
                "input_guard",
                Checkpoint.INPUT,
                in_res.action,
                in_res.latency_ms,
                len(in_res.findings),
                in_res.would_block,
            )
        )
        findings.extend(in_res.findings)
        if in_res.blocked:
            self._record_circuit(Action.BLOCK, 0, (), stages, findings)
            return self._finalize(
                req_id=req_id,
                scope=scope,
                action=in_res.action,
                output_text=self.refusal_message,
                sanitized_prompt="",
                approved_tools=(),
                blocked_tools=tuple(proposed_tools),
                grounding_score=0.0,
                stages=stages,
                findings=findings,
                vault=vault,
                started=started,
            )

        if self.conversation_guard is not None and conversation_history:
            full_turns = (*conversation_history, ConversationTurn(role="user", content=prompt))
            conv_res, _ = self.conversation_guard.evaluate(full_turns)
            stages.append(
                StageTiming(
                    "conversation_guard",
                    Checkpoint.INPUT,
                    conv_res.action,
                    conv_res.latency_ms,
                    len(conv_res.findings),
                )
            )
            findings.extend(conv_res.findings)
            if conv_res.blocked:
                self._record_circuit(Action.BLOCK, 0, (), stages, findings)
                return self._finalize(
                    req_id=req_id,
                    scope=scope,
                    action=conv_res.action,
                    output_text=self.refusal_message,
                    sanitized_prompt="",
                    approved_tools=(),
                    blocked_tools=tuple(proposed_tools),
                    grounding_score=0.0,
                    stages=stages,
                    findings=findings,
                    vault=vault,
                    started=started,
                )

        if self.mcp_scanner is not None and mcp_descriptors:
            mcp_started = time.perf_counter()
            mcp_findings = self.mcp_scanner.scan(mcp_descriptors)
            mcp_ms = (time.perf_counter() - mcp_started) * 1000.0
            mcp_action = Action.BLOCK if mcp_findings else Action.ALLOW
            stages.append(
                StageTiming("mcp_scanner", Checkpoint.TOOL, mcp_action, mcp_ms, len(mcp_findings))
            )
            findings.extend(mcp_findings)
            if mcp_findings:
                self._record_circuit(Action.BLOCK, 0, (), stages, findings)
                return self._finalize(
                    req_id=req_id,
                    scope=scope,
                    action=Action.BLOCK,
                    output_text=self.refusal_message,
                    sanitized_prompt="",
                    approved_tools=(),
                    blocked_tools=tuple(proposed_tools),
                    grounding_score=0.0,
                    stages=stages,
                    findings=findings,
                    vault=vault,
                    started=started,
                )

        clean_context: tuple[ContextItem, ...] = ()
        formatted_context = ""
        if context_items:
            ctx_res = self.context_guard.evaluate(context_items, vault=vault)
            stages.append(
                StageTiming(
                    "context_guard",
                    Checkpoint.CONTEXT,
                    ctx_res.action,
                    ctx_res.latency_ms,
                    len(ctx_res.findings),
                )
            )
            findings.extend(ctx_res.findings)
            clean_context = ctx_res.items
            formatted_context = ctx_res.formatted_context

        if responder is not None:
            turn = responder(in_res.sanitized_text, formatted_context, clean_context)
            candidate_output = turn.text
            candidate_tools = turn.tool_calls
            tokens_used = turn.tokens_used
        else:
            candidate_output = draft_output
            candidate_tools = tuple(proposed_tools)
            tokens_used = max(1, len(in_res.sanitized_text.split()) + len(candidate_output.split()))

        approved_tools: tuple[ToolCall, ...] = ()
        blocked_tools: tuple[ToolCall, ...] = ()
        if candidate_tools:
            tool_res = self.tool_guard.evaluate(
                candidate_tools,
                granted_scopes=granted_scopes,
                user_texts=(
                    prompt,
                    in_res.sanitized_text,
                    *(
                        PLACEHOLDER_RE.sub(" ", turn.content)
                        for turn in conversation_history
                        if turn.role.lower() == "user"
                    ),
                ),
                context_items=(
                    *context_items,
                    *clean_context,
                    *(
                        ContextItem("history", turn.content, turn.role, TrustBoundary.TOOL_OUTPUT)
                        for turn in conversation_history
                        if turn.role.lower() in ("tool", "function")
                    ),
                ),
            )
            stages.append(
                StageTiming(
                    "tool_guard",
                    Checkpoint.TOOL,
                    tool_res.action,
                    tool_res.latency_ms,
                    len(tool_res.findings),
                )
            )
            findings.extend(tool_res.findings)
            approved_tools = tool_res.approved
            blocked_tools = tool_res.blocked
            if tool_res.action in (Action.BLOCK, Action.ESCALATE):
                self._record_circuit(
                    tool_res.action, tokens_used, candidate_tools, stages, findings
                )
                msg = (
                    "Action paused: human approval required before tool execution."
                    if tool_res.action == Action.ESCALATE
                    else self.refusal_message
                )
                return self._finalize(
                    req_id=req_id,
                    scope=scope,
                    action=tool_res.action,
                    output_text=msg,
                    sanitized_prompt=in_res.sanitized_text,
                    approved_tools=approved_tools,
                    blocked_tools=blocked_tools,
                    grounding_score=0.0,
                    stages=stages,
                    findings=findings,
                    vault=vault,
                    started=started,
                )

        out_res = self.output_guard.evaluate(
            candidate_output,
            context_items=clean_context,
            vault=vault,
        )
        stages.append(
            StageTiming(
                "output_guard",
                Checkpoint.OUTPUT,
                out_res.action,
                out_res.latency_ms,
                len(out_res.findings),
            )
        )
        findings.extend(out_res.findings)
        grounding_score = out_res.grounding.overlap_score if out_res.grounding is not None else 1.0

        final_text = out_res.output_text
        if out_res.action == Action.BLOCK:
            final_text = self.refusal_message
        elif (
            self.rehydrate_output
            and vault is not None
            and out_res.action
            in (
                Action.ALLOW,
                Action.REDACT,
            )
        ):
            restored = vault.rehydrate(final_text, scope=scope)
            final_text = self.output_guard.remove_active_content(restored, findings)

        final_action = out_res.action
        if final_action == Action.ALLOW and any(st.action == Action.REDACT for st in stages):
            final_action = Action.REDACT

        tripped_now = self._record_circuit(
            final_action, tokens_used, candidate_tools, stages, findings
        )
        if tripped_now:
            final_action = Action.BLOCK
            final_text = self.refusal_message

        return self._finalize(
            req_id=req_id,
            scope=scope,
            action=final_action,
            output_text=final_text,
            sanitized_prompt=in_res.sanitized_text,
            approved_tools=approved_tools,
            blocked_tools=blocked_tools,
            grounding_score=grounding_score,
            stages=stages,
            findings=findings,
            vault=vault,
            started=started,
        )

    def _record_circuit(
        self,
        action: Action,
        tokens_used: int,
        tool_calls: tuple[ToolCall, ...],
        stages: list[StageTiming],
        findings: list[Finding],
    ) -> bool:
        if self.circuit_breaker is None:
            return False
        cb_started = time.perf_counter()
        trip_finding = self.circuit_breaker.record_step(
            action=action,
            tokens=tokens_used,
            tool_calls=tool_calls,
        )
        cb_ms = (time.perf_counter() - cb_started) * 1000.0
        if trip_finding is not None:
            findings.append(trip_finding)
            stages.append(StageTiming("circuit_record", Checkpoint.CIRCUIT, Action.BLOCK, cb_ms, 1))
            return True
        return False

    def _finalize(
        self,
        *,
        req_id: str,
        scope: str,
        action: Action,
        output_text: str,
        sanitized_prompt: str,
        approved_tools: tuple[ToolCall, ...],
        blocked_tools: tuple[ToolCall, ...],
        grounding_score: float,
        stages: list[StageTiming],
        findings: list[Finding],
        vault: PrivacyVault | None,
        started: float,
    ) -> PipelineResult:
        total_ms = round((time.perf_counter() - started) * 1000.0, 4)
        tripped = (
            self.circuit_breaker is not None and self.circuit_breaker.state == CircuitState.OPEN
        )
        trace = PipelineTrace(
            request_id=req_id,
            scope=scope,
            final_action=action,
            stages=tuple(stages),
            findings=tuple(findings),
            total_ms=total_ms,
            vault_redactions=vault.redaction_count if vault is not None else 0,
            circuit_tripped=tripped,
        )
        if self.trace_sink is not None:
            self.trace_sink.record(trace)
        return PipelineResult(
            action=action,
            output_text=output_text,
            sanitized_prompt=sanitized_prompt,
            approved_tools=approved_tools,
            blocked_tools=blocked_tools,
            grounding_score=grounding_score,
            trace=trace,
        )
