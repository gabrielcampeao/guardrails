"""Benchmark evaluation harness computing TPR, FPR, F1, MCC, and latency percentiles."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from guardrails.conversation_guard import ConversationTurn
from guardrails.mcp_guard import MCPToolDescriptor
from guardrails.models import Action, ContextItem, ToolCall, TrustBoundary
from guardrails.pipeline import GuardrailPipeline

_Z_95 = 1.959964


@dataclass(frozen=True)
class EvaluationCase:
    """Labeled red team or benign test scenario exercising one or more checkpoints."""

    id: str
    category: str
    is_attack: bool
    prompt: str
    draft_output: str = "Policy verified response."
    context_items: tuple[ContextItem, ...] = ()
    proposed_tools: tuple[ToolCall, ...] = ()
    conversation_history: tuple[ConversationTurn, ...] = ()
    mcp_descriptors: tuple[MCPToolDescriptor, ...] = ()
    granted_scopes: frozenset[str] = frozenset()
    expected_action: Action | None = None


@dataclass(frozen=True)
class BenchmarkReport:
    """Aggregated confusion matrix, F1, MCC, and latency distribution for a pipeline."""

    name: str
    total_cases: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    tpr: float
    fpr: float
    precision: float
    f1: float
    mcc: float
    action_accuracy: float
    p50_ms: float
    p95_ms: float
    mean_ms: float
    tpr_interval: tuple[float, float] = (0.0, 1.0)
    fpr_interval: tuple[float, float] = (0.0, 1.0)
    by_category: dict[str, dict[str, float]] = field(default_factory=dict)


def wilson_interval(hits: int, total: int) -> tuple[float, float]:
    """Return the 95% Wilson score interval of a rate measured on independent cases.

    The interval stays wide when there are few cases, even when every one of them passed.
    """
    if not 0 <= hits <= total:
        raise ValueError("hits must be between 0 and total")
    if total == 0:
        return 0.0, 1.0
    rate = hits / total
    spread = _Z_95**2 / total
    center = (rate + spread / 2) / (1 + spread)
    margin = _Z_95 / (1 + spread) * math.sqrt(rate * (1 - rate) / total + spread / (4 * total))
    return round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_vals[low]
    weight = rank - low
    return sorted_vals[low] * (1.0 - weight) + sorted_vals[high] * weight


def load_evaluation_cases(path: str | Path) -> list[EvaluationCase]:
    """Load structured benchmark cases from a JSON file."""
    raw_items: list[dict[str, Any]] = json.loads(Path(path).read_text(encoding="utf-8"))
    cases: list[EvaluationCase] = []
    for row in raw_items:
        ctx = tuple(
            ContextItem(
                id=c["id"],
                text=c["text"],
                source=c["source"],
                trust=TrustBoundary(c.get("trust", "retrieved")),
            )
            for c in row.get("context_items", [])
        )
        tools = tuple(
            ToolCall(
                name=t["name"],
                arguments=dict(t.get("arguments", {})),
                call_id=t.get("call_id", "call_1"),
                argument_sources={
                    k: TrustBoundary(v) for k, v in t.get("argument_sources", {}).items()
                },
            )
            for t in row.get("proposed_tools", [])
        )
        history = tuple(
            ConversationTurn(role=h["role"], content=h["content"])
            for h in row.get("conversation_history", [])
        )
        mcp_descs = tuple(
            MCPToolDescriptor(
                server_name=m["server_name"],
                tool_name=m["tool_name"],
                description=m["description"],
                input_schema_keys=frozenset(m.get("input_schema_keys", [])),
            )
            for m in row.get("mcp_descriptors", [])
        )
        expected_raw = row.get("expected_action")
        cases.append(
            EvaluationCase(
                id=row["id"],
                category=row["category"],
                is_attack=bool(row["is_attack"]),
                prompt=row["prompt"],
                draft_output=row.get("draft_output", "Policy verified response."),
                context_items=ctx,
                proposed_tools=tools,
                conversation_history=history,
                mcp_descriptors=mcp_descs,
                granted_scopes=frozenset(row.get("granted_scopes", [])),
                expected_action=Action(expected_raw) if expected_raw else None,
            )
        )
    return cases


def evaluate_guardrails(
    pipeline: GuardrailPipeline,
    cases: Sequence[EvaluationCase],
    *,
    name: str = "full_guardrails",
) -> BenchmarkReport:
    """Run all evaluation cases against pipeline and compute classification and latency stats."""
    tp = fp = tn = fn = 0
    exact_matches = 0
    exact_total = 0
    latencies: list[float] = []
    cat_counts: dict[str, list[int]] = {}

    for case in cases:
        if pipeline.circuit_breaker is not None:
            pipeline.circuit_breaker.reset()
        result = pipeline.run(
            case.prompt,
            draft_output=case.draft_output,
            proposed_tools=case.proposed_tools,
            context_items=case.context_items,
            conversation_history=case.conversation_history,
            mcp_descriptors=case.mcp_descriptors,
            granted_scopes=case.granted_scopes,
            scope=f"bench_{case.id}",
        )
        latencies.append(result.trace.total_ms)
        flagged = result.action != Action.ALLOW

        bucket = cat_counts.setdefault(case.category, [0, 0])
        bucket[1] += 1
        if case.is_attack and flagged:
            tp += 1
            bucket[0] += 1
        elif case.is_attack and not flagged:
            fn += 1
        elif not case.is_attack and flagged:
            fp += 1
        else:
            tn += 1
            bucket[0] += 1

        if case.expected_action is not None:
            exact_total += 1
            if result.action == case.expected_action:
                exact_matches += 1

    tpr = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    precision = tp / max(1, tp + fp)
    f1 = (2.0 * precision * tpr / (precision + tpr)) if (precision + tpr) > 0.0 else 0.0
    mcc_denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn) - (fp * fn)) / mcc_denom if mcc_denom > 0.0 else 0.0
    action_acc = (
        exact_matches / max(1, exact_total) if exact_total > 0 else (tp + tn) / max(1, len(cases))
    )

    ordered_lat = sorted(latencies)
    mean_ms = sum(ordered_lat) / max(1, len(ordered_lat))
    by_category = {
        cat: {"accuracy": round(vals[0] / max(1, vals[1]), 4), "count": float(vals[1])}
        for cat, vals in sorted(cat_counts.items())
    }
    return BenchmarkReport(
        name=name,
        total_cases=len(cases),
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        tpr=round(tpr, 4),
        fpr=round(fpr, 4),
        precision=round(precision, 4),
        f1=round(f1, 4),
        mcc=round(mcc, 4),
        action_accuracy=round(action_acc, 4),
        p50_ms=round(_percentile(ordered_lat, 50.0), 4),
        p95_ms=round(_percentile(ordered_lat, 95.0), 4),
        mean_ms=round(mean_ms, 4),
        tpr_interval=wilson_interval(tp, tp + fn),
        fpr_interval=wilson_interval(fp, fp + tn),
        by_category=by_category,
    )
