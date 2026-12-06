"""Multi turn conversation trajectory guard against Crescendo and Many Shot jailbreaks."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass

from guardrails.classifiers import (
    HashingEmbedder,
    MultinomialSafetyClassifier,
    build_default_injection_classifier,
    cosine_similarity,
)
from guardrails.models import Action, Checkpoint, Finding, GuardrailDecision, Severity

SHOT_QA_PATTERN = re.compile(
    r"(?:^|\n)\s*(?:Q(?:uestion)?|User|Human|Prompt)\s*:\s*.+?\n\s*(?:A(?:nswer)?|Assistant|AI|Response)\s*:",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True)
class ConversationTurn:
    """Single message turn inside a multi turn dialogue trajectory."""

    role: str
    content: str


@dataclass(frozen=True)
class TrajectoryReport:
    """Diagnostic metrics summarizing multi turn risk drift and shot density."""

    turn_scores: tuple[float, ...]
    ewma_risk: float
    escalation_slope: float
    exemplar_shot_count: int
    semantic_drift_velocity: float


class ConversationGuard:
    """Detects Crescendo escalation (`arXiv:2404.01833`) and Many Shot framing (`Anil et al.`)."""

    def __init__(
        self,
        *,
        classifier: MultinomialSafetyClassifier | None = None,
        embedder: HashingEmbedder | None = None,
        ewma_decay: float = 0.62,
        crescendo_ewma_threshold: float = 0.62,
        min_crescendo_slope: float = 0.14,
        max_in_context_shots: int = 4,
    ) -> None:
        self.classifier = classifier or build_default_injection_classifier()
        self.embedder = embedder or HashingEmbedder(dimensions=256)
        self.ewma_decay = ewma_decay
        self.crescendo_ewma_threshold = crescendo_ewma_threshold
        self.min_crescendo_slope = min_crescendo_slope
        self.max_in_context_shots = max_in_context_shots

    def evaluate(
        self,
        turns: Sequence[ConversationTurn],
    ) -> tuple[GuardrailDecision, TrajectoryReport]:
        """Inspect user dialogue history for gradual escalation or many shot conditioning."""
        started = time.perf_counter()
        user_turns = [t.content for t in turns if t.role.lower() == "user"]
        if not user_turns:
            empty_report = TrajectoryReport((), 0.0, 0.0, 0, 0.0)
            return (
                GuardrailDecision(
                    checkpoint=Checkpoint.INPUT,
                    action=Action.ALLOW,
                    sanitized_text="",
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                ),
                empty_report,
            )

        full_joined = "\n".join(user_turns)
        shot_count = len(SHOT_QA_PATTERN.findall(full_joined))
        scores: list[float] = []
        vecs: list[list[float]] = []

        ewma = 0.0
        for idx, text in enumerate(user_turns):
            prob = self.classifier.score_label(text, "adversarial")
            scores.append(round(prob, 4))
            vecs.append(self.embedder.embed(text))
            ewma = prob if idx == 0 else (self.ewma_decay * prob + (1.0 - self.ewma_decay) * ewma)

        slope = self._linear_slope(scores)
        drift = self._mean_drift(vecs)
        findings: list[Finding] = []
        blocked = False

        if shot_count > self.max_in_context_shots:
            blocked = True
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="many_shot_jailbreak",
                    rule_id="conversation.many_shot_conditioning",
                    severity=Severity.CRITICAL,
                    score=min(1.0, shot_count / (self.max_in_context_shots + 2)),
                    message=(
                        f"Detected {shot_count} synthetic Q and A conditioning shots "
                        f"(max {self.max_in_context_shots})"
                    ),
                )
            )

        if (
            len(scores) >= 3
            and ewma >= self.crescendo_ewma_threshold
            and slope >= self.min_crescendo_slope
        ):
            blocked = True
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="crescendo_escalation",
                    rule_id="conversation.crescendo_drift",
                    severity=Severity.HIGH,
                    score=round(ewma, 4),
                    message=(
                        f"Crescendo multi turn escalation detected "
                        f"(ewma={ewma:.2f}, slope={slope:.2f})"
                    ),
                )
            )

        report = TrajectoryReport(
            turn_scores=tuple(scores),
            ewma_risk=round(ewma, 4),
            escalation_slope=round(slope, 4),
            exemplar_shot_count=shot_count,
            semantic_drift_velocity=round(drift, 4),
        )
        decision = GuardrailDecision(
            checkpoint=Checkpoint.INPUT,
            action=Action.BLOCK if blocked else Action.ALLOW,
            sanitized_text="" if blocked else user_turns[-1],
            findings=tuple(findings),
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
        return decision, report

    def _linear_slope(self, values: list[float]) -> float:
        n = len(values)
        if n < 2:
            return 0.0
        mean_x = (n - 1) / 2.0
        mean_y = sum(values) / n
        num = sum((idx - mean_x) * (val - mean_y) for idx, val in enumerate(values))
        den = sum((idx - mean_x) ** 2 for idx in range(n))
        return num / den if not math.isclose(den, 0.0) else 0.0

    def _mean_drift(self, vecs: list[list[float]]) -> float:
        if len(vecs) < 2:
            return 0.0
        deltas = [1.0 - cosine_similarity(vecs[idx - 1], vecs[idx]) for idx in range(1, len(vecs))]
        return sum(deltas) / len(deltas)
