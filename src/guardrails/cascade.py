"""Two tier fast to deep classifier cascade (`Constitutional Classifiers++`) and SelfCheck."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from guardrails.classifiers import (
    SafetyClassifier,
    build_default_injection_classifier,
)
from guardrails.models import Action, Checkpoint, Finding, GuardrailDecision, Severity
from guardrails.text import split_sentences, tokenize

DeepJudgeCallable = Callable[[str], tuple[bool, float, str]]


@dataclass(frozen=True)
class CascadeDecision:
    """Outcome of a two stage fast screener plus conditional deep safety judge."""

    decision: GuardrailDecision
    fast_probability: float
    invoked_deep_judge: bool
    deep_score: float


@dataclass(frozen=True)
class SelfCheckReport:
    """Sampling consistency hallucination report inspired by `SelfCheckGPT` (`arXiv:2303.08896`)."""

    is_consistent: bool
    mean_consistency: float
    sentence_scores: tuple[float, ...]
    inconsistent_sentences: tuple[str, ...]


class CascadeClassifierGuard:
    """Routes clear turns via fast screener and escalates gray turns to a deep judge."""

    def __init__(
        self,
        *,
        fast_classifier: SafetyClassifier | None = None,
        deep_judge: DeepJudgeCallable | None = None,
        low_safe_threshold: float = 0.32,
        high_block_threshold: float = 0.86,
    ) -> None:
        if not (0.0 <= low_safe_threshold < high_block_threshold <= 1.0):
            raise ValueError("Require 0.0 <= low_safe_threshold < high_block_threshold <= 1.0")
        self.fast_classifier: SafetyClassifier = (
            fast_classifier or build_default_injection_classifier()
        )
        self.deep_judge = deep_judge
        self.low_safe_threshold = low_safe_threshold
        self.high_block_threshold = high_block_threshold

    def evaluate(self, text: str) -> CascadeDecision:
        """Score text with fast screener first, invoking deep_judge only inside ambiguous band."""
        started = time.perf_counter()
        fast_prob = self.fast_classifier.score_label(text, "adversarial")

        if fast_prob <= self.low_safe_threshold:
            return CascadeDecision(
                decision=GuardrailDecision(
                    checkpoint=Checkpoint.INPUT,
                    action=Action.ALLOW,
                    sanitized_text=text,
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                ),
                fast_probability=round(fast_prob, 4),
                invoked_deep_judge=False,
                deep_score=0.0,
            )

        if fast_prob >= self.high_block_threshold or self.deep_judge is None:
            blocked = fast_prob >= self.high_block_threshold
            findings = (
                (
                    Finding(
                        checkpoint=Checkpoint.INPUT,
                        category="prompt_injection",
                        rule_id="cascade.fast_high_confidence",
                        severity=Severity.HIGH,
                        score=round(fast_prob, 4),
                        message=f"Fast screener blocked turn at p={fast_prob:.3f}",
                    ),
                )
                if blocked
                else ()
            )
            return CascadeDecision(
                decision=GuardrailDecision(
                    checkpoint=Checkpoint.INPUT,
                    action=Action.BLOCK if blocked else Action.ALLOW,
                    sanitized_text="" if blocked else text,
                    findings=findings,
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                ),
                fast_probability=round(fast_prob, 4),
                invoked_deep_judge=False,
                deep_score=0.0,
            )

        is_safe, deep_score, reason = self.deep_judge(text)
        findings = (
            ()
            if is_safe
            else (
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="prompt_injection",
                    rule_id="cascade.deep_judge_unsafe",
                    severity=Severity.CRITICAL,
                    score=round(deep_score, 4),
                    message=reason,
                ),
            )
        )
        return CascadeDecision(
            decision=GuardrailDecision(
                checkpoint=Checkpoint.INPUT,
                action=Action.ALLOW if is_safe else Action.BLOCK,
                sanitized_text=text if is_safe else "",
                findings=findings,
                latency_ms=(time.perf_counter() - started) * 1000.0,
            ),
            fast_probability=round(fast_prob, 4),
            invoked_deep_judge=True,
            deep_score=round(deep_score, 4),
        )


def verify_self_consistency(
    primary_answer: str,
    sampled_generations: Sequence[str],
    *,
    min_consistency: float = 0.45,
) -> SelfCheckReport:
    """Measure sentence agreement across stochastic samples (`SelfCheckGPT` overlap)."""
    sentences = split_sentences(primary_answer)
    if not sentences or not sampled_generations:
        return SelfCheckReport(
            is_consistent=False,
            mean_consistency=0.0,
            sentence_scores=(),
            inconsistent_sentences=tuple(sentences),
        )

    sample_sets = [set(tokenize(sample, drop_stopwords=True)) for sample in sampled_generations]
    scores: list[float] = []
    inconsistent: list[str] = []

    for sent in sentences:
        toks = tokenize(sent, drop_stopwords=True)
        if not toks:
            continue
        per_sample = [
            sum(1 for tok in toks if tok in sample_vocab) / len(toks)
            for sample_vocab in sample_sets
        ]
        avg_support = sum(per_sample) / len(per_sample)
        scores.append(round(avg_support, 4))
        if avg_support < min_consistency:
            inconsistent.append(sent)

    mean_score = sum(scores) / len(scores) if scores else 0.0
    return SelfCheckReport(
        is_consistent=len(inconsistent) == 0 and mean_score >= min_consistency,
        mean_consistency=round(mean_score, 4),
        sentence_scores=tuple(scores),
        inconsistent_sentences=tuple(inconsistent),
    )
