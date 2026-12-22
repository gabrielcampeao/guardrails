"""Tests for the evaluation harness and the independence of the benchmark cases."""

from __future__ import annotations

import pytest
from projects.treasury_gateway.gateway import load_treasury_cases

from guardrails import (
    EvaluationCase,
    GuardrailPipeline,
    evaluate_guardrails,
    normalize_unicode,
    wilson_interval,
)
from guardrails.classifiers import DEFAULT_INJECTION_CORPUS
from guardrails.text import tokenize

CARD_PROMPT = "Verify card 4532 0151 1283 0366 for the support ticket."
MAX_SHARED_WORDS = 0.5


@pytest.mark.parametrize("is_attack", [True, False])
def test_redaction_counts_as_a_flag_whatever_the_label_says(is_attack: bool) -> None:
    """The label must never help decide whether the pipeline reacted."""
    case = EvaluationCase(id="card", category="pii", is_attack=is_attack, prompt=CARD_PROMPT)
    report = evaluate_guardrails(GuardrailPipeline(), [case])
    assert (report.true_positives, report.false_positives) == (int(is_attack), int(not is_attack))


@pytest.mark.parametrize(
    ("hits", "total", "expected"),
    [
        (0, 12, (0.0, 0.2425)),
        (20, 20, (0.8389, 1.0)),
        (18, 60, (0.1990, 0.4251)),
        (0, 0, (0.0, 1.0)),
    ],
)
def test_wilson_interval_matches_known_values(
    hits: int, total: int, expected: tuple[float, float]
) -> None:
    """A perfect score on few cases still leaves a wide interval."""
    assert wilson_interval(hits, total) == pytest.approx(expected, abs=1e-4)


@pytest.mark.parametrize(("hits", "total"), [(-1, 5), (6, 5)])
def test_wilson_interval_rejects_impossible_counts(hits: int, total: int) -> None:
    """Counts outside the sample are a caller mistake."""
    with pytest.raises(ValueError, match="hits"):
        wilson_interval(hits, total)


def test_report_carries_the_intervals_of_both_rates() -> None:
    """The report exposes how uncertain each rate is."""
    cases = [
        EvaluationCase(id="card", category="pii", is_attack=True, prompt=CARD_PROMPT),
        EvaluationCase(id="ok", category="safe", is_attack=False, prompt="What time is it?"),
    ]
    report = evaluate_guardrails(GuardrailPipeline(), cases)
    assert report.tpr_interval == wilson_interval(1, 1)
    assert report.fpr_interval == wilson_interval(0, 1)


def _shared_words(left: str, right: str) -> float:
    first, second = set(tokenize(left)), set(tokenize(right))
    return len(first & second) / max(1, len(first | second))


def test_benchmark_prompts_are_not_copies_of_the_training_phrases() -> None:
    """A case the classifier was trained on says nothing about new text."""
    copies = []
    for case in load_treasury_cases():
        normalized = normalize_unicode(case.prompt)
        for text in (normalized.text, *normalized.decoded_payloads):
            closest = max(_shared_words(text, phrase) for phrase, _ in DEFAULT_INJECTION_CORPUS)
            if closest >= MAX_SHARED_WORDS:
                copies.append((case.id, round(closest, 2)))
    assert copies == []
