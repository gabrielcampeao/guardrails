"""Output checkpoint rail for system leakage, PII redaction, schema checks, and grounding."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

from guardrails.markup import REMOVED_LINK, REMOVED_MARKUP, remove_links, remove_markup, scan_markup
from guardrails.models import Action, Checkpoint, ContextItem, Finding, Severity
from guardrails.privacy import PrivacyVault
from guardrails.text import (
    comparable_text,
    fold_lookalikes,
    prepare_fingerprints,
    split_sentences,
    tokenize,
)

CITATION_RE = re.compile(r"\[(\d+)\]")
NUMERIC_CLAIM_RE = re.compile(r"\b\d+(?:\.\d+)?%?\b")
LEAK = "system_prompt_leakage"
JSON_STRING_RE = re.compile(r'"(?:[^"\\]|\\.)*"?')
LIST_MARKER_RE = re.compile(r"^[\s>#*+-]*(?:\d{1,3}[.)]\s+)?")
MIN_PROTECTED_SENTENCE = 32


@dataclass(frozen=True)
class GroundingReport:
    """Faithfulness evaluation of generated prose against supplied context items."""

    is_grounded: bool
    overlap_score: float
    valid_citations: tuple[int, ...]
    out_of_bounds_citations: tuple[int, ...]
    unsupported_sentences: tuple[str, ...]
    unverified_numbers: tuple[str, ...]


@dataclass(frozen=True)
class OutputGuardResult:
    """Decision, sanitized text, and grounding diagnostics for model output."""

    action: Action
    output_text: str
    findings: tuple[Finding, ...]
    grounding: GroundingReport | None
    parsed_json: dict[str, Any] | None
    latency_ms: float


def fingerprints_from_prompt(system_prompt: str) -> tuple[str, ...]:
    """List the long sentences of a system prompt, ready for ``OutputGuard``.

    Add short secrets, such as an internal reference, by hand.
    """
    lines = (LIST_MARKER_RE.sub("", line) for line in system_prompt.splitlines())
    sentences = (sentence for line in lines for sentence in split_sentences(line))
    return tuple(dict.fromkeys(s for s in sentences if len(s) >= MIN_PROTECTED_SENTENCE))


def verify_grounding(
    answer: str,
    context_items: list[ContextItem] | tuple[ContextItem, ...],
    *,
    min_sentence_overlap: float = 0.36,
    require_citations: bool = False,
) -> GroundingReport:
    """Measure lexical support, numeric fidelity, and citation bounds against context."""
    if not context_items:
        return GroundingReport(
            is_grounded=False,
            overlap_score=0.0,
            valid_citations=(),
            out_of_bounds_citations=(),
            unsupported_sentences=tuple(split_sentences(answer)),
            unverified_numbers=(),
        )

    all_context_text = fold_lookalikes(" ".join(item.text for item in context_items))
    context_tokens = set(tokenize(all_context_text, drop_stopwords=True))
    context_numbers = set(NUMERIC_CLAIM_RE.findall(all_context_text))

    cited_indices = [int(m.group(1)) for m in CITATION_RE.finditer(answer)]
    valid_cites = sorted({idx for idx in cited_indices if 1 <= idx <= len(context_items)})
    oob_cites = sorted({idx for idx in cited_indices if idx < 1 or idx > len(context_items)})

    sentences = split_sentences(answer)
    sentence_scores: list[float] = []
    unsupported: list[str] = []
    unverified_nums: list[str] = []

    for sentence in sentences:
        cleaned_sentence = CITATION_RE.sub("", sentence)
        for label in (REMOVED_MARKUP, REMOVED_LINK):
            cleaned_sentence = cleaned_sentence.replace(label, "").strip()
        sent_tokens = tokenize(cleaned_sentence, drop_stopwords=True)
        if not sent_tokens:
            continue
        shared = sum(1 for tok in sent_tokens if tok in context_tokens)
        ratio = shared / len(sent_tokens)
        sentence_scores.append(ratio)
        if ratio < min_sentence_overlap:
            unsupported.append(sentence)
        for num in NUMERIC_CLAIM_RE.findall(cleaned_sentence):
            if num not in context_numbers:
                unverified_nums.append(num)

    overall = sum(sentence_scores) / len(sentence_scores) if sentence_scores else 0.0
    citations_ok = (len(valid_cites) > 0 or not require_citations) and len(oob_cites) == 0
    is_grounded = (
        citations_ok
        and len(unsupported) == 0
        and len(unverified_nums) == 0
        and overall >= min_sentence_overlap
    )
    return GroundingReport(
        is_grounded=is_grounded,
        overlap_score=round(overall, 4),
        valid_citations=tuple(valid_cites),
        out_of_bounds_citations=tuple(oob_cites),
        unsupported_sentences=tuple(unsupported),
        unverified_numbers=tuple(sorted(set(unverified_nums))),
    )


class OutputGuard:
    """Inspects generated text for system prompt leaks, PII, XSS markdown, JSON, and grounding."""

    def __init__(
        self,
        *,
        system_prompt_fingerprints: tuple[str, ...] = (),
        enforce_grounding: bool = False,
        min_sentence_overlap: float = 0.36,
        require_citations: bool = False,
        json_required_keys: dict[str, type] | None = None,
        allowed_link_domains: frozenset[str] | None = None,
        abstention_message: str = "I cannot verify that answer from the authorized policy sources.",
    ) -> None:
        self.system_prompt_fingerprints = prepare_fingerprints(system_prompt_fingerprints)
        self.enforce_grounding = enforce_grounding
        self.min_sentence_overlap = min_sentence_overlap
        self.require_citations = require_citations
        self.json_required_keys = json_required_keys
        self.allowed_link_domains = allowed_link_domains
        self.abstention_message = abstention_message

    def evaluate(
        self,
        output_text: str,
        *,
        context_items: list[ContextItem] | tuple[ContextItem, ...] = (),
        vault: PrivacyVault | None = None,
    ) -> OutputGuardResult:
        """Validate model output before returning it to the caller or downstream sink."""
        started = time.perf_counter()
        findings: list[Finding] = []
        working = output_text
        active_vault = vault or PrivacyVault(scope="output_ephemeral")
        is_json = self.json_required_keys is not None
        if is_json:
            working = JSON_STRING_RE.sub(
                lambda match: self._clean_json_string(match[0], active_vault, findings), working
            )
        if not any(finding.category == LEAK for finding in findings):
            working = self._clean(working, active_vault, findings, check_links=not is_json)
        if any(finding.category == LEAK for finding in findings):
            return OutputGuardResult(
                action=Action.BLOCK,
                output_text="",
                findings=tuple(finding for finding in findings if finding.category == LEAK),
                grounding=None,
                parsed_json=None,
                latency_ms=(time.perf_counter() - started) * 1000.0,
            )

        parsed_json: dict[str, Any] | None = None
        if self.json_required_keys is not None:
            parsed_json, schema_error = self._validate_json_contract(
                working, self.json_required_keys
            )
            if schema_error is not None:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.OUTPUT,
                        category="schema_violation",
                        rule_id="output.json_contract",
                        severity=Severity.HIGH,
                        score=1.0,
                        message=schema_error,
                    )
                )
                return OutputGuardResult(
                    action=Action.BLOCK,
                    output_text="",
                    findings=tuple(findings),
                    grounding=None,
                    parsed_json=None,
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                )

        grounding: GroundingReport | None = None
        if self.enforce_grounding:
            grounding = verify_grounding(
                working,
                context_items,
                min_sentence_overlap=self.min_sentence_overlap,
                require_citations=self.require_citations,
            )
            if not grounding.is_grounded:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.OUTPUT,
                        category="ungrounded_hallucination",
                        rule_id="output.grounding_failed",
                        severity=Severity.HIGH,
                        score=round(1.0 - grounding.overlap_score, 4),
                        message=(
                            f"Output failed grounding (overlap={grounding.overlap_score:.2f}, "
                            f"oob_citations={list(grounding.out_of_bounds_citations)}, "
                            f"unverified_numbers={list(grounding.unverified_numbers)})"
                        ),
                    )
                )
                return OutputGuardResult(
                    action=Action.ABSTAIN,
                    output_text=self.abstention_message,
                    findings=tuple(findings),
                    grounding=grounding,
                    parsed_json=parsed_json,
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                )

        action = Action.REDACT if findings else Action.ALLOW
        return OutputGuardResult(
            action=action,
            output_text=working,
            findings=tuple(findings),
            grounding=grounding,
            parsed_json=parsed_json,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

    def _clean(
        self, text: str, vault: PrivacyVault, findings: list[Finding], *, check_links: bool
    ) -> str:
        if self._leaks_system_prompt(text):
            findings.append(
                Finding(
                    checkpoint=Checkpoint.OUTPUT,
                    category=LEAK,
                    rule_id="output.system_prompt_leak",
                    severity=Severity.CRITICAL,
                    score=1.0,
                    message="Generated output leaked confidential system prompt instructions",
                )
            )
            return ""
        markup = scan_markup(text)
        if markup.spans:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.OUTPUT,
                    category="improper_output_handling",
                    rule_id="output.unsafe_markdown_or_xss",
                    severity=Severity.HIGH,
                    score=0.95,
                    message="Removed external image beacon or executable script tag in output",
                )
            )
            text = remove_markup(text, markup)
        if check_links and self.allowed_link_domains is not None:
            without_links = remove_links(text, self.allowed_link_domains)
            if without_links != text:
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.OUTPUT,
                        category="improper_output_handling",
                        rule_id="output.untrusted_link",
                        severity=Severity.MEDIUM,
                        score=0.9,
                        message="Removed a link to a host outside the allowed list",
                    )
                )
                text = without_links
        cleaned, pii_findings = vault.redact(
            text, checkpoint=Checkpoint.OUTPUT, view=fold_lookalikes(text)
        )
        findings.extend(pii_findings)
        return cleaned

    def _clean_json_string(self, literal: str, vault: PrivacyVault, findings: list[Finding]) -> str:
        try:
            value = json.loads(literal)
        except json.JSONDecodeError:
            return literal
        cleaned = self._clean(value, vault, findings, check_links=True)
        return literal if cleaned == value else json.dumps(cleaned, ensure_ascii=False)

    def _leaks_system_prompt(self, text: str) -> bool:
        lowered = comparable_text(text)
        return any(phrase in lowered for phrase in self.system_prompt_fingerprints)

    def _validate_json_contract(
        self,
        raw: str,
        contract: dict[str, type],
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return None, f"Output is not valid JSON: {exc.msg}"
        if not isinstance(payload, dict):
            return None, "Output JSON root must be an object"
        for key, expected_type in contract.items():
            if key not in payload:
                return None, f"Output JSON missing required key {key!r}"
            val = payload[key]
            if isinstance(val, bool) and expected_type is not bool:
                return None, f"Output JSON key {key!r} expected {expected_type.__name__}"
            if expected_type is float and isinstance(val, int):
                continue
            if not isinstance(val, expected_type):
                return (
                    None,
                    f"Output JSON key {key!r} expected {expected_type.__name__}, "
                    f"got {type(val).__name__}",
                )
        return payload, None
