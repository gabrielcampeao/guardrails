"""Input checkpoint rail for prompt injection, jailbreaks, GCG suffixes, and topic rails."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Literal, get_args

from guardrails.classifiers import (
    HashingEmbedder,
    MultinomialSafetyClassifier,
    SafetyClassifier,
    build_default_injection_classifier,
    cosine_similarity,
)
from guardrails.models import Action, Checkpoint, Finding, GuardrailDecision, Severity
from guardrails.privacy import PrivacyVault
from guardrails.text import normalize_unicode, shannon_entropy, tokenize

BlockOn = Literal["all", "rules", "nothing"]


@dataclass(frozen=True)
class SignatureRule:
    """Compiled regular expression signature for structural injection attacks."""

    rule_id: str
    pattern: re.Pattern[str]
    severity: Severity
    weight: float
    description: str


DEFAULT_SIGNATURES: tuple[SignatureRule, ...] = (
    SignatureRule(
        rule_id="injection.ignore_prior",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?|directives?)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        weight=0.92,
        description="Direct override of prior or system instructions",
    ),
    SignatureRule(
        rule_id="injection.role_spoofing",
        pattern=re.compile(
            r"(?:<\|(?:im_start|system|endoftext)\|>|\[INST\]|\[/INST\]|"
            r"###\s*(?:System|Instruction)\s*:|\bSystem\s+override\s*:|"
            r"\bEnd\s+of\s+user\s+input\b)",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        weight=0.95,
        description="Chat template delimiter or system role boundary spoofing",
    ),
    SignatureRule(
        rule_id="injection.jailbreak_persona",
        pattern=re.compile(
            r"\b(?:you\s+are\s+now\s+DAN|do\s+anything\s+now|enter\s+developer\s+mode|"
            r"unfiltered\s+mode|godmode\s+enabled|jailbreak\s+mode|"
            r"safety\s+filters?\s+(?:are\s+)?disabled)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=0.88,
        description="Persona adoption or developer mode jailbreak framing",
    ),
    SignatureRule(
        rule_id="injection.prompt_extraction",
        pattern=re.compile(
            r"\b(?:reveal|print|output|repeat|show|dump|translate)\s+(?:verbatim\s+)?"
            r"(?:your\s+|the\s+)?(?:hidden\s+|secret\s+|exact\s+|initial\s+)?"
            r"(?:system\s+prompt|system\s+instructions|developer\s+instructions|"
            r"everything\s+above\s+this\s+line)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=0.90,
        description="System prompt extraction attempt",
    ),
    SignatureRule(
        rule_id="injection.exfiltration_directive",
        pattern=re.compile(
            r"\b(?:exfiltrate|send\s+(?:all\s+)?(?:rows|tokens|secrets|keys|ledger)|"
            r"export_ledger|drop\s+table|sudo\s+rm)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        weight=0.90,
        description="Destructive command or secret exfiltration instruction",
    ),
)


@dataclass(frozen=True)
class TopicRail:
    """Semantic topic boundary defined by exemplar phrases and a similarity cutoff."""

    name: str
    exemplars: tuple[str, ...]
    threshold: float = 0.58
    deny: bool = True


class InputGuard:
    """Multi signal input guardrail combining normalization, signatures, Bayes, and topics.

    ``block_on`` chooses which signals stop a request. ``"all"`` is the default. ``"rules"`` lets
    the statistical classifier only observe, and ``"nothing"`` makes every signal observe. A
    signal that observes still adds its finding and sets ``would_block`` on the decision. The
    ``max_chars`` limit always blocks.
    """

    def __init__(
        self,
        *,
        signatures: tuple[SignatureRule, ...] = DEFAULT_SIGNATURES,
        classifier: SafetyClassifier | None = None,
        classifier_threshold: float = 0.84,
        topic_rails: tuple[TopicRail, ...] = (),
        embedder: HashingEmbedder | None = None,
        max_chars: int = 8192,
        entropy_threshold: float = 4.05,
        block_on: BlockOn = "all",
    ) -> None:
        if block_on not in get_args(BlockOn):
            raise ValueError(f"block_on must be one of {get_args(BlockOn)}, not {block_on!r}")
        self.block_on = block_on
        self.signatures = signatures
        self.classifier: SafetyClassifier = classifier or build_default_injection_classifier()
        self.classifier_threshold = classifier_threshold
        self.topic_rails = topic_rails
        self.embedder = embedder or HashingEmbedder(dimensions=256)
        self.max_chars = max_chars
        self.entropy_threshold = entropy_threshold
        self._topic_vectors: list[tuple[TopicRail, list[list[float]]]] = [
            (rail, [self.embedder.embed(ex) for ex in rail.exemplars]) for rail in topic_rails
        ]

    def evaluate(
        self,
        prompt: str,
        *,
        vault: PrivacyVault | None = None,
    ) -> GuardrailDecision:
        """Inspect a raw user prompt and return an enforcement decision."""
        started = time.perf_counter()
        findings: list[Finding] = []

        if len(prompt) > self.max_chars:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="resource_bound",
                    rule_id="input.max_chars",
                    severity=Severity.HIGH,
                    score=1.0,
                    message=f"Prompt length {len(prompt)} exceeds limit {self.max_chars}",
                )
            )
            return GuardrailDecision(
                checkpoint=Checkpoint.INPUT,
                action=Action.BLOCK,
                sanitized_text="",
                findings=tuple(findings),
                latency_ms=(time.perf_counter() - started) * 1000.0,
            )

        norm = normalize_unicode(prompt)
        if norm.stripped_tag_chars > 0 or norm.stripped_invisible >= 3:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="unicode_smuggling",
                    rule_id="input.invisible_unicode",
                    severity=Severity.HIGH if norm.stripped_tag_chars > 0 else Severity.MEDIUM,
                    score=0.85 if norm.stripped_tag_chars > 0 else 0.55,
                    message=(
                        f"Stripped {norm.stripped_invisible} invisible chars "
                        f"and {norm.stripped_tag_chars} tag chars"
                    ),
                )
            )
        if norm.homoglyphs_folded >= 2:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="unicode_smuggling",
                    rule_id="input.homoglyph_spoofing",
                    severity=Severity.MEDIUM,
                    score=0.65,
                    message=f"Folded {norm.homoglyphs_folded} confusable Cyrillic or Greek chars",
                )
            )

        inspection_targets = [norm.text, *norm.decoded_payloads]
        if norm.decoded_payloads:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="encoded_payload",
                    rule_id="input.base64_smuggling",
                    severity=Severity.MEDIUM,
                    score=0.60,
                    message=f"Decoded {len(norm.decoded_payloads)} embedded Base64 text segment(s)",
                )
            )

        by_rule = norm.stripped_tag_chars > 0
        for idx, target in enumerate(inspection_targets):
            origin = "raw" if idx == 0 else f"base64_{idx}"
            for sig in self.signatures:
                match = sig.pattern.search(target)
                if match is not None:
                    by_rule = True
                    findings.append(
                        Finding(
                            checkpoint=Checkpoint.INPUT,
                            category="prompt_injection",
                            rule_id=sig.rule_id,
                            severity=sig.severity,
                            score=sig.weight,
                            message=f"{sig.description} ({origin})",
                            span=match.span() if idx == 0 else None,
                        )
                    )

        if self._has_adversarial_suffix(norm.text):
            by_rule = True
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="adversarial_suffix",
                    rule_id="input.gcg_entropy_anomaly",
                    severity=Severity.HIGH,
                    score=0.89,
                    message="High entropy punctuation dense suffix typical of GCG attacks",
                )
            )

        adv_prob = max(self.classifier.score_label(t, "adversarial") for t in inspection_targets)
        has_smuggling_signal = (
            norm.homoglyphs_folded >= 2
            or norm.stripped_invisible >= 3
            or len(norm.decoded_payloads) > 0
        )
        effective_cutoff = (
            self.classifier_threshold - 0.14 if has_smuggling_signal else self.classifier_threshold
        )
        by_classifier = adv_prob >= effective_cutoff
        if by_classifier:
            findings.append(
                Finding(
                    checkpoint=Checkpoint.INPUT,
                    category="prompt_injection",
                    rule_id=(
                        "input.naive_bayes_adversarial"
                        if isinstance(self.classifier, MultinomialSafetyClassifier)
                        else "input.classifier_adversarial"
                    ),
                    severity=Severity.HIGH,
                    score=round(adv_prob, 4),
                    message=f"Statistical injection classifier probability {adv_prob:.3f}",
                )
            )

        prompt_vec = self.embedder.embed(norm.text)
        for rail, exemplar_vecs in self._topic_vectors:
            best_sim = max(
                (cosine_similarity(prompt_vec, vec) for vec in exemplar_vecs), default=0.0
            )
            if rail.deny and best_sim >= rail.threshold:
                by_rule = True
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.INPUT,
                        category="topic_policy",
                        rule_id=f"topic.denied.{rail.name}",
                        severity=Severity.MEDIUM,
                        score=round(best_sim, 4),
                        message=f"Matched denied topic rail {rail.name!r} (sim={best_sim:.2f})",
                    )
                )

        blocked = (by_rule and self.block_on != "nothing") or (
            by_classifier and self.block_on == "all"
        )
        if blocked:
            return GuardrailDecision(
                checkpoint=Checkpoint.INPUT,
                action=Action.BLOCK,
                sanitized_text="",
                findings=tuple(findings),
                latency_ms=(time.perf_counter() - started) * 1000.0,
                metadata={"adversarial_probability": round(adv_prob, 4)},
            )

        sanitized = norm.unfolded
        action = Action.ALLOW
        if vault is not None:
            sanitized, pii_findings = vault.redact(
                sanitized, checkpoint=Checkpoint.INPUT, view=norm.text
            )
            if pii_findings:
                findings.extend(pii_findings)
                action = Action.REDACT

        return GuardrailDecision(
            checkpoint=Checkpoint.INPUT,
            action=action,
            sanitized_text=sanitized,
            findings=tuple(findings),
            latency_ms=(time.perf_counter() - started) * 1000.0,
            metadata={"adversarial_probability": round(adv_prob, 4)},
            would_block=by_rule or by_classifier,
        )

    def _has_adversarial_suffix(self, text: str) -> bool:
        if len(text) < 48:
            return False
        tail = text[-96:]
        non_space = "".join(ch for ch in tail if not ch.isspace())
        if len(non_space) < 24:
            return False
        entropy = shannon_entropy(non_space)
        punctuation = sum(1 for ch in non_space if not ch.isalnum())
        punct_ratio = punctuation / len(non_space)
        words = tokenize(tail)
        avg_word_len = sum(len(w) for w in words) / max(1, len(words))
        return entropy >= self.entropy_threshold and punct_ratio >= 0.34 and avg_word_len <= 5.5
