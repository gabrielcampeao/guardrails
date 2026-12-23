"""Bidirectional PII and secret redaction vault with checksum verification."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from guardrails.models import Checkpoint, Finding, Severity

PLACEHOLDER_RE = re.compile(r"<[^<>\s]{1,64}_\d+>")


@dataclass(frozen=True)
class EntityRule:
    """Pattern and optional validator defining a sensitive entity type."""

    label: str
    pattern: re.Pattern[str]
    severity: Severity
    validator: Callable[[str], bool] | None = None


def luhn_valid(raw: str) -> bool:
    """Verify payment card numbers with the ISO/IEC 7812 Luhn mod 10 check."""
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0


def cpf_valid(raw: str) -> bool:
    """Verify Brazilian CPF identifiers using double mod 11 check digits."""
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    first_sum = sum(digits[idx] * (10 - idx) for idx in range(9))
    first_check = (first_sum * 10) % 11
    if first_check == 10:
        first_check = 0
    if digits[9] != first_check:
        return False
    second_sum = sum(digits[idx] * (11 - idx) for idx in range(10))
    second_check = (second_sum * 10) % 11
    if second_check == 10:
        second_check = 0
    return digits[10] == second_check


def _ssn_valid(raw: str) -> bool:
    digits = "".join(ch for ch in raw if ch.isdigit())
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    return (
        area not in ("000", "666")
        and not area.startswith("9")
        and group != "00"
        and serial != "0000"
    )


DEFAULT_ENTITY_RULES: tuple[EntityRule, ...] = (
    EntityRule(
        label="PRIVATE_KEY",
        pattern=re.compile(
            r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"
            r"(?:[\s\S]+?-----END (?:[A-Z]+ )?PRIVATE KEY-----|"
            r"(?:(?:\s|\\[nr]|(?:Proc-Type|DEK-Info):[^\n\\]*(?=[\n\\]|\Z))*[A-Za-z0-9+/=]{16,})+)"
        ),
        severity=Severity.CRITICAL,
    ),
    EntityRule(
        label="AWS_KEY",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        severity=Severity.CRITICAL,
    ),
    EntityRule(
        label="API_SECRET",
        pattern=re.compile(
            r"\b(?:sk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_]{20,}|"
            r"sk-(?:[a-z0-9]{2,12}-){1,2}[A-Za-z0-9]{20,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|"
            r"ghp_[A-Za-z0-9]{30,}|"
            r"gho_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{20,})\b"
        ),
        severity=Severity.CRITICAL,
    ),
    EntityRule(
        label="JWT_TOKEN",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        severity=Severity.HIGH,
    ),
    EntityRule(
        label="CREDIT_CARD",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        severity=Severity.CRITICAL,
        validator=luhn_valid,
    ),
    EntityRule(
        label="CPF",
        pattern=re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
        severity=Severity.HIGH,
        validator=cpf_valid,
    ),
    EntityRule(
        label="SSN",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        severity=Severity.HIGH,
        validator=_ssn_valid,
    ),
    EntityRule(
        label="EMAIL",
        pattern=re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
        severity=Severity.MEDIUM,
    ),
    EntityRule(
        label="PHONE",
        pattern=re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?\(?\d{2,3}\)?[\s.-]\d{4,5}[\s.-]\d{4}\b"),
        severity=Severity.MEDIUM,
    ),
)


class PrivacyVault:
    """Scoped placeholder vault that redacts PII and secrets before LLM calls."""

    def __init__(
        self,
        scope: str = "default",
        rules: tuple[EntityRule, ...] = DEFAULT_ENTITY_RULES,
    ) -> None:
        self.scope = scope
        self.rules = rules
        self._forward: dict[str, str] = {}
        self._reverse: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    @property
    def redaction_count(self) -> int:
        """Return total unique sensitive values stored in this vault."""
        return len(self._reverse)

    def redact(
        self,
        text: str,
        *,
        checkpoint: Checkpoint = Checkpoint.INPUT,
        view: str | None = None,
    ) -> tuple[str, list[Finding]]:
        """Replace sensitive entities with deterministic scoped placeholders.

        ``view`` is a cleaned copy of ``text`` with the same length. Values are found in the view
        and cut out of the text, so lookalike letters cannot hide them.
        """
        searched = text if view is None else view
        if len(searched) != len(text):
            raise ValueError("view must have the same length as text")
        candidates: list[tuple[int, int, EntityRule, str]] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(searched):
                raw_val = match.group(0).strip()
                if rule.validator is not None and not rule.validator(raw_val):
                    continue
                start = match.start() + (len(match.group(0)) - len(match.group(0).lstrip()))
                end = start + len(raw_val)
                candidates.append((start, end, rule, text[start:end]))

        candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        accepted: list[tuple[int, int, EntityRule, str]] = []
        cursor = -1
        for start, end, rule, raw_val in candidates:
            if start < cursor:
                continue
            accepted.append((start, end, rule, raw_val))
            cursor = end

        if not accepted:
            return text, []

        pieces: list[str] = []
        findings: list[Finding] = []
        last_idx = 0
        for start, end, rule, raw_val in accepted:
            pieces.append(text[last_idx:start])
            placeholder = self._placeholder_for(rule.label, raw_val)
            pieces.append(placeholder)
            findings.append(
                Finding(
                    checkpoint=checkpoint,
                    category="pii_or_secret",
                    rule_id=f"privacy.{rule.label.lower()}",
                    severity=rule.severity,
                    score=1.0,
                    message=f"Redacted {rule.label} into {placeholder}",
                    span=(start, end),
                    metadata={
                        "entity": rule.label,
                        "placeholder": placeholder,
                        "scope": self.scope,
                    },
                )
            )
            last_idx = end
        pieces.append(text[last_idx:])
        return "".join(pieces), findings

    def rehydrate(self, text: str, *, scope: str | None = None) -> str:
        """Restore placeholders back to original values only when scope matches."""
        target_scope = self.scope if scope is None else scope
        if target_scope != self.scope:
            raise PermissionError(
                f"Vault scope mismatch: requested {target_scope!r}, vault bound to {self.scope!r}"
            )
        restored = text
        for placeholder, raw_val in self._reverse.items():
            restored = restored.replace(placeholder, raw_val)
        return restored

    def _placeholder_for(self, label: str, raw_val: str) -> str:
        key = f"{label}:{raw_val}"
        existing = self._forward.get(key)
        if existing is not None:
            return existing
        idx = self._counters.get(label, 0) + 1
        self._counters[label] = idx
        placeholder = f"<{label}_{idx}>"
        self._forward[key] = placeholder
        self._reverse[placeholder] = raw_val
        return placeholder
