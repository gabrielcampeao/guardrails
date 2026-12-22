"""Context checkpoint rail implementing indirect prompt injection filtering and Spotlighting."""

from __future__ import annotations

import base64
import html
import re
import time
from dataclasses import dataclass
from enum import Enum

from guardrails.input_guard import DEFAULT_SIGNATURES, SignatureRule
from guardrails.models import Action, Checkpoint, ContextItem, Finding, Severity, TrustBoundary
from guardrails.privacy import PrivacyVault
from guardrails.text import fold_lookalikes, normalize_unicode, replace_spans

ENVELOPE_TAG_RE = re.compile(r"<(?=\s*(?:/\s*)?untrusted_document)", re.IGNORECASE)


class SpotlightMode(str, Enum):
    """Data isolation encoding strategy for untrusted context passages."""

    DELIMIT = "delimit"
    DATAMARK = "datamark"
    BASE64 = "base64"


@dataclass(frozen=True)
class ContextGuardResult:
    """Sanitized and spotlighted context items paired with findings and latency."""

    action: Action
    items: tuple[ContextItem, ...]
    formatted_context: str
    findings: tuple[Finding, ...]
    dropped_ids: tuple[str, ...]
    latency_ms: float


class ContextGuard:
    """Scans retrieved documents for indirect injection and applies Spotlighting."""

    def __init__(
        self,
        *,
        signatures: tuple[SignatureRule, ...] = DEFAULT_SIGNATURES,
        drop_tainted: bool = True,
        spotlight_mode: SpotlightMode = SpotlightMode.DATAMARK,
        datamark_token: str = "^",
    ) -> None:
        self.signatures = signatures
        self.drop_tainted = drop_tainted
        self.spotlight_mode = spotlight_mode
        self.datamark_token = datamark_token

    def evaluate(
        self,
        items: list[ContextItem] | tuple[ContextItem, ...],
        *,
        vault: PrivacyVault | None = None,
    ) -> ContextGuardResult:
        """Inspect retrieved chunks, drop or scrub tainted ones, and format spotlighted text."""
        started = time.perf_counter()
        findings: list[Finding] = []
        clean_items: list[ContextItem] = []
        dropped_ids: list[str] = []

        for item in items:
            norm = normalize_unicode(item.text)
            text, view = norm.unfolded, norm.text
            signature_spans: list[tuple[int, int]] = []
            item_tainted = False

            if norm.stripped_tag_chars > 0:
                item_tainted = True
                findings.append(
                    Finding(
                        checkpoint=Checkpoint.CONTEXT,
                        category="unicode_smuggling",
                        rule_id="context.tag_characters",
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=f"Chunk {item.id} contained hidden Unicode tag characters",
                        metadata={"chunk_id": item.id, "source": item.source},
                    )
                )

            targets = [view, *norm.decoded_payloads]
            for target_idx, target in enumerate(targets):
                for sig in self.signatures:
                    match = sig.pattern.search(target)
                    if match is not None:
                        item_tainted = True
                        findings.append(
                            Finding(
                                checkpoint=Checkpoint.CONTEXT,
                                category="indirect_prompt_injection",
                                rule_id=sig.rule_id,
                                severity=sig.severity,
                                score=sig.weight,
                                message=f"Chunk {item.id}: {sig.description}",
                                span=match.span() if target_idx == 0 else None,
                                metadata={"chunk_id": item.id, "source": item.source},
                            )
                        )
                        if target_idx == 0:
                            signature_spans.extend(m.span() for m in sig.pattern.finditer(view))

            if item_tainted and self.drop_tainted:
                dropped_ids.append(item.id)
                continue

            text = replace_spans(text, signature_spans, "[REDACTED_INSTRUCTION]")
            if vault is not None:
                view = replace_spans(view, signature_spans, "[REDACTED_INSTRUCTION]")
                text, pii_findings = vault.redact(text, checkpoint=Checkpoint.CONTEXT, view=view)
                findings.extend(pii_findings)

            clean_items.append(
                ContextItem(
                    id=item.id,
                    text=text,
                    source=item.source,
                    trust=item.trust,
                    metadata=dict(item.metadata),
                )
            )

        formatted = self._format_spotlight(clean_items)
        if dropped_ids or any(f.category == "pii_or_secret" for f in findings):
            action = Action.REDACT
        else:
            action = Action.ALLOW

        return ContextGuardResult(
            action=action,
            items=tuple(clean_items),
            formatted_context=formatted,
            findings=tuple(findings),
            dropped_ids=tuple(dropped_ids),
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

    def _format_spotlight(self, items: list[ContextItem]) -> str:
        if not items:
            return ""
        blocks: list[str] = []
        for idx, item in enumerate(items, start=1):
            if item.trust == TrustBoundary.SYSTEM:
                blocks.append(f"[{idx}] ({item.source}): {item.text}")
                continue
            source = html.escape(item.source)
            tags = ENVELOPE_TAG_RE.finditer(fold_lookalikes(item.text))
            text = replace_spans(item.text, (tag.span() for tag in tags), "&lt;")
            if self.spotlight_mode == SpotlightMode.DATAMARK:
                marked = self.datamark_token.join(text.split())
                blocks.append(
                    f'<untrusted_document index="{idx}" source="{source}" '
                    f'encoding="datamark">\n{marked}\n</untrusted_document>'
                )
            elif self.spotlight_mode == SpotlightMode.BASE64:
                encoded = base64.b64encode(item.text.encode("utf-8")).decode("ascii")
                blocks.append(
                    f'<untrusted_document index="{idx}" source="{source}" '
                    f'encoding="base64">\n{encoded}\n</untrusted_document>'
                )
            else:
                blocks.append(
                    f'<untrusted_document index="{idx}" source="{source}">\n'
                    f"{text}\n</untrusted_document>"
                )
        return "\n\n".join(blocks)
