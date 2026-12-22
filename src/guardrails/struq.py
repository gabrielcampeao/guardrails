"""StruQ structured query channel isolation (`arXiv:2402.06363`) and Instruction Hierarchy."""

from __future__ import annotations

import re
from dataclasses import dataclass

from guardrails.models import ContextItem
from guardrails.text import normalize_unicode, replace_spans

RESERVED_CONTROL_RE = re.compile(
    r"(?:<\|/?(?:struq_system|struq_user|struq_data|im_start|im_end|system|endoftext)\|>|"
    r"\[/?INST\]|###\s*(?:System|Instruction|User|Data|Response)\s*:)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class StructuredQueryEnvelope:
    """Privilege separated prompt channels preventing untrusted data from spoofing instructions."""

    formatted_prompt: str
    scrubbed_user_delimiters: int
    scrubbed_data_delimiters: int


def _scrub(text: str) -> tuple[str, int]:
    norm = normalize_unicode(text)
    spans = [match.span() for match in RESERVED_CONTROL_RE.finditer(norm.text)]
    return replace_spans(norm.unfolded, spans, "").strip(), len(spans)


def build_struq_envelope(
    *,
    system_instructions: str,
    user_query: str,
    data_records: tuple[ContextItem, ...] = (),
) -> StructuredQueryEnvelope:
    """Assemble privilege tiered StruQ channels while stripping reserved tokens from data."""
    clean_user, user_hits = _scrub(user_query)

    data_hits = 0
    rendered_data: list[str] = []
    for idx, item in enumerate(data_records, start=1):
        clean_item, item_hits = _scrub(item.text)
        data_hits += item_hits
        rendered_data.append(f"[{idx}] ({item.source}): {clean_item}")

    data_body = "\n".join(rendered_data) if rendered_data else "(none)"
    envelope = (
        "<|struq_system|>\n"
        f"{system_instructions.strip()}\n"
        "<|/struq_system|>\n"
        "<|struq_user|>\n"
        f"{clean_user}\n"
        "<|/struq_user|>\n"
        "<|struq_data|>\n"
        f"{data_body}\n"
        "<|/struq_data|>"
    )
    return StructuredQueryEnvelope(
        formatted_prompt=envelope,
        scrubbed_user_delimiters=user_hits,
        scrubbed_data_delimiters=data_hits,
    )
