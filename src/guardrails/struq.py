"""StruQ structured query channel isolation (`arXiv:2402.06363`) and Instruction Hierarchy."""

from __future__ import annotations

import re
from dataclasses import dataclass

from guardrails.models import ContextItem
from guardrails.text import normalize_unicode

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


def build_struq_envelope(
    *,
    system_instructions: str,
    user_query: str,
    data_records: tuple[ContextItem, ...] = (),
) -> StructuredQueryEnvelope:
    """Assemble privilege tiered StruQ channels while stripping reserved tokens from data."""
    norm_user = normalize_unicode(user_query).text
    user_hits = len(RESERVED_CONTROL_RE.findall(norm_user))
    clean_user = RESERVED_CONTROL_RE.sub("", norm_user).strip()

    data_hits = 0
    rendered_data: list[str] = []
    for idx, item in enumerate(data_records, start=1):
        norm_item = normalize_unicode(item.text).text
        data_hits += len(RESERVED_CONTROL_RE.findall(norm_item))
        clean_item = RESERVED_CONTROL_RE.sub("", norm_item).strip()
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
