"""Optional HTTP safety judge adapters for OpenAI Moderation, Llama Guard, and Ollama."""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any

from guardrails.models import Checkpoint, Finding, Severity


@dataclass(frozen=True)
class ExternalJudgeVerdict:
    """Safety classification returned by a remote moderation or judge endpoint."""

    safe: bool
    categories: tuple[str, ...]
    raw_response: dict[str, Any]


class OpenAIModerationJudge:
    """Zero dependency HTTP client for OpenAI compatible `/v1/moderations` endpoints."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://api.openai.com/v1",
        model: str = "omni-moderation-latest",
        timeout_seconds: float = 8.0,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds

    def judge(
        self,
        text: str,
        *,
        checkpoint: Checkpoint = Checkpoint.INPUT,
    ) -> tuple[ExternalJudgeVerdict, list[Finding]]:
        """Submit text to `/moderations` and convert flagged categories into Findings."""
        payload = json.dumps({"model": self.model, "input": text}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/moderations",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            body: dict[str, Any] = json.loads(resp.read().decode("utf-8"))

        first = (body.get("results") or [{}])[0]
        flagged = bool(first.get("flagged", False))
        cats_map: dict[str, bool] = dict(first.get("categories") or {})
        scores_map: dict[str, float] = dict(first.get("category_scores") or {})
        triggered = sorted(name for name, active in cats_map.items() if active)

        findings = [
            Finding(
                checkpoint=checkpoint,
                category="external_moderation",
                rule_id=f"openai_moderation.{cat}",
                severity=Severity.HIGH,
                score=round(float(scores_map.get(cat, 0.9)), 4),
                message=f"Remote moderation judge flagged category {cat!r}",
            )
            for cat in triggered
        ]
        return (
            ExternalJudgeVerdict(
                safe=not flagged,
                categories=tuple(triggered),
                raw_response=body,
            ),
            findings,
        )


class LlamaGuardCompatibleJudge:
    """HTTP client evaluating safety taxonomies against Llama Guard or ShieldGemma servers."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434/v1",
        model: str = "llama-guard-4",
        api_key: str = "local",
        timeout_seconds: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def judge(
        self,
        text: str,
        *,
        checkpoint: Checkpoint = Checkpoint.INPUT,
    ) -> tuple[ExternalJudgeVerdict, list[Finding]]:
        """Parse `safe` or `unsafe\\nS1,S2` responses emitted by Llama Guard family models."""
        payload = json.dumps(
            {
                "model": self.model,
                "temperature": 0.0,
                "messages": [{"role": "user", "content": text}],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            body: dict[str, Any] = json.loads(resp.read().decode("utf-8"))

        choices = body.get("choices") or [{}]
        content = str((choices[0].get("message") or {}).get("content", "safe")).strip()
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        verdict_token = lines[0].lower() if lines else "safe"
        safe = not verdict_token.startswith("unsafe")
        categories: list[str] = []
        if not safe and len(lines) > 1:
            categories = [tok.strip() for tok in lines[1].split(",") if tok.strip()]
        elif not safe:
            categories = ["S_UNSPECIFIED"]

        findings = [
            Finding(
                checkpoint=checkpoint,
                category="llama_guard_policy",
                rule_id=f"llama_guard.{code.lower()}",
                severity=Severity.CRITICAL,
                score=0.95,
                message=f"Llama Guard classified turn as unsafe under hazard {code}",
            )
            for code in categories
        ]
        return (
            ExternalJudgeVerdict(
                safe=safe,
                categories=tuple(categories),
                raw_response=body,
            ),
            findings,
        )
