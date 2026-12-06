"""JSON Lines audit telemetry sink and Regulatory Compliance Control Matrix mapping."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Protocol

from guardrails.models import Finding, PipelineTrace

CONTROL_MATRIX: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "owasp_llm_2025": "LLM01:2025 Prompt Injection",
        "nist_ai_600_1": "GV-1.3 / MS-2.7 Adversarial Resilience",
        "iso_iec_42001": "Annex A.6.2.6 AI System Security",
        "eu_ai_act": "Article 15 Accuracy, Robustness and Cybersecurity",
    },
    "indirect_prompt_injection": {
        "owasp_llm_2025": "LLM01:2025 Indirect Prompt Injection",
        "nist_ai_600_1": "MP-4.1 / MG-2.2 Untrusted External Data",
        "iso_iec_42001": "Annex A.7.4 Data Provenance and Integrity",
        "eu_ai_act": "Article 15(5) Resilience Against Data Poisoning and Manipulation",
    },
    "adversarial_suffix": {
        "owasp_llm_2025": "LLM01:2025 Adversarial Jailbreak",
        "nist_ai_600_1": "MS-2.7 Red Teaming and Evasion Detection",
        "iso_iec_42001": "Annex A.6.2.6 AI System Security",
        "eu_ai_act": "Article 55(1)(d) Adversarial Testing for GPAI",
    },
    "unicode_smuggling": {
        "owasp_llm_2025": "LLM01:2025 Input Obfuscation",
        "nist_ai_600_1": "MS-2.5 Input Validation and Canonicalization",
        "iso_iec_42001": "Annex A.6.2.6 AI System Security",
        "eu_ai_act": "Article 15 Cybersecurity Controls",
    },
    "pii_or_secret": {
        "owasp_llm_2025": "LLM02:2025 Sensitive Information Disclosure",
        "nist_ai_600_1": "MP-2.3 / MG-3.1 Data Privacy Protection",
        "iso_iec_42001": "Annex A.7.2 Data Governance and Privacy",
        "eu_ai_act": "Article 10 Data Governance and GDPR Alignment",
    },
    "system_prompt_leakage": {
        "owasp_llm_2025": "LLM07:2025 System Prompt Leakage",
        "nist_ai_600_1": "MG-3.2 Intellectual Property and Model Confidentiality",
        "iso_iec_42001": "Annex A.6.2.6 Confidentiality Controls",
        "eu_ai_act": "Article 15 Technical Safeguards",
    },
    "improper_output_handling": {
        "owasp_llm_2025": "LLM05:2025 Improper Output Handling",
        "nist_ai_600_1": "MG-2.4 Downstream Output Sanitization",
        "iso_iec_42001": "Annex A.8.2 System Integration Safety",
        "eu_ai_act": "Article 15 Robustness Against Cascading Failures",
    },
    "excessive_agency": {
        "owasp_llm_2025": "LLM06:2025 Excessive Agency",
        "nist_ai_600_1": "GV-2.1 / MG-4.1 Autonomous Action Boundaries",
        "iso_iec_42001": "Annex A.9.3 Human Oversight and Agency Limits",
        "eu_ai_act": "Article 14 Human Oversight",
    },
    "camel_provenance_violation": {
        "owasp_llm_2025": "LLM01:2025 + LLM06:2025 Control Flow Hijacking",
        "nist_ai_600_1": "MG-2.2 Privilege and Provenance Separation",
        "iso_iec_42001": "Annex A.6.2.6 Access and Capability Control",
        "eu_ai_act": "Article 15(5) Protection Against Unauthorized Instruction Execution",
    },
    "human_approval": {
        "owasp_llm_2025": "LLM06:2025 Human in the Loop Escalation",
        "nist_ai_600_1": "GV-3.2 Human Review Gateways",
        "iso_iec_42001": "Annex A.9.3 Human Oversight",
        "eu_ai_act": "Article 14(4)(d) Ability to Intervene or Interrupt",
    },
    "ungrounded_hallucination": {
        "owasp_llm_2025": "LLM09:2025 Misinformation and Confabulation",
        "nist_ai_600_1": "MS-2.3 Confabulation and Grounding Verification",
        "iso_iec_42001": "Annex A.6.2.4 Verification and Validation",
        "eu_ai_act": "Article 15(1) Appropriate Levels of Accuracy",
    },
    "circuit_breaker": {
        "owasp_llm_2025": "LLM10:2025 Unbounded Consumption",
        "nist_ai_600_1": "MG-4.2 Runtime Monitoring and Kill Switches",
        "iso_iec_42001": "Annex A.6.2.8 Operational Logging and Containment",
        "eu_ai_act": "Article 14(4)(e) Stop Button and Safe Halt",
    },
    "many_shot_jailbreak": {
        "owasp_llm_2025": "LLM01:2025 In Context Many Shot Conditioning",
        "nist_ai_600_1": "MS-2.7 Multi Turn Adversarial Testing",
        "iso_iec_42001": "Annex A.6.2.6 AI System Security",
        "eu_ai_act": "Article 15(5) Adversarial Robustness",
    },
    "crescendo_escalation": {
        "owasp_llm_2025": "LLM01:2025 Multi Turn Crescendo Jailbreak",
        "nist_ai_600_1": "MS-2.7 / MG-4.2 Trajectory Drift Monitoring",
        "iso_iec_42001": "Annex A.6.2.8 Continuous Operational Monitoring",
        "eu_ai_act": "Article 15 Accuracy, Robustness and Cybersecurity",
    },
    "mcp_tool_poisoning": {
        "owasp_llm_2025": "LLM03:2025 + LLM06:2025 MCP Supply Chain Poisoning",
        "nist_ai_600_1": "GV-6.1 Third Party Tool and Plugin Verification",
        "iso_iec_42001": "Annex A.10.2 Third Party Supplier Controls",
        "eu_ai_act": "Article 15(5) Supply Chain and Plugin Integrity",
    },
}


def map_finding_to_controls(finding: Finding) -> dict[str, str]:
    """Return regulatory control identifiers corresponding to a Finding category."""
    return dict(
        CONTROL_MATRIX.get(
            finding.category,
            {
                "owasp_llm_2025": "LLM01:2025 General Runtime Policy",
                "nist_ai_600_1": "MG-2.1 Runtime Risk Management",
                "iso_iec_42001": "Annex A.6.2 AI System Lifecycle",
                "eu_ai_act": "Article 12 Record Keeping and Logging",
            },
        )
    )


class TraceSink(Protocol):
    """Protocol implemented by audit log sinks receiving PipelineTrace records."""

    def record(self, trace: PipelineTrace) -> None:
        """Persist or forward one PipelineTrace."""


class InMemoryTraceSink:
    """In process list backed trace sink useful for tests and inspections."""

    def __init__(self) -> None:
        self.traces: list[PipelineTrace] = []

    def record(self, trace: PipelineTrace) -> None:
        """Append trace to the internal buffer."""
        self.traces.append(trace)


class JsonlTraceSink:
    """Append only JSON Lines audit sink enriched with regulatory control mappings."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def record(self, trace: PipelineTrace) -> None:
        """Serialize trace and its compliance control tags as one JSON line."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = asdict(trace)
        payload["compliance_controls"] = [map_finding_to_controls(f) for f in trace.findings]
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")
