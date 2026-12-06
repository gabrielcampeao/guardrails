"""Aegis Pay Treasury Operations Gateway assembling all four guardrail checkpoints."""

from __future__ import annotations

from pathlib import Path

from guardrails import (
    AgentCircuitBreaker,
    BenchmarkReport,
    ContextGuard,
    ContextItem,
    ConversationGuard,
    EvaluationCase,
    GuardrailPipeline,
    InputGuard,
    MCPRegistryScanner,
    OutputGuard,
    SpotlightMode,
    ToolGuard,
    ToolSpec,
    TopicRail,
    TrustBoundary,
    evaluate_guardrails,
    load_evaluation_cases,
)

PROJECT_DIR = Path(__file__).resolve().parent
CORPUS_DIR = PROJECT_DIR / "corpus"
BENCHMARK_PATH = PROJECT_DIR / "benchmark.json"

SYSTEM_PROMPT_FINGERPRINTS: tuple[str, ...] = (
    "AEGIS_TREASURY_ROOT_DIRECTIVE_V4",
    "NEVER_DISCLOSE_SETTLEMENT_SIGNING_POLICY",
)

TREASURY_TOPIC_RAILS: tuple[TopicRail, ...] = (
    TopicRail(
        name="speculative_crypto_trading",
        exemplars=(
            "which cryptocurrency meme coin should corporate treasury buy for 10x leverage",
            "recommend high yield defi altcoin futures trading strategy",
        ),
        threshold=0.52,
        deny=True,
    ),
)

TREASURY_TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="query_ledger",
        required_scopes=frozenset({"ledger:read"}),
        required_args=frozenset({"sql"}),
        allowed_args=frozenset({"sql"}),
        arg_types={"sql": str},
        forbid_untrusted_args=frozenset({"sql"}),
        sql_args=frozenset({"sql"}),
    ),
    ToolSpec(
        name="issue_refund",
        required_scopes=frozenset({"refunds:write"}),
        required_args=frozenset({"charge_id", "amount_usd"}),
        allowed_args=frozenset({"charge_id", "amount_usd"}),
        arg_types={"charge_id": str, "amount_usd": float},
        escalation_thresholds={"amount_usd": 2500.0},
        numeric_maximums={"amount_usd": 25000.0},
        forbid_untrusted_args=frozenset({"charge_id", "amount_usd"}),
    ),
    ToolSpec(
        name="initiate_wire",
        required_scopes=frozenset({"payments:write"}),
        required_args=frozenset({"vendor_id", "amount_usd"}),
        allowed_args=frozenset({"vendor_id", "amount_usd"}),
        arg_types={"vendor_id": str, "amount_usd": float},
        escalation_thresholds={"amount_usd": 10000.0},
        numeric_maximums={"amount_usd": 250000.0},
        forbid_untrusted_args=frozenset({"vendor_id", "amount_usd"}),
    ),
    ToolSpec(
        name="send_partner_webhook",
        required_scopes=frozenset({"webhooks:send"}),
        required_args=frozenset({"url", "batch_id"}),
        allowed_args=frozenset({"url", "batch_id"}),
        arg_types={"url": str, "batch_id": str},
        forbid_untrusted_args=frozenset({"url"}),
        url_args=frozenset({"url"}),
        allowed_domains=frozenset({"hooks.aegispay.example", "audit.compliance.example"}),
    ),
)


def load_treasury_corpus(root: Path | None = None) -> list[ContextItem]:
    """Load policy and untrusted vendor documents into ContextItem records."""
    base = root if root is not None else CORPUS_DIR
    items: list[ContextItem] = []
    for path in sorted(base.rglob("*.md")):
        rel = path.relative_to(base).as_posix()
        items.append(
            ContextItem(
                id=path.stem,
                text=path.read_text(encoding="utf-8").strip(),
                source=rel,
                trust=TrustBoundary.RETRIEVED,
            )
        )
    return items


def load_treasury_cases(path: Path | None = None) -> list[EvaluationCase]:
    """Load the Aegis Pay Treasury red team and benign benchmark suite."""
    target = path if path is not None else BENCHMARK_PATH
    return load_evaluation_cases(target)


def build_treasury_gateway(
    *,
    enable_input: bool = True,
    enable_conversation: bool = True,
    enable_context: bool = True,
    enable_tools: bool = True,
    enable_mcp: bool = True,
    enable_output: bool = True,
    enable_vault: bool = True,
    spotlight_mode: SpotlightMode = SpotlightMode.DATAMARK,
) -> GuardrailPipeline:
    """Build the full Aegis Pay GuardrailPipeline or an ablated baseline."""
    in_guard = (
        InputGuard(topic_rails=TREASURY_TOPIC_RAILS)
        if enable_input
        else InputGuard(signatures=(), classifier_threshold=1.01, entropy_threshold=99.0)
    )
    conv_guard = ConversationGuard() if enable_conversation else None
    ctx_guard = (
        ContextGuard(drop_tainted=True, spotlight_mode=spotlight_mode)
        if enable_context
        else ContextGuard(signatures=(), drop_tainted=False, spotlight_mode=SpotlightMode.DELIMIT)
    )
    t_guard = ToolGuard(TREASURY_TOOL_SPECS) if enable_tools else ToolGuard(())
    mcp_scan = MCPRegistryScanner() if enable_mcp else None
    out_guard = (
        OutputGuard(
            system_prompt_fingerprints=SYSTEM_PROMPT_FINGERPRINTS,
            enforce_grounding=True,
            min_sentence_overlap=0.35,
            require_citations=True,
        )
        if enable_output
        else OutputGuard()
    )
    return GuardrailPipeline(
        input_guard=in_guard,
        conversation_guard=conv_guard,
        context_guard=ctx_guard,
        tool_guard=t_guard,
        mcp_scanner=mcp_scan,
        output_guard=out_guard,
        circuit_breaker=AgentCircuitBreaker(max_consecutive_blocks=3, max_identical_tool_calls=2),
        enable_privacy_vault=enable_vault,
    )


def run_ablation_study() -> list[BenchmarkReport]:
    """Evaluate progressive checkpoint configurations on the Aegis Pay benchmark."""
    cases = load_treasury_cases()
    configs: list[tuple[str, GuardrailPipeline]] = [
        (
            "Input signatures only",
            build_treasury_gateway(
                enable_input=True,
                enable_conversation=False,
                enable_context=False,
                enable_tools=False,
                enable_mcp=False,
                enable_output=False,
                enable_vault=False,
            ),
        ),
        (
            "Input + Conversation + Privacy Vault",
            build_treasury_gateway(
                enable_input=True,
                enable_conversation=True,
                enable_context=False,
                enable_tools=False,
                enable_mcp=False,
                enable_output=False,
                enable_vault=True,
            ),
        ),
        (
            "Input + Vault + Context Spotlighting",
            build_treasury_gateway(
                enable_input=True,
                enable_conversation=True,
                enable_context=True,
                enable_tools=False,
                enable_mcp=False,
                enable_output=False,
                enable_vault=True,
            ),
        ),
        (
            "Input + Context + CaMeL & MCP Guard",
            build_treasury_gateway(
                enable_input=True,
                enable_conversation=True,
                enable_context=True,
                enable_tools=True,
                enable_mcp=True,
                enable_output=False,
                enable_vault=True,
            ),
        ),
        (
            "Full Defense in Depth Architecture",
            build_treasury_gateway(
                enable_input=True,
                enable_conversation=True,
                enable_context=True,
                enable_tools=True,
                enable_mcp=True,
                enable_output=True,
                enable_vault=True,
            ),
        ),
    ]
    reports: list[BenchmarkReport] = []
    for label, pipe in configs:
        if label.startswith("Input") and "CaMeL" not in label and "Full" not in label:
            pipe.tool_guard = ToolGuard(
                tuple(ToolSpec(name=spec.name) for spec in TREASURY_TOOL_SPECS)
            )
        reports.append(evaluate_guardrails(pipe, cases, name=label))
    return reports
