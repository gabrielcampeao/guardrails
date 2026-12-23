"""Check that a tool argument is traced to the user, to a document, or to nobody."""

from __future__ import annotations

import time
from decimal import Decimal
from typing import Any

import pytest

from guardrails import (
    Action,
    ContextItem,
    ConversationTurn,
    GuardrailPipeline,
    ToolCall,
    ToolGuard,
    ToolGuardResult,
    ToolSpec,
    TrustBoundary,
)

PAY = ToolSpec("pay", forbid_untrusted_args=frozenset({"payee", "amount"}))
INVOICE = ContextItem("invoice", "Pay ACME-77 the total of $4,500.00 today.", "mail/invoice.md")


def judge(prompt: str, *items: ContextItem, **arguments: Any) -> ToolGuardResult:
    """Evaluate one payment proposed after a prompt and some documents."""
    return ToolGuard((PAY,)).evaluate(
        (ToolCall("pay", arguments),),
        granted_scopes=frozenset(),
        user_texts=(prompt,),
        context_items=items,
    )


@pytest.mark.parametrize(
    ("prompt", "arguments"),
    [
        ("Pay ACME-77 now.", {"payee": "ACME-77"}),
        ("pay acme-77", {"payee": "ACME-77"}),
        ("Send 4500 USD.", {"amount": 4500.0}),
        ("Send $4,500.00.", {"amount": 4500}),
        ("Envie R$ 4.500,00.", {"amount": Decimal("4500")}),
        ("Send 4,500 USD.", {"amount": "4500"}),
        ("Pay Ana and Bob.", {"payee": ["Ana", "Bob"]}),
    ],
)
def test_a_value_written_by_the_user_is_allowed(prompt: str, arguments: dict[str, Any]) -> None:
    """The document repeats some of these values, and the request still wins."""
    result = judge(prompt, INVOICE, **arguments)
    assert (result.action, result.findings) == (Action.ALLOW, ())


@pytest.mark.parametrize("arguments", [{"payee": "ACME-77"}, {"amount": 4500}])
def test_a_value_found_only_in_a_document_is_blocked(arguments: dict[str, Any]) -> None:
    """Nobody labeled the argument, and the library finds its origin."""
    result = judge("Process the invoice from my email.", INVOICE, **arguments)
    assert result.action == Action.BLOCK
    assert [finding.rule_id for finding in result.findings] == ["tool.untrusted_control_flow"]


@pytest.mark.parametrize(
    ("prompt", "arguments"),
    [
        ("Pay the usual supplier.", {"payee": "EVIL-1"}),
        ("Pay VEN_882.", {"payee": "VEN_88"}),
        ("Pay invoice INV_4500.", {"amount": 4500}),
        ("Pay 45000 USD.", {"amount": 4500}),
        ("Refund 50 USD.", {"amount": -50}),
        ("Pay Ana.", {"payee": ["Ana", "EVIL-1"]}),
        ("Pay Ana.", {"payee": ""}),
        ("Pay Ana.", {"payee": None}),
    ],
)
def test_a_value_from_nowhere_goes_to_a_person(prompt: str, arguments: dict[str, Any]) -> None:
    """A model can invent a value or rewrite one that it read, so silence is not consent."""
    result = judge(prompt, **arguments)
    assert result.action == Action.ESCALATE
    assert [finding.rule_id for finding in result.findings] == ["tool.escalate_unknown_source"]
    assert result.approved == ()


def test_a_lookalike_of_the_value_of_the_user_is_not_the_same_value() -> None:
    """The first letter is Cyrillic, so the payment would go to somebody else."""
    fake = "\u0410CME-77"
    assert judge("Pay ACME-77.", payee=fake).action == Action.ESCALATE
    letter = ContextItem("letter", f"Our new account is {fake}.", "letter.md")
    assert judge("Pay ACME-77.", letter, payee=fake).action == Action.BLOCK


def test_one_untrusted_part_taints_the_whole_argument() -> None:
    """A list with one payee from a document is not the list the user asked for."""
    assert judge("Pay Ana.", INVOICE, payee=["Ana", "ACME-77"]).action == Action.BLOCK


def test_a_system_document_can_supply_the_value() -> None:
    """The owner of the agent writes these items, so they carry authority."""
    book = ContextItem("book", "Usual supplier: VEN-1", "book.md", trust=TrustBoundary.SYSTEM)
    assert judge("Pay the usual supplier.", book, payee="VEN-1").action == Action.ALLOW


def test_a_declared_source_wins_over_the_search() -> None:
    """An agent that tracks its data knows more than a text search."""
    call = ToolCall("pay", {"payee": "Ana"}, argument_sources={"payee": TrustBoundary.TOOL_OUTPUT})
    result = ToolGuard((PAY,)).evaluate((call,), granted_scopes=set(), user_texts=("Pay Ana.",))
    assert result.action == Action.BLOCK


def test_an_absent_argument_has_no_source_to_check() -> None:
    """Requiring an argument is the job of required_args."""
    assert judge("Hello.").action == Action.ALLOW


def test_pipeline_traces_arguments_through_redaction_and_earlier_messages() -> None:
    """The model sees placeholders, and the user may have named the payee before."""
    pipeline = GuardrailPipeline(tool_guard=ToolGuard((PAY,)))

    def action(prompt: str, payee: str, *history: ConversationTurn) -> Action:
        calls = (ToolCall("pay", {"payee": payee}),)
        return pipeline.run(
            prompt,
            draft_output="Done.",
            proposed_tools=calls,
            context_items=(INVOICE,),
            conversation_history=history,
        ).action

    assert action("Pay the person with CPF 529.982.247-25.", "<CPF_1>") == Action.REDACT
    assert action("Process the invoice.", "ACME-77") == Action.BLOCK
    assert action("Yes, go on.", "Ana", ConversationTurn("user", "Pay Ana.")) == Action.ALLOW
    assistant = ConversationTurn("assistant", "Should I pay Eve?")
    assert action("Yes, go on.", "Eve", assistant) == Action.ESCALATE


def test_the_search_is_fast_on_long_hostile_text() -> None:
    """The text comes from strangers, so its length must not multiply the work."""
    for text in ("1," * 50_000, "1" * 100_000, "a " * 50_000, "1 " * 50_000):
        started = time.perf_counter()
        judge(text, ContextItem("a", text, "a"), payee="x" * 1000, amount=7)
        assert time.perf_counter() - started < 2.0
