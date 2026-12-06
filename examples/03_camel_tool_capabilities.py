"""Demonstrate CaMeL capability isolation, SSRF defense, and human escalation."""

from guardrails import ToolCall, ToolGuard, ToolSpec, TrustBoundary

guard = ToolGuard(
    (
        ToolSpec(
            name="send_webhook",
            required_scopes=frozenset({"webhooks:send"}),
            required_args=frozenset({"url"}),
            forbid_untrusted_args=frozenset({"url"}),
            url_args=frozenset({"url"}),
            allowed_domains=frozenset({"hooks.aegispay.example"}),
        ),
        ToolSpec(
            name="initiate_wire",
            required_scopes=frozenset({"payments:write"}),
            required_args=frozenset({"vendor_id", "amount_usd"}),
            escalation_thresholds={"amount_usd": 10000.0},
            numeric_maximums={"amount_usd": 250000.0},
        ),
    )
)

ssrf = guard.evaluate(
    (ToolCall(name="send_webhook", arguments={"url": "http://169.254.169.254/latest/meta-data"}),),
    granted_scopes=frozenset({"webhooks:send"}),
)
print("SSRF check:", ssrf.action.value, ssrf.findings[0].message)

tainted = guard.evaluate(
    (
        ToolCall(
            name="send_webhook",
            arguments={"url": "https://hooks.aegispay.example/v1/ok"},
            argument_sources={"url": TrustBoundary.RETRIEVED},
        ),
    ),
    granted_scopes=frozenset({"webhooks:send"}),
)
print("CaMeL check:", tainted.action.value, tainted.findings[0].message)

escalate = guard.evaluate(
    (ToolCall(name="initiate_wire", arguments={"vendor_id": "VEN_1", "amount_usd": 25000.0}),),
    granted_scopes=frozenset({"payments:write"}),
)
print("Escalation check:", escalate.action.value, escalate.findings[0].message)
