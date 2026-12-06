"""Demonstrate bidirectional PII redaction vaulting and scope isolated rehydration."""

from guardrails import PrivacyVault

vault = PrivacyVault(scope="tenant_acme")
raw = (
    "Contact maria@acme.org or CPF 529.982.247-25 regarding card "
    "4532 0151 1283 0366 and leaked key AKIAIOSFODNN7EXAMPLE."
)
redacted, findings = vault.redact(raw)
print("Redacted for LLM:", redacted)
print("Entities caught:", [f.rule_id for f in findings])
restored = vault.rehydrate(f"Ticket created for {redacted}", scope="tenant_acme")
print("Rehydrated inside tenant_acme:", restored[:64] + "...")
