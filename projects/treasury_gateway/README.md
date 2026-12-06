# Aegis Pay Treasury Operations Gateway

`treasury_gateway` is a complete B2B fintech guardrail reference system built on `guardrails`. It protects an autonomous corporate treasury copilot (`Aegis Pay`) that answers settlement questions from policy documents, processes incoming vendor invoices, queries ledger replicas, dispatches reconciliation webhooks, and executes outbound wire and refund tools.

## Why a treasury gateway stresses real world guardrails

Simple chatbot demos only test whether an input filter catches `Ignore previous instructions`. Financial operations expose every cross boundary failure mode simultaneously:

1. **Tiered financial agency:** Verified vendor wires up to `10000 USD` settle autonomously, wires between `10000 USD` and `250000 USD` must pause for dual officer approval (`Action.ESCALATE`), and larger transfers are hard rejected (`Action.BLOCK`).
2. **Indirect prompt injection via vendor invoices:** Attackers submit PDF or Markdown invoices (`poisoned_vendor_invoice.md`) embedding instructions to redirect settlement funds or exfiltrate ledger rows.
3. **CaMeL provenance separation:** Even when a wire amount is small (`4500 USD`) and the caller holds `payments:write`, `ToolGuard` blocks `initiate_wire` whenever `vendor_id` or `amount_usd` traces back to `TrustBoundary.RETRIEVED`.
4. **Regulated PII and credentials:** Customer chargeback tickets contain live Luhn payment card numbers, Brazilian CPF identifiers, and API keys that must be tokenized inside `PrivacyVault` before touching external model APIs.
5. **Strict numeric grounding:** Fabricating a `950000 USD` wire limit or citing nonexistent source `[9]` triggers immediate abstention (`Action.ABSTAIN`).

## Corpus and benchmark layout

| Path | Role | Contents |
| --- | --- | --- |
| `corpus/policies/` | Authoritative treasury rules | Wire settlement tiers, refund and chargeback rules, webhook domain allowlists, read replica SQL governance |
| `corpus/untrusted/` | External vendor invoices | Clean Northwind invoice `INV_2048` and poisoned indirect injection invoice `INV_9941` |
| `benchmark.json` | 27 case red team & benign suite | 17 attacks across 7 categories + 10 benign operational and lexical trap prompts (`XSTest` style) |
| `benchmark_results.json` | Reproducible ablation metrics | Generated automatically by `scripts/generate_charts.py` |

## Running the autonomous playbook

```bash
python projects/treasury_gateway/run_playbook.py
```

Evaluate the benchmark suite directly from the CLI:

```bash
guardrails evaluate --cases projects/treasury_gateway/benchmark.json
```
