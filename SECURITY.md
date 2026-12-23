# Security policy and guardrail threat model

## Supported versions

| Version | Supported |
| --- | --- |
| `2.0.x` | Yes |
| `< 2.0.0` | No |

## Reporting a vulnerability

Do not open a public GitHub issue for suspected security vulnerabilities or guardrail bypasses. Report findings privately through GitHub Security Advisories (`Security > Advisories > Report a vulnerability`) with a minimal reproduction payload, affected module path, and impact analysis. Reports receive an initial triage response within 72 hours.

## Threat model and defense in depth boundaries

Language model applications face adversarial threats across untrusted user prompts, poisoned retrieved documents, overprivileged tool registries, and unverified outputs. `guardrails` enforces five explicit security boundaries:

### 1. Input canonicalization and smuggling neutralization (`src/guardrails/text.py`, `src/guardrails/input_guard.py`)

* Strips invisible zero width characters, bidirectional overrides, and Unicode Plane 14 tag characters prior to rule evaluation.
* Applies `NFKC` canonicalization and folds confusable Cyrillic and Greek homoglyphs onto Latin equivalents to search for attacks. The model receives the letters as written.
* Decodes embedded Base64 text segments and scans both raw and decoded strings through structural signatures, Shannon entropy suffix gates, and multinomial Naive Bayes classification.

### 2. Indirect prompt injection and Spotlighting (`src/guardrails/context_guard.py`)

* Scans every `ContextItem` retrieved from external corpora for instruction override signatures.
* Drops tainted passages (`drop_tainted=True`) and wraps clean untrusted passages using `SpotlightMode` (`DELIMIT`, `DATAMARK`, or `BASE64`).

### 3. CaMeL tool capability and SSRF enforcement (`src/guardrails/tool_guard.py`)

* Denies unregistered tools by default and verifies caller `granted_scopes`.
* Blocks a call when an argument listed in `forbid_untrusted_args` was found only in a document or tool output, and asks a person when its origin is not confirmed. The search compares text, and this is what it cannot see:
  * **What the user meant.** "Do not pay VEN_66" makes VEN_66 a value written by the user, and so does text that the user pastes into the prompt. Store tool results under another role than `user`.
  * **What a number is for.** Any number in the prompt can become the amount. In "Pay invoice 48000", an attacker who chose the number of the invoice also chose a possible amount. Keep `numeric_maximums` and `escalation_thresholds` on.
  * **Part of a value with spaces.** "Ana" is a whole word of "Ana Souza". Prefer identifiers to names in tools that move money.
  * **A client that lies.** The HTTP API believes the `trust` and `argument_sources` it receives. Set them in your own code and never copy them from a third party.
* Rejects loopback, RFC 1918 private networks, cloud metadata endpoints (`169.254.169.254`), stacked or destructive SQL statements, and directory traversal paths.

### 4. Tenant scoped PII vaulting (`src/guardrails/privacy.py`)

* Redacts Luhn verified payment cards, double mod 11 Brazilian CPFs, US SSNs, emails, phone numbers, AWS keys, JWTs, and PEM private keys into placeholders (`<CREDIT_CARD_1>`).
* Enforces strict `scope` matching on `vault.rehydrate`, raising `PermissionError` on cross tenant access attempts.

### 5. Bounded HTTP serving and circuit containment (`src/guardrails/server.py`, `src/guardrails/circuit_breaker.py`)

* Enforces header count caps (`64`), request body byte limits (`128 KiB`), concurrency semaphores, `X-Content-Type-Options: nosniff`, and Content Security Policy headers on the Inspector UI.
* Freezes runaway agent loops via `AgentCircuitBreaker` when consecutive blocks, duplicate tool calls, step counts, or token budgets cross configured limits.
