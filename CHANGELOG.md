# Changelog

Notable changes to `guardrails` follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.0.0] 2026 12 22

This version fixes ways around the filters, and three of the fixes can stop something that used to pass.

### Before you upgrade

1. **You call `ToolGuard.evaluate` yourself and use `forbid_untrusted_args`.** Pass `user_texts` and `context_items`, or declare the source of each argument. Without them those calls now go to a person. `GuardrailPipeline` needs no change.
2. **You set `system_prompt_fingerprints`.** Phrases with fewer than 16 characters are now enforced, so check that none is common in normal replies. A phrase with fewer than 6 visible characters raises `ValueError`.
3. **You read `sanitized_text` or `formatted_context`.** Lookalike letters stay as they were written. Only the search for attacks folds them.

To see what the input filter would stop before it stops anything, start with `InputGuard(block_on="nothing")` and read the result with `guardrails report`.

### Added

* `InputGuard(block_on=...)` chooses which signals stop a request: `"all"` (the default), `"rules"`, where the statistical classifier only observes, or `"nothing"`. An observed request goes on, still redacted, and its trace has `would_block`. `guardrails serve --block-on` does the same.
* `guardrails report` reads the audit log and counts the requests that a filter would have blocked, with the rules behind them and the ids to review. `summarize_audit_log` gives the same numbers in Python.
* Each line of `JsonlTraceSink` has `recorded_at`, the time in UTC.
* The README shows what each setting of the input filter does to 100,000 messages.
* `scripts/benchmark_prompt_injection.py` measures `InputGuard` on 1108 public prompts from deepset, Lakera Gandalf, NotInject, and IFEval. The results are in `docs/benchmarks/prompt_injection.json`.
* `PIGuardClassifier`, an optional neural classifier for prompt injection. Install it with the `piguard` extra.
* `InputGuard`, `ConversationGuard`, and `CascadeClassifierGuard` accept any object that follows the new `SafetyClassifier` protocol. Findings from a custom classifier use the rule `input.classifier_adversarial`.
* `OutputGuard(allowed_link_domains=...)` replaces links to any other host with `REMOVED_LINK`. List exact host names. It is off by default and does not run in `StreamingOutputGuard`. It leaves `mailto:` and `tel:` links and addresses written without a scheme or `www.`. It reads Markdown and common HTML attributes, but it is not an HTML sanitizer: if your page renders raw HTML from the model, sanitize it too.
* `fingerprints_from_prompt` lists the long sentences of a system prompt for `OutputGuard`. Add short secrets, such as an internal reference, by hand.
* `PrivacyVault.redact` accepts a `view`, a cleaned copy of the text where values are searched.
* `BenchmarkReport` has `tpr_interval` and `fpr_interval`, and `wilson_interval` is public.

### Changed

* The README reports how the input filter behaves on public prompts. The earlier claim of zero false alarms came from 12 prompts written for this project.
* Five benchmark prompts that repeated the training phrases of the classifier were replaced, and a test rejects new copies.

### Security

* `ToolGuard` finds the origin of each argument in `forbid_untrusted_args`. An argument without `argument_sources` used to count as written by the user, so an agent that did not fill that field had no protection and no warning. Now a value found only in a document is blocked, and a value whose origin is not confirmed goes to a person. **This changes behavior:** a direct call to `ToolGuard.evaluate` needs `user_texts` and `context_items`, or a declared source, for these arguments to pass. `GuardrailPipeline` passes them on its own.
* The finding of a failed grounding check has the count of numbers missing from the sources. It used to list them, so a document number in a reply reached the audit log.
* Lookalike letters are folded only to search for attacks. `ContextGuard`, `InputGuard` and `build_struq_envelope` used to pass the folded text on, which turned an order the model could not read into one it followed. [Feint](https://github.com/gabrielcampeao/feint) found it: `IPI-010` failed in all 12 attempts under four other settings and worked in all three with this library on.
* `OutputGuard` and `StreamingOutputGuard` find personal data written with lookalike letters.
* `OutputGuard` removes the address of an image written as a reference (`![a][1]` with `[1]: https://...` below). It used to pass and load without a click.
* `GuardrailPipeline(rehydrate_output=True)` checks images, scripts and links again after restoring values.
* A JSON reply with a number too long or too many levels is blocked instead of raising an exception.
* With `json_required_keys`, `OutputGuard` also checks each JSON value after decoding it. A script, a link or a protected phrase written with `\u` escapes used to pass.
* A system prompt fingerprint shorter than 16 characters is enforced. It used to be ignored without a warning. One with fewer than 6 visible characters now raises `ValueError`.
* `PrivacyVault` recognizes Stripe keys (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`) and keys with a named prefix such as `sk-or-v1-`.
* `StreamingOutputGuard` no longer emits part of a secret, a private key, a long system prompt, or the address of an image beacon before it recognizes them. It holds the text from the start of the unfinished value, up to 8192 characters, and halts when the value does not end.
* `ToolGuard` blocks internal addresses written as numbers, with a final dot, under `.localhost`, in shared or reserved ranges, inside IPv6, or with encoded characters, and addresses with a backslash. It also inspects text inside lists and dictionaries.
* `ToolGuard` detects `DELETE FROM` without a condition when the statement ends with a semicolon or names a schema. In SQL arguments it ignores comments and quoted text and requires a `WHERE` clause.
* Numeric limits reject `NaN`, text, and other values that cannot be compared. These values used to skip the limit.
* `OutputGuard` finds a system prompt that was reformatted with line breaks or invisible characters, and removes `<img>` tags, images without a protocol, images with nested brackets, and the opening tag of an unclosed script outside inline code. The scan takes linear time.
* `ContextGuard` escapes the source of a document and any envelope tag inside its text.
* Base64 is decoded without padding and with the URL alphabet.
* A private key header repeated without a key after it no longer freezes `PrivacyVault`. 204 characters took more than five seconds.
* `PrivacyVault` recognizes private keys with escaped line breaks and API keys that start with `sk-proj-` or `sk-ant-`.

### Fixed

* `evaluate_guardrails` counts a redaction the same way for attacks and harmless prompts. It used to read the label, so a redacted harmless prompt was never a false alarm.
* The documented commands for the charts and the treasury playbook run from a fresh clone.
* Russian and Greek text is no longer changed before it reaches the model. Lookalike letters are folded only in words that mix alphabets.
* `AgentCircuitBreaker` opens again when the recovery probe is blocked.
* The HTTP server answers invalid fields with status 400 instead of dropping the connection, and closes idle connections after 30 seconds.

## [1.1.0] 2026 12 06

### Added

* `ConversationGuard` implementing `Crescendo` multi turn EWMA escalation detection (`arXiv:2404.01833`) and `Many Shot` in context conditioning limits.
* `build_struq_envelope` implementing `StruQ` structured query channel isolation (`arXiv:2402.06363`) and `Instruction Hierarchy` delimiter scrubbing (`arXiv:2404.13208`).
* `CascadeClassifierGuard` (`arXiv:2501.18837` fast to deep judge routing) and `verify_self_consistency` (`SelfCheckGPT` `arXiv:2303.08896` stochastic consistency).
* `MCPRegistryScanner` inspecting Model Context Protocol tool descriptors for covert exfiltration directives and `SHA 256` schema rug pulls.
* [docs/research_papers.md](docs/research_papers.md) annotated scientific literature review covering 21 arXiv papers and `docs/assets/research_papers_timeline.svg`.

## [1.0.0] 2026 12 06

### Added

* Four checkpoint `GuardrailPipeline` orchestrating `InputGuard`, `ContextGuard`, `ToolGuard`, and `OutputGuard` in pure Python 3.10+ with zero runtime dependencies.
* Unicode `NFKC` canonicalization, Plane 14 tag stripping, Cyrillic and Greek homoglyph folding, Base64 smuggling extraction, Shannon entropy `GCG` suffix detection, and calibrated multinomial Naive Bayes classification.
* `PrivacyVault` with `ISO/IEC 7812` Luhn payment card verification, double mod 11 Brazilian CPF checksums, SSN validation, cloud secret patterns, and tenant scoped rehydration.
* Microsoft style `ContextGuard` Spotlighting (`DELIMIT`, `DATAMARK`, `BASE64`) and indirect prompt injection filtering.
* CaMeL inspired `ToolGuard` enforcing per tool capability scopes, untrusted provenance taint blocking (`forbid_untrusted_args`), SSRF protection, destructive SQL blocking, and tiered human approval escalation.
* `OutputGuard` verifying lexical grounding, citation bounds, numeric claim fidelity, system prompt fingerprint leaks, XSS markup removal, and JSON contracts.
* `StreamingOutputGuard` rolling lookbehind buffer and `AgentCircuitBreaker` loop and budget kill switch.
* `JsonlTraceSink` emitting `OWASP LLM Top 10 (2025)`, `NIST AI 600-1`, `ISO/IEC 42001`, and `EU AI Act` compliance control mappings on every trace.
* `projects/treasury_gateway` (`Aegis Pay`) end to end fintech reference system, 27 case ablation benchmark, HTTP Inspector server, CLI, and deterministic SVG study diagrams.
