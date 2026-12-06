# Changelog

Notable changes to `guardrails` follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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
