# Engineering architecture and design notes

These notes record the architectural constraints and tradeoffs behind `guardrails` so modifications can be evaluated against explicit engineering invariants.

## Core architectural invariants

* **Zero runtime dependencies:** Implementing Unicode canonicalization, Shannon entropy gating, Laplace smoothed multinomial Naive Bayes, signed `BLAKE2b` feature hashing, `ISO/IEC 7812` Luhn and `CPF mod 11` checksums, Microsoft `Spotlighting`, `CaMeL` provenance capability checks, lexical grounding verification, rolling lookbehind stream filtering, and SVG chart rendering in pure Python 3.10+ keeps every line auditable and installable in airgapped security perimeters.
* **Four independent enforcement boundaries:** Relying solely on input filtering fails against indirect prompt injection inside retrieved RAG documents, hallucinated numbers during decoding, and confused deputy tool calls. Separating `InputGuard`, `ContextGuard`, `ToolGuard`, and `OutputGuard` ensures each checkpoint assumes upstream layers can be bypassed.
* **Deterministic capability provenance over prompt persuasion:** Telling a model `never wire funds to untrusted recipients` inside a system prompt is probabilistic advice. Marking tool parameters in `forbid_untrusted_args` and checking `TrustBoundary` provenance in `ToolGuard` enforces privilege separation deterministically outside the neural network.
* **Self documenting code without inline clutter:** Modules and public classes, functions, and methods carry concise docstrings for editor inspection. Private helpers carry no docstrings, and source files contain zero inline comments, relying on small pure functions, frozen dataclasses, and `mypy --strict` type signatures.

## Summary of subsystem decisions

| Subsystem | Design choice | Engineering rationale |
| --- | --- | --- |
| Language baseline | Python `3.10+` standard library | Modern structural types, `zip(strict=True)`, `ThreadingHTTPServer`, zero supply chain wheel churn |
| Input canonicalization | `NFKC` + Plane 14 tag strip + homoglyph map + Base64 decode | Neutralizes token level smuggling before regex or statistical scoring runs |
| Statistical classifier | Word, bigram, and char 4 gram Naive Bayes with length dampening | Sub millisecond CPU inference (`< 0.4ms` p50) catching some paraphrased overrides missed by regexes |
| Neural classifier | Optional PIGuard behind the `SafetyClassifier` protocol | Catches more varied attacks for users who accept 80 ms per prompt and more false alarms. Weights load into standard DeBERTa classes, so the model repository cannot run code |
| PII vaulting | `PrivacyVault` with Luhn, CPF mod 11, SSN, and cloud key validators | Prevents false redactions on benign order numbers while isolating rehydration by tenant `scope` |
| Untrusted RAG framing | `ContextGuard` with `DELIMIT`, `DATAMARK`, and `BASE64` Spotlighting | Marks data boundaries explicitly so retrieved passages cannot masquerade as system instructions |
| Agentic tool security | `ToolGuard` capability specs + `TrustBoundary` taint tracking | Stops indirect prompt injection, SSRF (`169.254.169.254`), destructive SQL, and unapproved high value transfers |
| Streaming safety | `StreamingOutputGuard` rolling `lookbehind_chars` window | Catches secrets and XSS beacons split across adjacent token deltas without buffering full responses |
| Visual documentation | Pure Python deterministic `scripts/generate_charts.py` | Keeps architecture diagrams and ablation charts synchronized with live benchmark JSON |
