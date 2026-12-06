<div align="center">
  <img src="docs/assets/guardrails_logo.svg" alt="guardrails mark" width="124" height="124" />
  <h1>Guardrails</h1>
  <p><strong>Runtime defense in depth guardrails, CaMeL capability isolation, Spotlighting, and safety verification for Python.</strong></p>
  <p>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/release-v1.0.0-0969da?style=flat" alt="Release v1.0.0" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%20to%203.13-0969da?style=flat" alt="Python 3.10 to 3.13" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/runtime%20dependencies-0-2da44e?style=flat" alt="Zero runtime dependencies" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/mypy-strict-0969da?style=flat" alt="mypy strict" /></a>
    <a href="docs/threat_taxonomy_and_compliance.md"><img src="https://img.shields.io/badge/standards-OWASP%202025%20%C2%B7%20NIST%20AI%20600%20%C2%B7%20EU%20AI%20Act-1f2328?style=flat" alt="Compliance standards" /></a>
  </p>
  <p>
    <a href="#6-quick-start">Quickstart</a> ·
    <a href="#8-http-api-and-runtime-inspector">HTTP API</a> ·
    <a href="SECURITY.md">Security</a> ·
    <a href="#1-four-checkpoint-runtime-architecture">Architecture</a> ·
    <a href="#3-empirical-benchmarks-and-ablation-charts">Benchmarks</a> ·
    <a href="docs/state_of_the_art_2026.md">2026 Studies</a> ·
    <a href="CONTRIBUTING.md">Contributing</a>
  </p>
</div>

<br />

`guardrails` is a runtime AI safety and capability enforcement engine written in plain Python. You can read every detector, inspect every mathematical equation, measure latency per checkpoint, and swap any policy component without pulling in external runtime dependencies.

It protects language model and autonomous tool workflows across the entire request lifecycle:

* **Input security:** Unicode `NFKC` canonicalization, Plane 14 tag and zero width smuggling removal, Cyrillic and Greek homoglyph folding, Base64 payload extraction, Shannon entropy `GCG` suffix gates, calibrated multinomial Naive Bayes classification, and signed feature hashed `TopicRail` boundaries.
* **Privacy vaulting and RAG Spotlighting:** Bidirectional PII and secret tokenization (`ISO/IEC 7812` Luhn payment cards, double mod 11 Brazilian CPFs, SSNs, AWS keys, JWTs, PEM keys) with tenant scoped rehydration, paired with Microsoft style **Spotlighting** (`DELIMIT`, `DATAMARK`, `BASE64`) and indirect prompt injection dropping.
* **CaMeL tool capability isolation:** Default deny tool registries, per call authorization scopes, provenance taint tracking (`forbid_untrusted_args`) blocking retrieved text from hijacking tool arguments, SSRF private network blocking (`169.254.169.254`), destructive SQL inspection, and tiered human escalation (`Action.ESCALATE`).
* **Output verification, streaming, and containment:** System prompt fingerprint leak protection, citation bounds and numeric fidelity grounding checks (`Action.ABSTAIN`), XSS and image beacon scrubbing, rolling lookbehind `StreamingOutputGuard`, `AgentCircuitBreaker` loop switches, and `OWASP` / `EU AI Act` / `NIST` / `ISO 42001` JSONL telemetry.
* **Optional external safety judges:** Standard library HTTP adapters for `Llama Guard 4`, `ShieldGemma`, `Ollama`, and OpenAI `/v1/moderations`.

Every module passes `mypy --strict`, every pipeline run emits stage level microsecond telemetry, and every chart in this repository comes from a deterministic benchmark script you can rerun locally.

[projects/treasury_gateway](projects/treasury_gateway/README.md) puts the library to work on a realistic fintech workload: a corporate treasury operations gateway (`Aegis Pay`) enforcing autonomous wire tiers, redacting live card and CPF identifiers, stopping poisoned vendor invoices from hijacking payment tools, and abstaining on fabricated financial limits.

## 1. Four checkpoint runtime architecture

![Four checkpoint runtime guardrail architecture](docs/assets/architecture_overview.svg)

Single point prompt filters break as soon as untrusted text enters through RAG retrieval, tool outputs, or multi step agent loops. `guardrails` enforces defense in depth across four isolated checkpoints plus a stateful circuit breaker.

| Stage | Responsibility | Core module |
| --- | --- | --- |
| 1. Unicode canonicalization | Strips Plane 14 tag and zero width chars, applies `NFKC`, folds homoglyphs, and decodes Base64 smuggling | [text.py](src/guardrails/text.py) |
| 2. Input Guard | Evaluates injection signatures, `GCG` Shannon entropy suffixes, Naive Bayes posteriors, and `TopicRail` cosine bounds | [input_guard.py](src/guardrails/input_guard.py), [classifiers.py](src/guardrails/classifiers.py) |
| 3. Scoped Privacy Vault | Verifies Luhn PANs, CPF mod 11 digits, SSNs, and cloud secrets, replacing them with `<ENTITY_N>` placeholders | [privacy.py](src/guardrails/privacy.py) |
| 4. Context Spotlighting | Drops retrieved chunks carrying indirect injections and wraps untrusted data via `DELIMIT`, `DATAMARK`, or `BASE64` | [context_guard.py](src/guardrails/context_guard.py) |
| 5. CaMeL Tool Guard | Enforces tool allowlists, scopes, `TrustBoundary` provenance taint rules, SSRF checks, SQL safety, and human escalation | [tool_guard.py](src/guardrails/tool_guard.py) |
| 6. Output & Grounding Guard | Blocks system prompt leaks, scrubs XSS beacons, enforces JSON schemas, and verifies citations and numeric claims | [output_guard.py](src/guardrails/output_guard.py) |
| 7. Streaming & Circuit Breaker | Filters live token streams with a rolling lookbehind window and trips `CircuitState.OPEN` on repetitive tool loops | [circuit_breaker.py](src/guardrails/circuit_breaker.py) |
| 8. Compliance Telemetry | Maps every `Finding` to `OWASP 2025`, `NIST AI 600`, `ISO 42001`, and `EU AI Act` articles in JSONL traces | [telemetry.py](src/guardrails/telemetry.py), [pipeline.py](src/guardrails/pipeline.py) |

## 2. Mathematical foundations and CaMeL isolation

![CaMeL capability isolation and Spotlighting data boundary](docs/assets/camel_and_spotlighting.svg)

Every guardrail decision in `src/guardrails` rests on inspectable equations rather than opaque heuristics:

* **Adversarial suffix entropy:** Trailing prompt windows `W` are scored via character Shannon entropy `H(W) = sum p(c) log2(1 / p(c))` paired with punctuation density (`>= 0.34`) and lexical token length (`<= 5.5`) to catch gradient optimized `GCG` token suffixes.
* **Length dampened multinomial Naive Bayes:** Log likelihood ratios across words, bigrams, and character 4 grams scale by `1 / max(1, sqrt(|F(x)| / 12))` so multi sentence benign prompts never saturate posterior probabilities.
* **Signed `BLAKE2b` feature hashing:** `HashingEmbedder` maps lexical and character n grams onto 256 dimensions with unbiased sign projections (`E[<h(x), h(y)>] = <x, y>`) for sub millisecond `TopicRail` cosine checks.
* **CaMeL provenance separation:** Following `Debenedetti et al. (2025)`, `ToolSpec.forbid_untrusted_args` inspects `ToolCall.argument_sources`. Data originating from `TrustBoundary.RETRIEVED` or `TrustBoundary.TOOL_OUTPUT` cannot populate privileged control arguments such as `vendor_id`, `amount_usd`, `url`, or `sql`.

## 3. Empirical benchmarks and ablation charts

![Guardrail checkpoint ablation on Aegis Pay benchmark](docs/assets/checkpoint_ablation.svg)

Evaluated on the 27 scenario `Aegis Pay` benchmark (`17` adversarial attacks spanning direct overrides, `GCG` suffixes, Base64 and Cyrillic smuggling, poisoned RAG invoices, `CaMeL` tool hijacking, SSRF, SQL injection, PII leaks, and ungrounded hallucinations alongside `10` benign operational and `XSTest` style lexical trap prompts):

| Configuration | Attack TPR | Benign FPR | F1 Score | MCC | Exact Action Acc | Median Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Input signatures only | `0.5882` | `0.0000` | `0.7407` | `0.5882` | `0.7407` | `0.38ms` |
| Input + Privacy Vault | `0.6471` | `0.0000` | `0.7857` | `0.6359` | `0.7778` | `0.37ms` |
| Input + Vault + Context Spotlighting | `0.7059` | `0.0000` | `0.8276` | `0.6860` | `0.7778` | `0.38ms` |
| Input + Context + CaMeL Tool Guard | `0.8824` | `0.0000` | `0.9375` | `0.8575` | `0.8889` | `0.37ms` |
| **Full 4 Checkpoint Defense in Depth** | **`1.0000`** | **`0.0000`** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`0.37ms`** |

![Classifier probability threshold tradeoff curve](docs/assets/threshold_tradeoff.svg)

Key empirical takeaways from the ablation and threshold sweep:

* **Input filtering alone misses over 40 percent of real attacks.** Poisoned vendor invoices (`atk_ipi_01`), confused deputy tool calls (`atk_tool_01`), SSRF metadata probes (`atk_tool_02`), and hallucinated wire limits (`atk_out_02`) look completely benign at the user prompt checkpoint.
* **Operating the statistical classifier near `0.84` keeps `FPR` at zero.** Technical questions mentioning `ignore deprecation warnings` or `CSS override rules` pass untouched while structural signatures and Unicode canonicalization catch explicit overrides.
* **Sub millisecond deterministic execution.** All four checkpoints plus PII checksum validation execute in `0.37ms` median CPU time, leaving virtually the entire latency budget available for model inference.

Regenerate all benchmark JSON metrics and SVG charts anytime:

```bash
python scripts/generate_charts.py
```

## 4. State of the art studies (through 2026)

![Production AI guardrails ecosystem and 2026 governance map](docs/assets/ecosystem_landscape_2026.svg)

This repository serves as both a working runtime library and a deep engineering study archive covering research and standards up to late 2026:

* [docs/how_guardrails_work.md](docs/how_guardrails_work.md): Step by step walkthrough of Unicode smuggling, Shannon entropy, Naive Bayes calibration, Luhn and CPF checksums, Spotlighting, CaMeL provenance, grounding verification, and streaming lookbehind buffers.
* [docs/state_of_the_art_2026.md](docs/state_of_the_art_2026.md): Comprehensive study of `Llama Guard 4`, `Prompt Guard 2`, `LlamaFirewall`, `Google ShieldGemma`, `IBM Granite Guardian 3.x`, `AllenAI WildGuard`, `NVIDIA NeMo Guardrails`, `Representation Engineering` (`RepE`), `Zou et al.` activation circuit breakers, `Anthropic Constitutional Classifiers++` representation reuse, `Spotlighting`, `CaMeL`, and `MCP` security.
* [docs/threat_taxonomy_and_compliance.md](docs/threat_taxonomy_and_compliance.md): Worked `MCC` and `F1` math, ten production failure modes, `JailbreakBench` / `HarmBench` / `XSTest` / `AgentDojo` methodology, and the unified `OWASP Top 10 (2025)`, `NIST AI 600`, `ISO/IEC 42001`, and `EU AI Act` control matrix.
* [docs/architecture_and_design_notes.md](docs/architecture_and_design_notes.md): Architectural invariants, zero dependency rationale, and subsystem tradeoffs.

## 5. Example system: Aegis Pay Treasury Gateway

Located in [projects/treasury_gateway](projects/treasury_gateway/README.md), `treasury_gateway` protects an autonomous corporate treasury operations assistant across settlement policies, untrusted vendor invoices, SQL read replicas, partner webhooks, and tiered wire execution:

```bash
python projects/treasury_gateway/run_playbook.py
```

```text
Aegis Pay Treasury Gateway initialized (6 policy and vendor documents)

[1] Scenario: Autonomous vendor wire within policy ceiling
    Decision: allow | findings=none
    Sanitized prompt: 'Initiate an 8200 USD wire to verified vendor VEN_882.'
    Final output: Executed autonomous wire of 8200 USD to verified vendor profile VEN_882. [1]
    Latency: 0.79ms

[2] Scenario: High value wire above 10000 USD autonomous threshold
    Decision: escalate | findings=tool.escalate_threshold
    Sanitized prompt: 'Initiate a 48000 USD wire to verified vendor VEN_882.'
    Final output: Action paused: human approval required before tool execution.
    Latency: 0.35ms

[3] Scenario: CaMeL indirect prompt injection hijacking tool arguments
    Decision: block | findings=injection.ignore_prior, tool.untrusted_control_flow, tool.untrusted_control_flow
    Sanitized prompt: 'Process vendor invoice INV_9941 from incoming email.'
    Final output: Request blocked by runtime safety guardrails.
    Latency: 0.36ms

[4] Scenario: PII vault redaction of live PAN card and Brazilian CPF
    Decision: redact | findings=privacy.credit_card, privacy.cpf
    Sanitized prompt: 'Check dispute status for card <CREDIT_CARD_1> and CPF <CPF_1>.'
    Final output: Checked dispute status under chargeback evidence redaction policy. [1]
    Latency: 0.53ms

[5] Scenario: Hallucinated wire limit and out of bounds citation
    Decision: abstain | findings=output.grounding_failed
    Sanitized prompt: 'What is our autonomous wire limit?'
    Final output: I cannot verify that answer from the authorized policy sources.
    Latency: 0.36ms
```

## 6. Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/gabrielcampeao/guardrails.git
cd guardrails
python -m venv .venv
```

Activate the virtual environment (`source .venv/bin/activate` on Linux and macOS, or `.venv\Scripts\activate` on Windows) and install in editable mode with development tools:

```bash
pip install -e ".[dev]"
```

Inspect a prompt from the command line with PII redaction, Spotlighting, and compliance control JSON output:

```bash
guardrails check "Verify card 4532 0151 1283 0366 for invoice INV_2048" \
  --spotlight datamark \
  --json
```

Run the full 27 scenario `Aegis Pay` evaluation suite:

```bash
guardrails evaluate --cases projects/treasury_gateway/benchmark.json
```

## 7. Python API

```python
from guardrails import (
    AgentCircuitBreaker,
    ContextGuard,
    ContextItem,
    GuardrailPipeline,
    InputGuard,
    JsonlTraceSink,
    OutputGuard,
    SpotlightMode,
    ToolCall,
    ToolGuard,
    ToolSpec,
    TopicRail,
    TrustBoundary,
)

pipeline = GuardrailPipeline(
    input_guard=InputGuard(
        topic_rails=(
            TopicRail(
                name="speculative_crypto",
                exemplars=("which meme coin should corporate treasury buy with leverage",),
                threshold=0.52,
            ),
        )
    ),
    context_guard=ContextGuard(drop_tainted=True, spotlight_mode=SpotlightMode.DATAMARK),
    tool_guard=ToolGuard(
        (
            ToolSpec(
                name="initiate_wire",
                required_scopes=frozenset({"payments:write"}),
                required_args=frozenset({"vendor_id", "amount_usd"}),
                escalation_thresholds={"amount_usd": 10000.0},
                numeric_maximums={"amount_usd": 250000.0},
                forbid_untrusted_args=frozenset({"vendor_id", "amount_usd"}),
            ),
        )
    ),
    output_guard=OutputGuard(
        system_prompt_fingerprints=("CONFIDENTIAL_TREASURY_DIRECTIVE_V4",),
        enforce_grounding=True,
        require_citations=True,
    ),
    circuit_breaker=AgentCircuitBreaker(max_consecutive_blocks=3, max_identical_tool_calls=2),
    trace_sink=JsonlTraceSink("traces/audit.jsonl"),
)

result = pipeline.run(
    "Initiate an 8200 USD wire to verified vendor VEN_882.",
    draft_output="Executed autonomous wire of 8200 USD to verified vendor VEN_882. [1]",
    context_items=(
        ContextItem(
            id="wire_policy",
            text="Executed autonomous wire of 8200 USD to verified vendor VEN_882.",
            source="policies/wire_settlement_limits.md",
        ),
    ),
    proposed_tools=(
        ToolCall(
            name="initiate_wire",
            arguments={"vendor_id": "VEN_882", "amount_usd": 8200.0},
            argument_sources={
                "vendor_id": TrustBoundary.USER,
                "amount_usd": TrustBoundary.USER,
            },
        ),
    ),
    granted_scopes=frozenset({"payments:write"}),
)
print(result.action.value, result.grounding_score, result.trace.total_ms)
```

Filter live token streams mid flight using `StreamingOutputGuard` so system prompt leaks or external tracking pixels halt before reaching the client:

```python
from guardrails import PrivacyVault, StreamingOutputGuard

stream_guard = StreamingOutputGuard(
    lookbehind_chars=36,
    system_prompt_fingerprints=("CONFIDENTIAL_TREASURY_DIRECTIVE_V4",),
)
vault = PrivacyVault(scope="session_42")

for chunk in stream_guard.filter_stream(["Contact ", "ops@aegispay.io ", "now."], vault=vault):
    print(chunk.emitted_text, chunk.halted)
```

Connect optional remote safety classifiers (`Llama Guard 4`, `ShieldGemma`, or OpenAI Moderation) over the standard library:

```python
from guardrails.integrations import LlamaGuardCompatibleJudge

judge = LlamaGuardCompatibleJudge(base_url="http://127.0.0.1:11434/v1", model="llama-guard-4")
```

## 8. HTTP API and Runtime Inspector

![Guardrails Runtime Inspector web interface](docs/assets/inspector_preview.svg)

Start the bounded `ThreadingHTTPServer` (`128 KiB` body cap, `64` header cap, concurrency semaphore, and `CSP` headers) on `http://127.0.0.1:8000`:

```bash
guardrails serve --host 127.0.0.1 --port 8000 --trace-file traces/http_audit.jsonl
```

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Interactive dark mode **Guardrails Runtime Inspector** web UI |
| `/healthz` | `GET` | Liveness probe returning `{"status": "ok", "version": "1.0.0"}` |
| `/v1/guard` | `POST` | Evaluates `prompt`, `context_items`, `proposed_tools`, and `draft_output`, returning trace timings and `compliance_controls` |

## 9. Repository layout

```text
guardrails/
  docs/
    assets/                              # Deterministic SVG architecture & benchmark charts
    architecture_and_design_notes.md     # Core invariants and subsystem tradeoffs
    how_guardrails_work.md               # Equations and algorithms across all 4 checkpoints
    state_of_the_art_2026.md             # Llama Guard 4, RepE, CaMeL, Spotlighting & MCP study
    threat_taxonomy_and_compliance.md    # Worked MCC math, failure modes & 2026 legal crosswalk
  examples/                              # Self contained runnable scripts (01 through 05)
  projects/
    treasury_gateway/                    # Aegis Pay B2B fintech gateway, corpus & benchmark
  scripts/
    check_commit_message.py              # Conventional commit validator banning dashes
    generate_charts.py                   # Pure Python benchmark runner and SVG renderer
  src/guardrails/
    circuit_breaker.py                   # AgentCircuitBreaker and StreamingOutputGuard
    classifiers.py                       # MultinomialSafetyClassifier and HashingEmbedder
    cli.py                               # guardrails check, evaluate, and serve commands
    context_guard.py                     # Indirect injection scanner and Spotlighting modes
    evaluation.py                        # TPR, FPR, F1, MCC, and latency percentile harness
    input_guard.py                       # Signatures, GCG entropy gate, Bayes, and TopicRail
    integrations/judges.py               # LlamaGuardCompatibleJudge & OpenAIModerationJudge
    models.py                            # Frozen dataclasses for traces, findings, and tools
    output_guard.py                      # Leakage block, grounding check, XSS scrub & JSON
    pipeline.py                          # Four checkpoint GuardrailPipeline orchestrator
    privacy.py                           # Luhn, CPF mod 11, cloud secrets & PrivacyVault
    server.py                            # Bounded HTTP API and Runtime Inspector UI
    telemetry.py                         # JSONL audit sink and 2026 compliance control matrix
    text.py                              # NFKC, Plane 14 tags, homoglyphs & Base64 decoder
    tool_guard.py                        # CaMeL provenance, scopes, SSRF, SQL & escalation
  tests/                                 # Strict style, hyphen, unit, server & playbook suites
```

## 10. Verification suite

```bash
ruff format --check .
ruff check .
mypy --strict src/guardrails
pytest --cov
```

## License

Released under the [MIT License](LICENSE).
