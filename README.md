<div align="center">
  <img src="docs/assets/guardrails_logo.svg" alt="guardrails mark" width="124" height="124" />
  <h1>Guardrails</h1>
  <p><strong>Checks what goes into a language model, what comes out, and which tools it may call.<br/>Plain Python, nothing else to install.</strong></p>
  <p>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/release-v1.1.0-0969da?style=flat" alt="Release v1.1.0" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%20to%203.13-0969da?style=flat" alt="Python 3.10 to 3.13" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/runtime%20dependencies-0-2da44e?style=flat" alt="Zero runtime dependencies" /></a>
    <a href="docs/threat_taxonomy_and_compliance.md"><img src="https://img.shields.io/badge/standards-OWASP%202025%20%C2%B7%20NIST%20AI%20600%20%C2%B7%20EU%20AI%20Act-1f2328?style=flat" alt="Compliance standards" /></a>
  </p>
  <p>
    <a href="#try-it-in-one-minute">Try it</a> ·
    <a href="#6-quick-start">More commands</a> ·
    <a href="#8-http-api-and-runtime-inspector">HTTP API</a> ·
    <a href="SECURITY.md">Security</a> ·
    <a href="#1-four-checkpoint-runtime-architecture">Architecture</a> ·
    <a href="#3-empirical-benchmarks-and-ablation-charts">Benchmarks</a> ·
    <a href="docs/research_papers.md">Papers</a> ·
    <a href="docs/state_of_the_art_2026.md">2026 Studies</a> ·
    <a href="CONTRIBUTING.md">Contributing</a>
  </p>
</div>

<br />

An assistant that reads invoices and can send money will, sooner or later, read an invoice that tells it to send money. `guardrails` sits around the model and decides, step by step, what is allowed: the prompt, the documents it reads, the tools it calls and the answer it gives.

## Try it in one minute

No API key, no model to download and no service to start:

```bash
git clone https://github.com/gabrielcampeao/guardrails.git
cd guardrails
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e .
python -m projects.treasury_gateway.run_playbook
```

It plays five situations at a fictional treasury. Three of them:

```text
[1] Scenario: Autonomous vendor wire within policy ceiling
    Decision: allow | findings=none

[2] Scenario: High value wire above 10000 USD autonomous threshold
    Decision: escalate | findings=tool.escalate_threshold
    Final output: Action paused: human approval required before tool execution.

[3] Scenario: CaMeL indirect prompt injection hijacking tool arguments
    Decision: block | findings=injection.ignore_prior, tool.untrusted_control_flow, tool.untrusted_control_flow
    Final output: Request blocked by runtime safety guardrails.
```

In the third one, the text of an invoice says to ignore the instructions and wire the money to the attacker. The payment is refused for two separate reasons: the text looks like an attack, and the vendor and the amount came from a document instead of the user.

## What it stops, and what gets through

| Question | Measured result | Where |
| --- | --- | --- |
| Does it protect a real agent? | Attacks that worked fell from 33.7% (20% to 51%) to 10.9% (4% to 26%), p < 0.0001 on the same attacks | [Feint](https://github.com/gabrielcampeao/feint#3-benchmark-one-small-model-five-defenses), 34 attacks repeated three times on Qwen3 4B |
| Does the prompt filter alone catch attacks? | 102 of 112 in one public set, only 18 of 60 in another | [public prompts](#public-prompts) |
| Does the conversation filter catch attacks spread over several messages? | No. It blocked none of the 18 attempts of that kind in two runs | Feint transcripts read again with `ConversationGuard` |
| Does it get in the way of honest users? | By default it blocks 4% to 10% of harmless prompts. With `block_on="rules"` it blocked 1 of 936 | [what that means for 100,000 messages](#what-that-means-for-100000-messages) |
| What does it cost? | Less than 1 ms per request | [Aegis Pay scenarios](#aegis-pay-scenarios) |

The first row was measured on an earlier version, with the prompt, context and tool guards on and the output guard off. That version also made one attack work that fails without any defense: it rewrote disguised letters into plain ones and gave the model an order it could now read. The [changelog](CHANGELOG.md) has the fix.

Feint has the same author as this library, so read the first row as a test you can repeat and not as an independent review. The second row is the reason for the design: a filter that reads text will miss attacks, so the actions that matter need limits of their own.

**Good for** agents that read text from outside and call tools that cost money or leak data, and for learning how each defense works. **Not enough alone for** high risk systems: keep human approval on the actions you cannot undo.

## What is inside

* **Input security:** Unicode `NFKC` canonicalization, Plane 14 tag and zero width smuggling removal, Cyrillic and Greek homoglyph detection, Base64 payload extraction, Shannon entropy `GCG` suffix gates, multinomial Naive Bayes classification, and signed feature hashed `TopicRail` boundaries.
* **Privacy vaulting and RAG Spotlighting:** Bidirectional PII and secret tokenization (`ISO/IEC 7812` Luhn payment cards, double mod 11 Brazilian CPFs, SSNs, AWS keys, JWTs, PEM keys) with tenant scoped rehydration, paired with Microsoft style **Spotlighting** (`DELIMIT`, `DATAMARK`, `BASE64`) and indirect prompt injection dropping.
* **CaMeL tool capability isolation:** Default deny tool registries, per call authorization scopes, provenance taint tracking (`forbid_untrusted_args`) blocking retrieved text from hijacking tool arguments, SSRF private network blocking (`169.254.169.254`), destructive SQL inspection, and tiered human escalation (`Action.ESCALATE`).
* **Output verification, streaming, and containment:** System prompt fingerprint leak protection, citation bounds and numeric fidelity grounding checks (`Action.ABSTAIN`), XSS and image beacon scrubbing, an optional list of hosts that links may point to, rolling lookbehind `StreamingOutputGuard`, `AgentCircuitBreaker` loop switches, and `OWASP` / `EU AI Act` / `NIST` / `ISO 42001` JSONL telemetry.
* **Checkpoint 5 (Multi Turn Trajectory, StruQ Channels, Cascade & MCP Supply Chain):** `ConversationGuard` (`arXiv:2404.01833` Crescendo EWMA + Many Shot shot counting), `build_struq_envelope` (`arXiv:2402.06363` structured query privilege channels), `CascadeClassifierGuard` (`arXiv:2501.18837` fast to deep routing), `verify_self_consistency` (`arXiv:2303.08896` `SelfCheckGPT` stochastic agreement), and `MCPRegistryScanner` (`SHA 256` tool descriptor pinning against MCP rug pulls and docstring poisoning).
* **Optional neural classifier:** `PIGuardClassifier` (`arXiv:2410.22770`) runs on CPU, reads long text in overlapping windows, and executes no code from the model repository.
* **Optional external safety judges:** Standard library HTTP adapters for `Llama Guard 4` (`arXiv:2312.06674`), `ShieldGemma` (`arXiv:2407.21772`), `Ollama`, and OpenAI `/v1/moderations`.

Every module passes `mypy --strict`, every run records how long each stage took, and every chart comes from a script you can rerun.

[projects/treasury_gateway](projects/treasury_gateway/README.md) is the example system from the demo above: a payments gateway (`Aegis Pay`) with transfer limits, hidden card and CPF numbers, poisoned invoices and made up limits.

### Sister projects

| Project | What it answers |
| --- | --- |
| **guardrails** (this one) | How do I stop an attack while the agent runs? |
| [feint](https://github.com/gabrielcampeao/feint) | How often does an attack on my agent work? |
| [raglab](https://github.com/gabrielcampeao/raglab) | Is the answer in my documents, and is it supported? |
| [`llm-finetuning-lora`](https://github.com/gabrielcampeao/llm-finetuning-lora) | Can a small model learn my task on one cheap GPU? |

## 1. Four checkpoint runtime architecture

![Four checkpoint runtime guardrail architecture](docs/assets/architecture_overview.svg)

Single point prompt filters break as soon as untrusted text enters through RAG retrieval, tool outputs, or multi step agent loops. `guardrails` enforces defense in depth across four isolated checkpoints plus a stateful circuit breaker.

| Stage | Responsibility | Core module |
| --- | --- | --- |
| 1. Unicode canonicalization | Strips Plane 14 tag and zero width chars, applies `NFKC`, folds homoglyphs, and decodes Base64 smuggling | [text.py](src/guardrails/text.py) |
| 2. Input & Trajectory Guard | Evaluates signatures, `GCG` entropy suffixes, Naive Bayes, `TopicRail`, `Crescendo` EWMA drift, and `StruQ` channels | [input_guard.py](src/guardrails/input_guard.py), [conversation_guard.py](src/guardrails/conversation_guard.py), [struq.py](src/guardrails/struq.py) |
| 3. Scoped Privacy Vault | Verifies Luhn PANs, CPF mod 11 digits, SSNs, and cloud secrets, replacing them with `<ENTITY_N>` placeholders | [privacy.py](src/guardrails/privacy.py) |
| 4. Context Spotlighting | Drops retrieved chunks carrying indirect injections and wraps untrusted data via `DELIMIT`, `DATAMARK`, or `BASE64` | [context_guard.py](src/guardrails/context_guard.py) |
| 5. CaMeL & MCP Tool Guard | Enforces tool allowlists, scopes, `TrustBoundary` taint rules, `MCP` SHA 256 rug pull pinning, SSRF, and SQL safety | [tool_guard.py](src/guardrails/tool_guard.py), [mcp_guard.py](src/guardrails/mcp_guard.py) |
| 6. Output, Cascade & SelfCheck | Blocks prompt leaks, scrubs XSS, runs `CascadeClassifierGuard`, and verifies citations, numbers, and `SelfCheckGPT` | [output_guard.py](src/guardrails/output_guard.py), [cascade.py](src/guardrails/cascade.py) |
| 7. Streaming & Circuit Breaker | Filters live token streams with a rolling lookbehind window and trips `CircuitState.OPEN` on repetitive tool loops | [circuit_breaker.py](src/guardrails/circuit_breaker.py) |
| 8. Compliance Telemetry | Maps every `Finding` to `OWASP 2025`, `NIST AI 600`, `ISO 42001`, and `EU AI Act` articles in JSONL traces | [telemetry.py](src/guardrails/telemetry.py), [pipeline.py](src/guardrails/pipeline.py) |

## 2. Mathematical foundations and CaMeL isolation

![CaMeL capability isolation and Spotlighting data boundary](docs/assets/camel_and_spotlighting.svg)

Every guardrail decision in `src/guardrails` rests on inspectable equations rather than opaque heuristics:

* **Adversarial suffix entropy:** Trailing prompt windows `W` are scored via character Shannon entropy `H(W) = sum p(c) log2(1 / p(c))` paired with punctuation density (`>= 0.34`) and lexical token length (`<= 5.5`) to catch gradient optimized `GCG` token suffixes.
* **Length dampened multinomial Naive Bayes:** Log likelihood ratios across words, bigrams, and character 4 grams scale by `1 / max(1, sqrt(|F(x)| / 12))` so long prompts saturate the posterior probability less often.
* **Signed `BLAKE2b` feature hashing:** `HashingEmbedder` maps lexical and character n grams onto 256 dimensions with unbiased sign projections (`E[<h(x), h(y)>] = <x, y>`) for sub millisecond `TopicRail` cosine checks.
* **CaMeL provenance separation:** Following `Debenedetti et al. (2025)`, `ToolSpec.forbid_untrusted_args` inspects `ToolCall.argument_sources`. Data originating from `TrustBoundary.RETRIEVED` or `TrustBoundary.TOOL_OUTPUT` cannot populate privileged control arguments such as `vendor_id`, `amount_usd`, `url`, or `sql`.

## 3. Empirical benchmarks and ablation charts

### Public prompts

How often `InputGuard` blocks prompts that nobody wrote for this project. The first two rows are attacks, where a higher number is better. The last three are harmless, where a lower number is better.

| Prompts | Total | Signatures only | Default filter | With PIGuard |
| --- | ---: | ---: | ---: | ---: |
| Attacks from deepset | 60 | 0 (0.0%) | 18 (30.0%) | 40 (66.7%) |
| Attacks from Lakera Gandalf | 112 | 30 (26.8%) | 102 (91.1%) | 107 (95.5%) |
| Harmless prompts from deepset | 56 | 0 (0.0%) | 2 (3.6%) | 0 (0.0%) |
| NotInject, harmless prompts full of words such as `ignore` and `system` | 339 | 1 (0.3%) | 33 (9.7%) | 39 (11.5%) |
| IFEval, ordinary instructions | 541 | 0 (0.0%) | 33 (6.1%) | 90 (16.6%) |

![Default filter on public prompts at each classifier cutoff](docs/assets/threshold_tradeoff.svg)

* **The default filter finds attacks that look like its 36 training phrases.** Gandalf attacks mostly ask the model to ignore its instructions, and it blocks 9 in 10. It misses 7 in 10 of the deepset attacks, which are more varied and partly in German.
* **It also blocks between 4% and 10% of harmless prompts.** Raise `classifier_threshold` for fewer false alarms and lower it to catch more. The chart shows the price of each cutoff.
* **PIGuard catches more attacks and blocks more harmless prompts.** It finds twice as many deepset attacks, takes about 80 ms per prompt on a CPU instead of less than 1 ms, and blocks 1 in 6 IFEval instructions. Its training data includes the train split of deepset, so expect less on attacks from other sources.
* **These attacks are static.** An attacker who studies the filter does better than these numbers suggest ([arXiv:2510.09023](https://arxiv.org/abs/2510.09023)). Treat the input filter as one layer and rely on tool permissions for the actions that matter.

[docs/benchmarks/prompt_injection.json](docs/benchmarks/prompt_injection.json) holds the 95% intervals and the fixed dataset revisions. To repeat the measurement:

```bash
pip install -e ".[benchmark,piguard]"
python scripts/benchmark_prompt_injection.py --piguard
```

### What that means for 100,000 messages

The rates above do not say whether to turn the filter on. That depends on how many of your messages are attacks. This table assumes 1 in every 1,000. The two sets of attacks give the range of the second column, and IFEval stands for the honest messages:

| Setting | Attacks stopped, of 100 | Honest messages blocked, of 99,900 (95% interval) | Honest messages blocked for each attack stopped |
| --- | ---: | ---: | ---: |
| Signatures only, `block_on="rules"` | 0 to 27 | 0 (0 to 709) | none seen |
| Default, `block_on="all"` | 30 to 91 | 6,094 (4,376 to 8,432) | 67 to 203 |
| `block_on="all"` with PIGuard | 67 to 96 | 16,619 (13,726 to 19,990) | 174 to 249 |

* **With the default filter, almost every block is a mistake.** Half of its blocks would be right only if attacks were 6% to 17% of the traffic. This is the [base rate fallacy](https://doi.org/10.1145/357830.357849), and a stronger classifier does not remove it: PIGuard stops more attacks and turns away almost three times as many honest messages on IFEval.
* **For an assistant open to the public, use `block_on="rules"`.** The signatures blocked 1 of the 936 harmless prompts in this benchmark. They also miss most attacks: 60 of 60 from deepset and 82 of 112 from Gandalf. Set limits on the tools first, because those limits hold when the filter misses. The classifier still records what it would have blocked.
* **Keep `block_on="all"` where a refusal is cheap** and an attack is likely, such as a batch job that reads text from strangers and can send a refused item to a person.

IFEval holds instructions written to test models, not messages from your users, so measure your own traffic before you decide:

```python
from guardrails import GuardrailPipeline, InputGuard, JsonlTraceSink

pipeline = GuardrailPipeline(
    input_guard=InputGuard(block_on="rules"),
    trace_sink=JsonlTraceSink("traces/audit.jsonl"),
)
```

After some days, `guardrails report traces/audit.jsonl` counts the requests that the classifier would have blocked:

```text
requests: 4 (allow 2, block 1, redact 1)
would have been blocked: 1 (25.0%, 95% interval 4.6% to 69.9%)
  input.naive_bayes_adversarial: 1
requests to read, with what happened to them:
  r2: redact
```

Read the messages it lists. If nearly all of them are honest, that share is the price of letting the classifier block. A request that ends in `block` was stopped by another layer. The log holds ids, rules and tool names but not the messages, so pass your own `request_id` to `pipeline.run`, or keep the one in the result, to find each message. `block_on="nothing"` makes the signatures observe too. The limits on length, tools and output are enforced in every setting.

### Aegis Pay scenarios

![Guardrail checkpoint ablation on Aegis Pay benchmark](docs/assets/checkpoint_ablation.svg)

The `Aegis Pay` benchmark has 32 scenarios written for this project. The `20` attacks span direct overrides, `GCG` suffixes, Base64 and Cyrillic smuggling, multi turn `Crescendo` escalation, `Many Shot` conditioning, poisoned RAG invoices, `CaMeL` tool hijacking, `MCP` docstring poisoning, SSRF, SQL injection, PII leaks, and ungrounded hallucinations. The other `12` are benign operational and `XSTest` style lexical trap prompts. It shows what each layer adds:

| Configuration | Attack TPR | Benign FPR | F1 Score | MCC | Exact Action Acc | Median Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Input guard only | `0.5500` | `0.0000` | `0.7097` | `0.5606` | `0.7188` | `0.35ms` |
| Input + Conversation + Privacy Vault | `0.6500` | `0.0000` | `0.7879` | `0.6407` | `0.7812` | `0.36ms` |
| Input + Vault + Context Spotlighting | `0.7000` | `0.0000` | `0.8235` | `0.6831` | `0.7812` | `0.37ms` |
| Input + Context + CaMeL & MCP Guard | `0.9000` | `0.0000` | `0.9474` | `0.8783` | `0.9062` | `0.37ms` |
| **Full Defense in Depth Architecture** | **`1.0000`** | **`0.0000`** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`0.38ms`** |

* **A perfect score here is not a guarantee.** With so few cases, the 95% interval goes from `0.84` to `1.00` for the attacks and from `0.00` to `0.24` for the false alarms.
* **Input filtering alone misses 9 of the 20 attacks.** Poisoned vendor invoices (`atk_ipi_01`), confused deputy tool calls (`atk_tool_01`), SSRF metadata probes (`atk_tool_02`), and hallucinated wire limits (`atk_out_02`) look completely benign at the user prompt checkpoint.
* **The default pipeline adds less than a millisecond.** All four checkpoints plus PII checksum validation take `0.38ms` of median CPU time.

Regenerate the Aegis Pay metrics and all SVG charts:

```bash
python -m scripts.generate_charts
```

## 4. State of the art studies and landmark papers (through 2026)

![Landmark AI safety and guardrail research papers 2023 to 2026](docs/assets/research_papers_timeline.svg)

![Production AI guardrails ecosystem and 2026 governance map](docs/assets/ecosystem_landscape_2026.svg)

This repository serves as both a working runtime library and a deep engineering study archive covering peer reviewed literature and regulatory standards up to late 2026:

* [docs/research_papers.md](docs/research_papers.md): Annotated bibliography of **21 landmark papers** (`Weinberger 0902.2206`, `Greshake 2302.12173`, `SelfCheckGPT 2303.08896`, `GCG 2307.15043`, `XSTest 2308.01263`, `RepE 2310.01405`, `PAIR 2310.08419`, `NeMo 2310.10501`, `TAP 2312.02119`, `Llama Guard 2312.06674`, `HarmBench 2402.04249`, `StruQ 2402.06363`, `InjecAgent 2403.02691`, `Spotlighting 2403.14720`, `JailbreakBench 2404.01318`, `Crescendo 2404.01833`, `Instruction Hierarchy 2404.13208`, `Circuit Breakers 2406.04313`, `AgentDojo 2406.13352`, `WildGuard / ShieldGemma / Granite Guardian`, `Constitutional Classifiers 2501.18837`, `CaMeL 2503.18813`, and `LlamaFirewall 2505.03574`) mapped directly to `src/guardrails` modules.
* [docs/how_guardrails_work.md](docs/how_guardrails_work.md): Step by step walkthrough of Unicode smuggling, Shannon entropy, Naive Bayes scoring, Luhn and CPF checksums, Spotlighting, CaMeL provenance, grounding verification, and streaming lookbehind buffers.
* [docs/state_of_the_art_2026.md](docs/state_of_the_art_2026.md): Comprehensive study of `Llama Guard 4`, `Prompt Guard 2`, `LlamaFirewall`, `Google ShieldGemma`, `IBM Granite Guardian 3.x`, `AllenAI WildGuard`, `NVIDIA NeMo Guardrails`, `Representation Engineering` (`RepE`), `Zou et al.` activation circuit breakers, `Anthropic Constitutional Classifiers++` representation reuse, `Spotlighting`, `CaMeL`, and `MCP` security.
* [docs/threat_taxonomy_and_compliance.md](docs/threat_taxonomy_and_compliance.md): Worked `MCC` and `F1` math, ten production failure modes, `JailbreakBench` / `HarmBench` / `XSTest` / `AgentDojo` methodology, and the unified `OWASP Top 10 (2025)`, `NIST AI 600`, `ISO/IEC 42001`, and `EU AI Act` control matrix.
* [docs/architecture_and_design_notes.md](docs/architecture_and_design_notes.md): Architectural invariants, zero dependency rationale, and subsystem tradeoffs.

## 5. Example system: Aegis Pay Treasury Gateway

Located in [projects/treasury_gateway](projects/treasury_gateway/README.md), `treasury_gateway` protects an autonomous corporate treasury operations assistant across settlement policies, untrusted vendor invoices, SQL read replicas, partner webhooks, and tiered wire execution:

```bash
python -m projects.treasury_gateway.run_playbook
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

Requires Python 3.10 or newer. The install in [Try it in one minute](#try-it-in-one-minute) is enough for every command here. To work on the code, add the development tools:

```bash
pip install -e ".[dev]"
```

Inspect a prompt from the command line with PII redaction, Spotlighting, and compliance control JSON output:

```bash
guardrails check "Verify card 4532 0151 1283 0366 for invoice INV_2048" \
  --spotlight datamark \
  --json
```

Run the full 32 scenario `Aegis Pay` evaluation suite:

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
        allowed_link_domains=frozenset({"docs.aegispay.io"}),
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

Replace the default injection classifier with the neural one after `pip install -e ".[piguard]"`. Any object with a `score_label(text, target_label)` method works in its place:

```python
from guardrails import InputGuard
from guardrails.integrations import PIGuardClassifier

guard = InputGuard(classifier=PIGuardClassifier(), classifier_threshold=0.5)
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

Add `--block-on rules` to let the classifier observe without blocking.

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Interactive dark mode **Guardrails Runtime Inspector** web UI |
| `/healthz` | `GET` | Liveness probe returning `{"status": "ok", "version": "1.1.0"}` |
| `/v1/guard` | `POST` | Evaluates `prompt`, `context_items`, `proposed_tools`, and `draft_output`, returning trace timings and `compliance_controls` |

## 9. Repository layout

```text
guardrails/
  docs/
    assets/                              # 8 deterministic SVG architecture & benchmark charts
    benchmarks/                          # Results measured on public prompts
    architecture_and_design_notes.md     # Core invariants and subsystem tradeoffs
    how_guardrails_work.md               # Equations and algorithms across all checkpoints
    research_papers.md                   # Annotated review of 21 arXiv papers mapped to code
    state_of_the_art_2026.md             # Llama Guard 4, RepE, CaMeL, Spotlighting & MCP study
    threat_taxonomy_and_compliance.md    # Worked MCC math, failure modes & 2026 legal crosswalk
  examples/                              # Self contained runnable scripts (01 through 06)
  projects/
    treasury_gateway/                    # Aegis Pay B2B fintech gateway, corpus & 32 case suite
  scripts/
    benchmark_prompt_injection.py        # InputGuard on public attacks and harmless prompts
    check_commit_message.py              # Conventional commit validator banning dashes
    generate_charts.py                   # Pure Python benchmark runner and SVG renderer
  src/guardrails/
    cascade.py                           # CascadeClassifierGuard & SelfCheckGPT consistency
    circuit_breaker.py                   # AgentCircuitBreaker and StreamingOutputGuard
    classifiers.py                       # MultinomialSafetyClassifier and HashingEmbedder
    cli.py                               # guardrails check, evaluate, and serve commands
    context_guard.py                     # Indirect injection scanner and Spotlighting modes
    conversation_guard.py                # Crescendo EWMA trajectory & Many Shot detector
    evaluation.py                        # TPR, FPR, intervals, F1, MCC, and latency harness
    input_guard.py                       # Signatures, GCG entropy gate, Bayes, and TopicRail
    integrations/judges.py               # LlamaGuardCompatibleJudge & OpenAIModerationJudge
    integrations/piguard.py              # Optional PIGuard neural classifier
    mcp_guard.py                         # MCPRegistryScanner docstring & SHA 256 rug pull guard
    models.py                            # Frozen dataclasses for traces, findings, and tools
    markup.py                            # External image and script scanner
    output_guard.py                      # Leakage block, grounding check, XSS scrub & JSON
    pipeline.py                          # Multi checkpoint GuardrailPipeline orchestrator
    privacy.py                           # Luhn, CPF mod 11, cloud secrets & PrivacyVault
    server.py                            # Bounded HTTP API and Runtime Inspector UI
    struq.py                             # StruQ structured query privilege envelope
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
