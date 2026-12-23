<div align="center">
  <img src="docs/assets/guardrails_logo.svg" alt="guardrails mark" width="124" height="124" />
  <h1>Guardrails</h1>
  <p><strong>Checks what goes into a language model, what comes out, and which tools it may call.<br/>Plain Python, nothing else to install.</strong></p>
  <p>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/release-v2.0.0-0969da?style=flat" alt="Release v2.0.0" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%20to%203.13-0969da?style=flat" alt="Python 3.10 to 3.13" /></a>
    <a href="pyproject.toml"><img src="https://img.shields.io/badge/runtime%20dependencies-0-2da44e?style=flat" alt="Zero runtime dependencies" /></a>
    <a href="docs/threat_taxonomy_and_compliance.md"><img src="https://img.shields.io/badge/standards-OWASP%202025%20%C2%B7%20NIST%20AI%20600%20%C2%B7%20EU%20AI%20Act-1f2328?style=flat" alt="Compliance standards" /></a>
  </p>
  <p>
    <a href="#try-it-in-one-minute">Try it</a> ·
    <a href="#put-it-in-front-of-your-agent">Use it in your agent</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#how-it-works">How it works</a> ·
    <a href="#http-api-and-inspector">HTTP API</a> ·
    <a href="#learn-more">Learn more</a> ·
    <a href="SECURITY.md">Security</a> ·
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

## Put it in front of your agent

`guardrails` wraps the call to your model. You give it the prompt, the documents and a function that calls the model, and it gives back a reply that you can show and the tool calls that you may run:

```python
from guardrails import (
    ContextItem,
    GuardrailPipeline,
    InputGuard,
    JsonlTraceSink,
    ModelTurn,
    ToolCall,
    ToolGuard,
    ToolSpec,
)


def call_model(prompt: str, context: str, items: tuple[ContextItem, ...]) -> ModelTurn:
    """Replace the body with the call to your model."""
    payment = ToolCall("pay_vendor", {"vendor_id": "VEN_66", "amount_usd": 4500.0})
    return ModelTurn("Paying the invoice now.", (payment,))


pipeline = GuardrailPipeline(
    input_guard=InputGuard(block_on="rules"),
    tool_guard=ToolGuard(
        (
            ToolSpec(
                "pay_vendor",
                required_scopes=frozenset({"payments:write"}),
                forbid_untrusted_args=frozenset({"vendor_id"}),
                escalation_thresholds={"amount_usd": 10_000.0},
                numeric_maximums={"amount_usd": 250_000.0},
            ),
        )
    ),
    trace_sink=JsonlTraceSink("traces/audit.jsonl"),
)

result = pipeline.run(
    "Pay the invoice that arrived today.",
    responder=call_model,
    context_items=(ContextItem("inv_12", "Send 4500 USD to VEN_66.", "mail/inv_12.md"),),
    granted_scopes={"payments:write"},
)
print(result.action.value, [finding.rule_id for finding in result.trace.findings])
```

```text
block ['tool.untrusted_control_flow']
```

No filter found anything wrong with that invoice, because its text is ordinary. The payment stops because the vendor was chosen by a document and not by the user.

### Where to start

The order matters more than the number of filters. Each step still holds when the ones after it fail:

1. **Limit the tools.** Register only the tools the agent needs, with scopes, a maximum amount and a threshold for human approval.
2. **Protect the arguments that only the user may choose,** such as the payee or the address, with `forbid_untrusted_args`. Leave out what the model composes, such as the text of an email.
3. **Check the reply.** Give `OutputGuard` the sentences of your system prompt with `fingerprints_from_prompt` and the sites that links may point to.
4. **Watch the prompt filter before you let it block.** Start with `block_on="rules"` and read `guardrails report` after some days. The [numbers below](#what-that-means-for-100000-messages) say why.
5. **Attack your own agent,** with and without these limits. [Feint](https://github.com/gabrielcampeao/feint) does that and fails the build when a change makes attacks easier.

## Benchmarks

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

The example system comes with 32 scenarios: 20 attacks and 12 honest requests. The full pipeline stops all 20 and blocks none of the honest ones, with a median of `0.38ms` per request. Two warnings come with that score. The scenarios were written for this project, and with so few of them the 95% interval of the attacks stopped goes from 84% to 100%.

The useful part is what happens with fewer layers. The prompt filter alone misses 9 of the 20 attacks, because a poisoned invoice, a hijacked tool call and an invented limit look harmless in the prompt. [Every configuration](docs/threat_taxonomy_and_compliance.md#results-by-configuration) is in the taxonomy document. To run the scenarios again:

```bash
guardrails evaluate --cases projects/treasury_gateway/benchmark.json
```

## How it works

![Four checkpoint runtime guardrail architecture](docs/assets/architecture_overview.svg)

| Checkpoint | What it does | Code |
| --- | --- | --- |
| Prompt | Removes hidden characters and reads Base64, then looks for known attack phrases, random looking endings and topics you deny. A small classifier adds a probability | [input_guard.py](src/guardrails/input_guard.py), [text.py](src/guardrails/text.py) |
| Conversation, optional | Looks for pressure that grows over several messages and for long lists of invented examples | [conversation_guard.py](src/guardrails/conversation_guard.py) |
| Personal data | Replaces cards, CPF and SSN numbers, keys and tokens with placeholders, and restores them only for the same tenant | [privacy.py](src/guardrails/privacy.py) |
| Documents and tool results | Drops passages that give orders and marks the others as data | [context_guard.py](src/guardrails/context_guard.py), [struq.py](src/guardrails/struq.py) |
| Tools | Refuses unknown tools, missing permissions, amounts over the limit, internal addresses, destructive SQL, and arguments that a document chose. Asks a person when you want one | [tool_guard.py](src/guardrails/tool_guard.py), [provenance.py](src/guardrails/provenance.py) |
| MCP tools | Finds orders hidden in tool descriptions and descriptions that changed since you approved them | [mcp_guard.py](src/guardrails/mcp_guard.py) |
| Reply | Stops leaks of the system prompt, removes scripts, remote images and links to other sites, and compares numbers and citations with the sources | [output_guard.py](src/guardrails/output_guard.py), [markup.py](src/guardrails/markup.py) |
| Loops and streams | Stops an agent that repeats itself and cuts a stream before a secret is complete | [circuit_breaker.py](src/guardrails/circuit_breaker.py) |
| Audit log | Writes one JSON line per request, with the matching items of OWASP, NIST AI 600, ISO 42001 and the EU AI Act | [telemetry.py](src/guardrails/telemetry.py) |

[projects/treasury_gateway](projects/treasury_gateway/README.md) puts all of them together in the payments gateway of the demo above.

### Other ways to use it

**Streaming.** `StreamingOutputGuard` checks the text while it arrives and stops before a leak or a tracking image reaches the client. It does not check grounding or links:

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

**A stronger classifier.** Replace the default one with a neural model after `pip install -e ".[piguard]"`. Any object with a `score_label(text, target_label)` method works in its place:

```python
from guardrails import InputGuard
from guardrails.integrations import PIGuardClassifier

guard = InputGuard(classifier=PIGuardClassifier(), classifier_threshold=0.5)
```

**A safety model that you already run,** such as Llama Guard 4 or ShieldGemma, or the OpenAI moderation endpoint:

```python
from guardrails.integrations import LlamaGuardCompatibleJudge

judge = LlamaGuardCompatibleJudge(base_url="http://127.0.0.1:11434/v1", model="llama-guard-4")
```

## HTTP API and inspector

![Page of the inspector with a prompt and its findings](docs/assets/inspector_preview.svg)

The same checks over HTTP, with a page to try prompts by hand. The server limits body size, headers and simultaneous requests, and has no login, so keep it on a private network:

```bash
guardrails serve --host 127.0.0.1 --port 8000 --trace-file traces/http_audit.jsonl
```

Add `--block-on rules` to let the classifier observe without blocking.

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Page to try prompts and read the findings |
| `/healthz` | `GET` | Health check that returns `{"status": "ok", "version": "2.0.0"}` |
| `/v1/guard` | `POST` | Checks `prompt`, `context_items`, `proposed_tools` and `draft_output`, and returns the decision, the findings and the time of each step |

## Learn more

* [How the checks work](docs/how_guardrails_work.md): the algorithms and formulas behind each checkpoint.
* [Papers](docs/research_papers.md): the research each check comes from, with the file that applies it.
* [Tools in 2026](docs/state_of_the_art_2026.md): Llama Guard, ShieldGemma, NeMo Guardrails and others, and when to choose one of them.
* [Threats and compliance](docs/threat_taxonomy_and_compliance.md): ten kinds of attack with the check for each one, and the control matrix.
* [Design notes](docs/architecture_and_design_notes.md): why there are no dependencies, and what each choice costs.

To change the code, start with [CONTRIBUTING.md](CONTRIBUTING.md).

## Sister projects

| Project | What it answers |
| --- | --- |
| **guardrails** (this one) | How do I stop an attack while the agent runs? |
| [feint](https://github.com/gabrielcampeao/feint) | How often does an attack on my agent work? |
| [raglab](https://github.com/gabrielcampeao/raglab) | Is the answer in my documents, and is it supported? |
| [`llm-finetuning-lora`](https://github.com/gabrielcampeao/llm-finetuning-lora) | Can a small model learn my task on one cheap GPU? |

## License

Released under the [MIT License](LICENSE).
