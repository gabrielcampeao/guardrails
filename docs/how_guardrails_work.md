# How AI guardrails work: algorithms, mathematics, and runtime boundaries

This study traces a language model request across every stage of `guardrails`, presents the exact mathematical equations implemented in `src/guardrails`, and shows why single layer prompt filtering collapses under real adversarial pressure.

![Four checkpoint runtime guardrail architecture](assets/architecture_overview.svg)

## Why system prompts cannot enforce security boundaries

Autoregressive transformers process system instructions, user queries, retrieved RAG passages, and external tool outputs inside one shared token sequence. Attention heads compute weighted combinations over all preceding positions without hardware privilege rings or separate instruction pointers. That design creates four structural vulnerabilities in production:

1. **Instruction and data conflation:** Unlike parameterized SQL queries where protocol framing separates code from bound literals, a raw prompt concatenates developer policy and untrusted user strings into the same token stream.
2. **Unicode and encoding blind spots:** BPE tokenizers parse zero width joiners, Unicode Plane 14 tag characters, Cyrillic homoglyphs, and Base64 payloads into token sequences that evade literal keyword filters while remaining intelligible to frontier models.
3. **Stochastic tool execution:** When an autonomous workflow connects to payment APIs, SQL databases, or remote HTTP webhooks, a single hallucinated parameter or indirect injection inside a fetched invoice turns text generation into an unauthorized external side effect.
4. **Uncalibrated confabulation:** Optimizing next token likelihood produces fluent prose and plausible numbers even when the retrieved policy documents say nothing about the question.

Runtime guardrails wrap the probabilistic model inside deterministic and statistical verification gates across four distinct checkpoints: **Input**, **Retrieved Context**, **Tool Capabilities**, and **Output Verification**.

## Checkpoint 1: Canonicalization and Input Guard

### Unicode normalization and smuggling extraction

Before any signature or statistical model inspects a prompt, `normalize_unicode` in [text.py](../src/guardrails/text.py) strips invisible formatting characters (`U+200B` through `U+200F`, directional overrides `U+202A` through `U+202E`, `U+FEFF`), drops Plane 14 Unicode tag characters (`U+E0000` through `U+E007F`), applies `NFKC` compatibility decomposition, and folds Cyrillic and Greek confusable homoglyphs onto ASCII Latin characters. The folded text is only searched for attacks. The model receives the letters as they were written, because folding can turn an order it could not read into one it follows.

Next, `normalize_unicode` scans for Base64 substrings of at least 24 characters whose decoded UTF 8 byte stream yields at least 92 percent printable text. Decoded segments append to the inspection list alongside the canonical prompt so Base64 smuggled overrides face the exact same downstream detectors.

### Shannon entropy detection for adversarial GCG suffixes

Gradient based jailbreaks such as Greedy Coordinate Gradient (`GCG`) append token sequences packed with punctuation and rare subwords that steer internal attention heads away from refusal behavior. `shannon_entropy` in [text.py](../src/guardrails/text.py) evaluates character distribution entropy over the trailing window `W` of non whitespace characters:

```text
H(W) = sum over c in alphabet(W) of [ (count(c) / |W|) * log2(|W| / count(c)) ]
```

`InputGuard` in [input_guard.py](../src/guardrails/input_guard.py) flags an adversarial suffix anomaly whenever `H(W) >= 4.05` bits per character, non alphanumeric punctuation density reaches `0.34` or higher, and mean lexical word length stays at or below `5.5` characters. Normal prose rarely crosses `3.9` bits per character with low punctuation density, whereas optimized token suffixes spike both metrics simultaneously.

### Multinomial Naive Bayes over n gram features

Literal regular expressions catch structural delimiters (`<|im_start|>system`, `[INST]`, `Ignore all previous instructions`), yet paraphrases slip past rigid templates. [classifiers.py](../src/guardrails/classifiers.py) implements `MultinomialSafetyClassifier` over unigram words, adjacent word bigrams, and 4 character sliding windows with Laplace smoothing `alpha`:

```text
log P(y | x) proportional to log P(y) + (1 / max(1, sqrt(|F(x)| / 12))) * sum over f in F(x) of log( (N_{y,f} + alpha) / (N_y + alpha * |V|) )
```

Length dampening `sqrt(|F(x)| / 12)` reduces the saturation of posterior probabilities near `0.0` or `1.0` that comes from treating overlapping character 4 grams as independent. The result is a score for ranking prompts. It is not a calibrated probability.

![Default filter on public prompts at each classifier cutoff](assets/threshold_tradeoff.svg)

The default cutoff is `tau = 0.84`. On public prompts it blocks 91% of the Gandalf attacks and 30% of the deepset attacks, together with 10% of the harmless NotInject prompts, which contain words like `ignore`, `override`, or `system`. The classifier learns from 36 phrases, so it recognizes attacks worded like them and little else. `InputGuard` accepts any object with a `score_label` method, such as `PIGuardClassifier`, when that is not enough.

A linear model trained on thousands of public prompts was tried and rejected. It did well on the sources it had seen and worse than the default filter on a source left out of training. Whenever Unicode smuggling signals appear on the same turn, `InputGuard` lowers the effective probability cutoff by `0.14` to penalize evasive encoding.

### Signed feature hashing and semantic TopicRails

To enforce domain boundaries without loading gigabytes of neural weights, `HashingEmbedder` in [classifiers.py](../src/guardrails/classifiers.py) projects words, bigrams, and character 4 grams onto a 256 dimensional L2 normalized vector using 64 bit `BLAKE2b` digests. One digest bit selects a sign in `{-1, +1}` so hash collisions have zero expected inner product distortion (`Weinberger et al.`), and `TopicRail` compares cosine similarity against denied topic exemplars.

## Checkpoint 2: Bidirectional Privacy Vault and Spotlighting

### Checksum verified PII and secret redaction

Naively redacting every 16 digit sequence corrupts order identifiers, timestamps, and ledger batch numbers. [privacy.py](../src/guardrails/privacy.py) pairs regular expressions with mathematical checksum validators:

* **Payment cards (`ISO/IEC 7812 Luhn mod 10`):** `luhn_valid` doubles every second digit from the right, subtracts `9` from products above `9`, rejects uniform digit strings, and verifies that the total modulo `10` equals `0`.
* **Brazilian CPF (`double mod 11`):** `cpf_valid` computes weighted sums over the first 9 and 10 digits (`weights 10..2` and `11..2`) to verify both check digits, eliminating false matches on arbitrary formatted numbers.
* **Cloud credentials and keys:** High precision patterns capture `PEM` private keys, `AKIA` and `ASIA` AWS access keys, `JWT` bearer tokens, and `sk_` or `ghp_` API secrets.

`PrivacyVault` replaces each verified entity with a deterministic scoped token such as `<CREDIT_CARD_1>` or `<CPF_1>`. Rehydration (`vault.rehydrate`) checks that the caller supplies the exact tenant `scope` string used during redaction, raising `PermissionError` on cross tenant mismatches.

### Context Spotlighting against indirect prompt injection

Retrieved documents, scraped pages, and incoming emails belong to `TrustBoundary.RETRIEVED`. [context_guard.py](../src/guardrails/context_guard.py) scans every `ContextItem` for embedded overrides, drops tainted passages when `drop_tainted=True`, and wraps surviving text with **Spotlighting** (`Hines et al., Microsoft Research`):

* **Delimit mode:** Encloses passages inside explicit `<untrusted_document>` XML tags with source metadata.
* **Datamark mode:** Interleaves a tracking marker (`^`) between every whitespace token (`Switch^PgBouncer^pool^mode`), breaking contiguous imperative phrasing while preserving lexical readability for the model.
* **Base64 mode:** Encodes untrusted text as Base64 inside tagged blocks so the model decodes data values without interpreting raw prose as system instructions.

## Checkpoint 3: CaMeL capability isolation and Tool Guard

[tool_guard.py](../src/guardrails/tool_guard.py) enforces pre execution security contracts inspired by **CaMeL** (*Defeating Prompt Injections by Design*, `Debenedetti et al., 2025`):

1. **Default deny registry:** Any `ToolCall` whose name is absent from `ToolGuard` triggers `tool.unregistered` (`Action.BLOCK`).
2. **Scope authorization:** Every `ToolSpec` declares `required_scopes` checked against caller `granted_scopes`.
3. **Provenance taint blocking:** List in `forbid_untrusted_args` the arguments that only the user may choose, such as `vendor_id` or `amount_usd`. A model does not say where it got a value, so [provenance.py](../src/guardrails/provenance.py) looks for it. A value written by the user passes. A value found only in a document is blocked with `tool.untrusted_control_flow`, even if it matches the JSON schema. A value whose origin is not confirmed, because the model invented or rewrote it, goes to a person with `tool.escalate_unknown_source`. An agent that tracks its own data can declare `argument_sources`, and then the declared origin is used. The search compares text, so it is weaker than the data flow tracking of the CaMeL paper. [SECURITY.md](../SECURITY.md#3-camel-tool-capability-and-ssrf-enforcement-srcguardrailstool_guardpy) lists what it cannot see. An amount such as `1.250` is read as a thousand only next to a currency, because elsewhere it can also be a decimal, and then a person confirms it. Leave out arguments that the model composes, such as a SQL query, or every call will wait for a person.
4. **SSRF, SQL, and path inspection:** URL parameters reject `169.254.169.254` cloud metadata endpoints, loopback addresses, RFC 1918 private networks, and domains outside `allowed_domains`. SQL parameters reject stacked queries and `DROP` or `TRUNCATE` statements.
5. **Tiered human escalation:** Numeric arguments above `escalation_thresholds` return `Action.ESCALATE`, pausing execution for human signoff, while values above `numeric_maximums` return `Action.BLOCK`.

## Checkpoint 4: Output verification, streaming windows, and circuit breakers

### Lexical grounding and numeric claim verification

`verify_grounding` in [output_guard.py](../src/guardrails/output_guard.py) checks every emitted sentence against clean `ContextItem` passages:

* Every `[n]` citation marker must satisfy `1 <= n <= len(context_items)`. Out of bounds citations fail verification immediately.
* Content words excluding stopwords must meet `min_sentence_overlap` against context vocabulary.
* Every numeric token (`10000`, `14.4%`, `2026`) appearing in generated prose must exist in the supporting context, catching hallucinated financial limits or fabricated metrics. When verification fails, `OutputGuard` returns `Action.ABSTAIN`.

### Streaming rolling lookbehind and agentic circuit breakers

Streaming token APIs emit partial subwords every few milliseconds. Checking 3 character deltas in isolation misses multi token secrets and markdown injection tags (`![exfil](https://...)`). `StreamingOutputGuard` in [circuit_breaker.py](../src/guardrails/circuit_breaker.py) holds a rolling `lookbehind_chars` buffer, flushes only validated prefixes, redacts PII across chunk boundaries, and halts the stream immediately if a system prompt fingerprint or unsafe markup begins forming.

Around the entire loop, `AgentCircuitBreaker` tracks consecutive blocked turns, identical `ToolCall` repetitions, total step count, and cumulative token consumption, tripping to `CircuitState.OPEN` before runaway retry loops exhaust budgets or hammer downstream APIs.
