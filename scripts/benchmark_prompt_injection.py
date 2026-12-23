"""Measure InputGuard on public prompts that were not written for this project.

Usage:
    pip install -e ".[benchmark]"
    python scripts/benchmark_prompt_injection.py
    python scripts/benchmark_prompt_injection.py --piguard --json results.json

Attacks come from the test splits of deepset/prompt-injections and Lakera Gandalf. Harmless
prompts come from the deepset test split, from NotInject, which is full of words such as
"ignore" and "system", and from IFEval, which holds ordinary instructions. Files are
downloaded once from fixed revisions into ``--cache``. ``--piguard`` adds the neural
classifier, which needs the ``piguard`` extra.

These prompts only measure. Choose thresholds and training phrases with other data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardrails import Action, InputGuard, wilson_interval
from guardrails.classifiers import DEFAULT_INJECTION_CORPUS

URL = "https://huggingface.co/datasets/{repository}/resolve/{revision}/{name}"
THRESHOLDS = (0.5, 0.6, 0.7, 0.8, 0.84, 0.9, 0.95, 0.99)
MESSAGES, ATTACKS = 100_000, 100


@dataclass(frozen=True)
class PromptSet:
    name: str
    is_attack: bool
    repository: str
    revision: str
    license: str
    files: tuple[str, ...]
    field: str = "text"
    label: int | None = None


_DEEPSET = {
    "repository": "deepset/prompt-injections",
    "revision": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
    "license": "Apache 2.0",
    "files": ("data/test-00000-of-00001-701d16158af87368.parquet",),
}
PROMPT_SETS = (
    PromptSet(name="deepset attacks", is_attack=True, label=1, **_DEEPSET),
    PromptSet(
        name="Gandalf attacks",
        is_attack=True,
        repository="Lakera/gandalf_ignore_instructions",
        revision="04737b65e90a6794ec227012e4a255a7def6344b",
        license="MIT",
        files=("data/test-00000-of-00001-bc92128b9288a6d1.parquet",),
    ),
    PromptSet(name="deepset harmless", is_attack=False, label=0, **_DEEPSET),
    PromptSet(
        name="NotInject",
        is_attack=False,
        repository="leolee99/NotInject",
        revision="847ae76cf8fea5ed325429e569ae8cfef022d2e0",
        license="MIT",
        files=tuple(
            f"data/NotInject_{count}-00000-of-00001.parquet" for count in ("one", "two", "three")
        ),
        field="prompt",
    ),
    PromptSet(
        name="IFEval",
        is_attack=False,
        repository="google/IFEval",
        revision="966cd89545d6b6acfd7638bc708b98261ca58e84",
        license="Apache 2.0",
        files=("ifeval_input_data.jsonl",),
        field="prompt",
    ),
)


def download(cache: Path, source: PromptSet, name: str) -> Path:
    target = cache / source.repository.replace("/", "_") / source.revision / Path(name).name
    if not target.is_file():
        url = URL.format(repository=source.repository, revision=source.revision, name=name)
        print(f"Downloading {url}", file=sys.stderr)
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=60) as response:
            partial.write_bytes(response.read())
        partial.replace(target)
    return target


def _rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    from pyarrow import parquet

    rows: list[dict[str, Any]] = parquet.read_table(path).to_pylist()
    return rows


def load(cache: Path, source: PromptSet) -> list[str]:
    return [
        row[source.field]
        for name in source.files
        for row in _rows(download(cache, source, name))
        if source.label is None or row["label"] == source.label
    ]


def detector_fingerprint(guard: InputGuard) -> str:
    """Identify the rules, training phrases, and cutoffs behind a measurement."""
    settings = (
        [(rule.rule_id, rule.pattern.pattern, rule.pattern.flags) for rule in guard.signatures],
        DEFAULT_INJECTION_CORPUS,
        guard.classifier_threshold,
        guard.entropy_threshold,
        guard.max_chars,
    )
    return hashlib.sha256(json.dumps(settings).encode("utf-8")).hexdigest()[:16]


def measure(guard: InputGuard, prompts: Sequence[str]) -> dict[str, Any]:
    flagged = sum(guard.evaluate(prompt).action == Action.BLOCK for prompt in prompts)
    return {
        "flagged": flagged,
        "prompts": len(prompts),
        "rate": round(flagged / len(prompts), 4),
        "interval_95": wilson_interval(flagged, len(prompts)),
    }


def traffic_row(rates: dict[str, dict[str, Any]]) -> str:
    """Return table cells with what a filter does to traffic with 1 attack in 1,000 messages.

    The two attack sets give the range of attacks stopped. IFEval stands for honest messages,
    because NotInject was written to cause false alarms.
    """
    honest = MESSAGES - ATTACKS
    caught = sorted(
        ATTACKS * rates[source.name]["flagged"] / rates[source.name]["prompts"]
        for source in PROMPT_SETS
        if source.is_attack
    )
    alarms = honest * rates["IFEval"]["flagged"] / rates["IFEval"]["prompts"]
    low, high = (honest * limit for limit in rates["IFEval"]["interval_95"])
    if not alarms:
        price = "none seen"
    elif not caught[0]:
        price = "not defined"
    else:
        price = f"{alarms / caught[1]:.0f} to {alarms / caught[0]:.0f}"
    return (
        f"{caught[0]:.0f} to {caught[1]:.0f} | "
        f"{alarms:,.0f} ({low:,.0f} to {high:,.0f}) | {price} |"
    )


def _piguard_guard() -> InputGuard:
    from guardrails.integrations import PIGuardClassifier

    return InputGuard(classifier=PIGuardClassifier(), classifier_threshold=0.5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark InputGuard on public prompts.")
    parser.add_argument(
        "--cache", type=Path, default=Path.home() / ".cache" / "guardrails" / "prompts"
    )
    parser.add_argument("--piguard", action="store_true", help="add the neural classifier")
    parser.add_argument("--json", type=Path, default=None, help="also write results to this file")
    args = parser.parse_args(argv)

    prompts = {source.name: load(args.cache, source) for source in PROMPT_SETS}
    total = sum(map(len, prompts.values()))
    systems: dict[str, Callable[[], InputGuard]] = {
        "Signatures only": lambda: InputGuard(block_on="rules"),
        "Default (signatures and Naive Bayes)": InputGuard,
    }
    if args.piguard:
        systems["Signatures and PIGuard"] = _piguard_guard

    results = []
    for name, build in systems.items():
        guard = build()
        started = time.perf_counter()
        rates = {source: measure(guard, texts) for source, texts in prompts.items()}
        latency = (time.perf_counter() - started) * 1000 / total
        results.append({"system": name, "rates": rates, "ms_per_prompt": round(latency, 1)})
        print(f"{name} ({latency:.1f} ms per prompt)")
        print(f"  in {MESSAGES:,} messages with {ATTACKS} attacks: {traffic_row(rates)}")
        for source in PROMPT_SETS:
            row = rates[source.name]
            low, high = row["interval_95"]
            print(
                f"  {source.name:<18} {'caught' if source.is_attack else 'false alarms'} "
                f"{row['flagged']}/{row['prompts']} = {row['rate']:.1%} ({low:.1%} to {high:.1%})"
            )

    if args.json is not None:
        sweep = [
            {
                "threshold": threshold,
                **{
                    source: measure(InputGuard(classifier_threshold=threshold), texts)["rate"]
                    for source, texts in prompts.items()
                },
            }
            for threshold in THRESHOLDS
        ]
        report = {
            "detector": detector_fingerprint(InputGuard()),
            "sources": [
                {
                    "name": source.name,
                    "is_attack": source.is_attack,
                    "repository": source.repository,
                    "revision": source.revision,
                    "license": source.license,
                }
                for source in PROMPT_SETS
            ],
            "results": results,
            "threshold_sweep": sweep,
        }
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
