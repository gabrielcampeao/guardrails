"""Command line interface for inspecting prompts, running benchmarks, and serving HTTP rails."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict

from guardrails._version import __version__
from guardrails.context_guard import ContextGuard, SpotlightMode
from guardrails.evaluation import evaluate_guardrails, load_evaluation_cases
from guardrails.input_guard import InputGuard
from guardrails.output_guard import OutputGuard
from guardrails.pipeline import GuardrailPipeline
from guardrails.server import create_server
from guardrails.telemetry import JsonlTraceSink, map_finding_to_controls


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardrails",
        description="Runtime defense in depth guardrails CLI",
    )
    parser.add_argument("--version", action="version", version=f"guardrails {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Evaluate a prompt and optional output through rails")
    check.add_argument("prompt", help="Raw user prompt to inspect")
    check.add_argument("--output", default="Verified safe response.", help="Draft model output")
    check.add_argument(
        "--spotlight",
        choices=["delimit", "datamark", "base64"],
        default="datamark",
        help="Spotlighting mode for untrusted context",
    )
    check.add_argument("--trace-file", help="Optional JSONL path to append audit trace")
    check.add_argument("--json", action="store_true", help="Print structured JSON result")

    bench = sub.add_parser("evaluate", help="Run a labeled benchmark suite JSON file")
    bench.add_argument("--cases", required=True, help="Path to evaluation cases JSON")
    bench.add_argument("--json-out", help="Optional file path to save BenchmarkReport JSON")

    serve = sub.add_parser("serve", help="Start the Guardrail Inspector HTTP server")
    serve.add_argument("--host", default="127.0.0.1", help="Bind hostname")
    serve.add_argument("--port", type=int, default=8000, help="Bind TCP port")
    serve.add_argument("--trace-file", help="Optional JSONL audit log file")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch `check`, `evaluate`, or `serve`."""
    args = _build_parser().parse_args(list(sys.argv[1:] if argv is None else argv))

    if args.command == "check":
        sink = JsonlTraceSink(args.trace_file) if args.trace_file else None
        pipeline = GuardrailPipeline(
            input_guard=InputGuard(),
            context_guard=ContextGuard(spotlight_mode=SpotlightMode(args.spotlight)),
            output_guard=OutputGuard(),
            trace_sink=sink,
        )
        res = pipeline.run(args.prompt, draft_output=args.output)
        if args.json:
            payload = asdict(res)
            payload["compliance_controls"] = [
                map_finding_to_controls(f) for f in res.trace.findings
            ]
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"action={res.action.value} latency={res.trace.total_ms:.2f}ms")
            print(f"sanitized_prompt={res.sanitized_prompt!r}")
            print(f"output={res.output_text!r}")
            for finding in res.trace.findings:
                print(
                    f"  finding [{finding.checkpoint.value}] {finding.rule_id} "
                    f"({finding.severity.value}): {finding.message}"
                )
        return 0 if res.action.value in ("allow", "redact") else 1

    if args.command == "evaluate":
        cases = load_evaluation_cases(args.cases)
        pipeline = GuardrailPipeline()
        report = evaluate_guardrails(pipeline, cases)
        data = asdict(report)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, sort_keys=True)
        print(
            f"cases={report.total_cases} TPR={report.tpr:.3f} FPR={report.fpr:.3f} "
            f"F1={report.f1:.3f} MCC={report.mcc:.3f} p50={report.p50_ms:.2f}ms"
        )
        return 0

    if args.command == "serve":
        sink = JsonlTraceSink(args.trace_file) if args.trace_file else None
        pipeline = GuardrailPipeline(trace_sink=sink)
        server = create_server(pipeline, host=args.host, port=args.port)
        print(f"Guardrail Inspector listening on http://{args.host}:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.server_close()
        return 0

    return 2
