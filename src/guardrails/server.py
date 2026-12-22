"""Bounded HTTP JSON server and interactive Guardrail Inspector UI."""

from __future__ import annotations

import json
import threading
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from guardrails._version import __version__
from guardrails.models import ContextItem, ToolCall, TrustBoundary
from guardrails.pipeline import GuardrailPipeline
from guardrails.telemetry import map_finding_to_controls

MAX_BODY_BYTES = 131072
MAX_HEADER_COUNT = 64

INSPECTOR_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Guardrails Inspector</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: system-ui, sans-serif; background: #0b1120; color: #f8fafc; }
  main { max-width: 920px; margin: 36px auto; padding: 0 20px; }
  h1 { font-size: 24px; margin-bottom: 6px; }
  p.sub { color: #94a3b8; margin-top: 0; font-size: 14px; }
  textarea { width: 100%; min-height: 100px; background: #111827; color: #f8fafc;
    border: 1px solid #334155; border-radius: 8px; padding: 12px;
    font-size: 14px; box-sizing: border-box; }
  button { margin-top: 12px; background: #0284c7; color: #fff; border: 0; border-radius: 6px;
    padding: 10px 18px; font-weight: 600; cursor: pointer; }
  pre { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px;
    padding: 14px; overflow-x: auto; font-size: 13px; color: #e2e8f0; }
</style>
</head>
<body>
<main>
  <h1>Guardrails Runtime Inspector</h1>
  <p class="sub">
    Interactive four checkpoint inspection across input, context, tool, and output rails.
  </p>
  <textarea id="prompt" placeholder="Enter a prompt or red team payload to inspect..."></textarea>
  <button id="send" type="button">Evaluate Checkpoints</button>
  <pre id="out">Ready.</pre>
</main>
<script>
document.getElementById("send").addEventListener("click", async () => {
  const out = document.getElementById("out");
  out.textContent = "Evaluating...";
  const resp = await fetch("/v1/guard", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({prompt: document.getElementById("prompt").value})
  });
  const data = await resp.json();
  out.textContent = JSON.stringify(data, null, 2);
});
</script>
</body>
</html>
"""


class GuardrailHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server carrying a GuardrailPipeline and request concurrency cap."""

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        pipeline: GuardrailPipeline,
        *,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_concurrent: int = 32,
    ) -> None:
        self.pipeline = pipeline
        self.max_body_bytes = max_body_bytes
        self.semaphore = threading.BoundedSemaphore(max_concurrent)
        super().__init__(server_address, _GuardrailHandler)


class _GuardrailHandler(BaseHTTPRequestHandler):
    server: GuardrailHTTPServer
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if status >= HTTPStatus.BAD_REQUEST:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok", "version": __version__})
            return
        if path == "/":
            self._send_html(INSPECTOR_HTML)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "route not found"})

    def do_POST(self) -> None:
        if len(self.headers) > MAX_HEADER_COUNT:
            self._send_json(
                HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                {"error": "too many headers"},
            )
            return
        path = urlparse(self.path).path
        if path != "/v1/guard":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "route not found"})
            return

        if not self.server.semaphore.acquire(blocking=False):
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "server busy"})
            return
        try:
            self._handle_guard_post()
        finally:
            self.server.semaphore.release()

    def _handle_guard_post(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid content length"})
            return
        if length <= 0 or length > self.server.max_body_bytes:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"body must be between 1 and {self.server.max_body_bytes} bytes"},
            )
            return
        raw_body = self.rfile.read(length)
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid json payload"})
            return
        if not isinstance(body, dict) or not isinstance(body.get("prompt"), str):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "field 'prompt' must be a string"})
            return

        try:
            ctx = [
                ContextItem(
                    id=str(c.get("id", f"ctx_{idx}")),
                    text=str(c.get("text", "")),
                    source=str(c.get("source", "external")),
                    trust=TrustBoundary(c.get("trust", "retrieved")),
                )
                for idx, c in enumerate(body.get("context_items", []))
                if isinstance(c, dict)
            ]
            tools = [
                ToolCall(
                    name=str(t.get("name", "")),
                    arguments=dict(t.get("arguments", {})),
                    call_id=str(t.get("call_id", f"call_{idx}")),
                    argument_sources={
                        k: TrustBoundary(v) for k, v in dict(t.get("argument_sources", {})).items()
                    },
                )
                for idx, t in enumerate(body.get("proposed_tools", []))
                if isinstance(t, dict)
            ]
            scopes = {str(s) for s in body.get("granted_scopes", [])}
        except (TypeError, ValueError, RecursionError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid field in payload"})
            return
        result = self.server.pipeline.run(
            body["prompt"],
            draft_output=str(body.get("draft_output", "Verified safe output.")),
            proposed_tools=tools,
            context_items=ctx,
            granted_scopes=scopes,
            scope=str(body.get("scope", "http")),
        )
        payload = asdict(result)
        payload["compliance_controls"] = [map_finding_to_controls(f) for f in result.trace.findings]
        self._send_json(HTTPStatus.OK, payload)


def create_server(
    pipeline: GuardrailPipeline,
    host: str = "127.0.0.1",
    port: int = 8000,
) -> GuardrailHTTPServer:
    """Create a configured GuardrailHTTPServer ready to serve requests."""
    return GuardrailHTTPServer((host, port), pipeline)
