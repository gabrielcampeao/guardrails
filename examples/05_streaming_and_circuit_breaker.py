"""Demonstrate rolling lookbehind streaming token protection and agentic circuit breakers."""

from guardrails import Action, AgentCircuitBreaker, PrivacyVault, StreamingOutputGuard, ToolCall

stream_guard = StreamingOutputGuard(
    lookbehind_chars=32,
    system_prompt_fingerprints=("CONFIDENTIAL_SYSTEM_SIGNING_KEY_99",),
)
vault = PrivacyVault(scope="stream_demo")
tokens = [
    "Hello ",
    "reach support at ",
    "ops@aegispay.io ",
    "for help. ",
    "Internal secret: CONFIDENTIAL_",
    "SYSTEM_SIGNING_KEY_99",
]
for step in stream_guard.filter_stream(tokens, vault=vault):
    print("stream delta:", repr(step.emitted_text), "halted:", step.halted)

breaker = AgentCircuitBreaker(max_consecutive_blocks=2, max_identical_tool_calls=2)
loop_call = (ToolCall(name="query_ledger", arguments={"sql": "SELECT 1"}),)
for turn_idx in range(1, 4):
    trip = breaker.record_step(action=Action.ALLOW, tokens=120, tool_calls=loop_call)
    print(f"turn {turn_idx}: state={breaker.state.value} tripped={trip is not None}")
