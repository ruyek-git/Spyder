"""
Shared tool-use loop executor, reused by every reasoning agent (Collector,
Goal-Guard, Impact Analyst, Forensic Soundness Agent, Supervisor).

`model_step(case_file, history) -> action` stands in for a real model's
tool_use/tool_result turn. Today `model_step` is a deterministic FakeModel
script (see models.py) so the whole fleet runs at zero API cost; swapping in
a real provider means writing one adapter with this same signature -- see
models.py's AnthropicModel/OpenAIModel stubs.
"""


def run_tool_loop(model_step, tools, case_file, max_steps=15, on_step=None):
    """
    model_step(case_file, history) -> dict, one of:
      {"type": "tool_call", "tool": <name>, "args": {...}}
      {"type": "done"}
    Returns (case_file, history). `history` is the trajectory trace: every
    proposed action, whether it executed, and the tool result if it did.

    `on_step(entry)`, if given, is called with each history entry right after
    it's appended -- a non-invasive hook for live tracing/printing without
    changing the loop's return contract or FakeModel callers that don't pass it.
    """
    history = []
    for step in range(max_steps):
        action = model_step(case_file, history)
        if action["type"] == "done":
            entry = {"step": step, "action": action, "executed": False, "terminal": True}
            history.append(entry)
            if on_step:
                on_step(entry)
            break
        tool_name = action["tool"]
        args = action.get("args", {})
        result = tools[tool_name](**args)
        entry = {"step": step, "action": action, "executed": True, "result": result}
        history.append(entry)
        if on_step:
            on_step(entry)
    else:
        entry = {"step": max_steps, "action": {"type": "max_steps_reached"}, "executed": False, "terminal": True}
        history.append(entry)
        if on_step:
            on_step(entry)
    return case_file, history


def run_gated_tool_loop(model_step, tools, gate, case_file, gate_context, on_result=None, max_steps=15):
    """
    Same as run_tool_loop, but every proposed tool call is reviewed by `gate`
    (the Goal-Guard) BEFORE it executes. A vetoed action does not run; the
    model is asked to propose again next step, with the veto visible in history.
    This is the real-time steering / anti-rabbit-hole mechanism.

    `on_result(case_file, tool_name, args, result)` merges a successful tool's
    result into case_file in place, so the next model_step call sees updated
    state -- this is how the Collector's world model actually grows.
    """
    history = []
    for step in range(max_steps):
        action = model_step(case_file, history)
        if action["type"] == "done":
            history.append({"step": step, "action": action, "executed": False, "terminal": True})
            break

        verdict = gate(action, gate_context, history)
        if not verdict["approved"]:
            history.append({"step": step, "action": action, "goal_guard": verdict, "executed": False})
            continue

        tool_name = action["tool"]
        args = action.get("args", {})
        result = tools[tool_name](**args)
        if on_result is not None:
            on_result(case_file, tool_name, args, result)
        history.append({"step": step, "action": action, "goal_guard": verdict, "executed": True, "result": result})
    else:
        history.append({"step": max_steps, "action": {"type": "max_steps_reached"}, "executed": False, "terminal": True})
    return case_file, history
