"""
Live investigation trace printing -- turns a history entry (the same dict
agent_core.run_tool_loop already builds) into a human-readable line as the
real Investigator actually runs, instead of only showing the final benchmark
table. Pure formatting, no state; safe to call from any agent's loop.
"""


def format_result_preview(result, max_chars=200):
    if isinstance(result, dict) and "error" in result:
        return f"ERROR: {str(result['error'])[:max_chars]}"
    if isinstance(result, list):
        n = len(result)
        if n == 0:
            return "0 rows"
        sample = result[0]
        if isinstance(sample, dict):
            cols = list(sample.keys())
            shown = ", ".join(cols[:6]) + (", ..." if len(cols) > 6 else "")
            return f"{n} row{'' if n == 1 else 's'} (columns: {shown})"
        return f"{n} item{'' if n == 1 else 's'}: {result[:5]}{' ...' if n > 5 else ''}"
    return str(result)[:max_chars]


def format_args(args):
    return ", ".join(f"{k}={v!r}" for k, v in (args or {}).items())


def print_step(entry, prefix=""):
    action = entry["action"]
    step = entry["step"]

    if action["type"] == "tool_call":
        print(f"{prefix}[{step}] -> {action['tool']}({format_args(action.get('args'))})")
        gg = entry.get("goal_guard")
        if gg is not None and not gg.get("approved", True):
            print(f"{prefix}     BLOCKED by Goal-Guard: {gg.get('reason', '')}")
        elif entry.get("executed"):
            print(f"{prefix}     <- {format_result_preview(entry.get('result'))}")
        return

    if action["type"] == "done":
        text = (action.get("text") or "").strip()
        if text:
            print(f"{prefix}[{step}] -> concludes: \"{text[:280]}{'...' if len(text) > 280 else ''}\"")
        else:
            print(f"{prefix}[{step}] -> concludes (no text)")
        return

    if action["type"] == "max_steps_reached":
        print(f"{prefix}[{step}] -> max steps reached without concluding")
        return

    print(f"{prefix}[{step}] -> {action}")
