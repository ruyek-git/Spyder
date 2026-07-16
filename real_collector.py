"""
Real Collector ("Investigator"): a live model (OpenRouterModel, configured
with the real SQL tool schema and a real-incident system prompt)
investigating a real, already-running ExCyTIn incident MySQL database via
sql_tools.py. Reuses agent_core.run_tool_loop unchanged for the main loop --
the model itself already implements the standard model_step(case_file,
history) -> action contract, so it drops straight in.

Self-correcting: after the model says "done," it gets one chance (bounded,
not unlimited) to review its own trajectory and either confirm its findings
or go back for more evidence -- a genuine correction (new tool calls it
chooses to make), not a cosmetic rewrite of its own summary.

Goal-Guard gating is still omitted here (proven separately against the
synthetic fixture) to keep this pass focused on validating the real-data +
self-correction claim.
"""

from agent_core import run_tool_loop
from real_impact_analyst import extract_entities_and_edges
from models import OpenRouterModel
from sql_tools import SQL_TOOLS_SCHEMA

REAL_SYSTEM_PROMPT_TEMPLATE = """You are a DFIR analyst investigating a real security incident. You must
gather actual evidence before concluding -- do not stop after only listing
tables or schemas, that is exploration, not investigation.

Seed alert: "{name}"
Description: {description}
Known entities already linked to this alert: {entities}

Do this now, in order:
1. Query the SecurityAlert table, filtering for rows where the Entities
   column mentions one of the known entities above (e.g. WHERE Entities LIKE
   '%{example_entity}%'), or where AlertName matches the seed alert. This is
   the single most useful query -- do it first.
2. Look at the results. If a row's Entities field mentions other alerts,
   accounts, IPs, hosts, or processes you haven't seen yet, query
   SecurityAlert again for those.
3. Only once you've pulled at least 2-3 real SecurityAlert rows with actual
   Entities data should you consider stopping.

You have a live MySQL database with real Microsoft Sentinel/Defender-style
tables. Use list_tables, describe_table, and query_table. When you have
gathered enough real evidence, stop calling tools and reply with a short
text summary instead; that ends the investigation.
"""

REFLECTION_NUDGE = (
    "Before finalizing: review your own investigation above. Does every claim "
    "trace to evidence you actually retrieved? Is anything missing or "
    "inconsistent? If you need to check something, call a tool now. If your "
    "findings are complete and accurate, reply with 'CONFIRMED' and a "
    "one-sentence summary."
)


def make_real_collector_model(seed_alert, model=None):
    example_entity = seed_alert["entities"][0] if seed_alert.get("entities") else ""
    system_prompt = REAL_SYSTEM_PROMPT_TEMPLATE.format(
        name=seed_alert["name"], description=seed_alert["description"],
        entities=", ".join(seed_alert["entities"]), example_entity=example_entity,
    )
    kwargs = {"tools_schema": SQL_TOOLS_SCHEMA, "system_prompt": system_prompt}
    if model:
        kwargs["model"] = model
    return OpenRouterModel(**kwargs)


def merge_real_result(case_file, tool_name, args, result):
    if tool_name == "query_table" and isinstance(result, list):
        case_file["raw_rows"].extend(result)
        for row in result:
            if isinstance(row, dict) and ("Entities" in row or "AlertName" in row):
                nodes, edges = extract_entities_and_edges(row)
                for n in nodes:
                    case_file["discovered_nodes"][n["id"]] = n
                for e in edges:
                    case_file["discovered_edges"].add((e["src"], e["dst"]))


def run_real_collector(model, tools, max_steps=20, max_reflections=2, trace=False):
    print_step = None
    if trace:
        from trace import print_step as print_step
        print("investigating...")

    case_file = {"raw_rows": [], "discovered_nodes": {}, "discovered_edges": set()}
    case_file, history = run_tool_loop(model, tools, case_file, max_steps=max_steps, on_step=print_step)
    for h in history:
        if h.get("executed"):
            merge_real_result(case_file, h["action"]["tool"], h["action"].get("args", {}), h.get("result"))

    self_correction_log = []
    reflections = 0
    if trace and len(history) < max_steps:
        print("self-correction pass...")
    while reflections < max_reflections and len(history) < max_steps:
        action = model.reflect(history, REFLECTION_NUDGE)
        reflections += 1
        step = len(history)
        if action["type"] == "tool_call":
            result = tools[action["tool"]](**action.get("args", {}))
            entry = {"step": step, "action": action, "executed": True, "result": result}
            history.append(entry)
            merge_real_result(case_file, action["tool"], action.get("args", {}), result)
            self_correction_log.append({"reflection": reflections, "action": "revised", "tool": action["tool"], "args": action.get("args", {})})
        else:
            entry = {"step": step, "action": action, "executed": False, "terminal": True}
            history.append(entry)
            self_correction_log.append({"reflection": reflections, "action": "confirmed", "text": action.get("text", "")})
            if print_step:
                print_step(entry, prefix="  ")
            break
        if print_step:
            print_step(entry, prefix="  ")

    case_file["self_correction_log"] = self_correction_log
    return case_file, history
