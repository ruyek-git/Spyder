"""
The 5 reasoning roles: Collector, Goal-Guard (invoked as Collector's gate),
Impact Analyst, Forensic Soundness Agent, Supervisor.

Only Collector runs a multi-step tool loop -- it's the only role that needs
to actively explore. The other four are single judgment calls over evidence
Collector already gathered; still genuine reasoning agents (swap the model,
same interface), just without a tool loop because they have nothing new to query.
"""

from agent_core import run_gated_tool_loop


def extract_entity(event):
    """The Collector's own light entity-extraction judgment: what does one raw
    event actually name? Applies the attachment-presence rule for email so an
    attachment-less routine email doesn't get treated as an exfil destination."""
    entities = {("user", event["user"])}
    d = event.get("details", {}) or {}
    activity = event["activity"]
    if activity == "device_connect" and d.get("device_id"):
        entities.add(("device", d["device_id"]))
    if activity == "process_start" and d.get("process"):
        entities.add(("process", d["process"]))
    if activity == "file_copy" and d.get("file"):
        entities.add(("file", d["file"]))
    if activity == "email_send" and d.get("to") and d.get("attachment"):
        entities.add(("destination", d["to"]))
    if activity == "http_upload" and d.get("url"):
        entities.add(("destination", d["url"]))
    return entities


def merge_into_case_file(case_file, tool_name, args, result):
    if tool_name in ("get_events_for_user", "query_logs"):
        case_file["events"].extend(result)
        for ev in result:
            case_file["entities"] |= extract_entity(ev)
    elif tool_name == "list_entities":
        for etype, val in result:
            case_file["entities"].add((etype, val))


def run_collector(tools, objective, collector_script, goal_guard_script, max_steps=15):
    case_file = {"events": [], "entities": set()}
    case_file, history = run_gated_tool_loop(
        model_step=collector_script,
        tools=tools,
        gate=lambda action, ctx, hist: goal_guard_script(action, ctx, hist),
        case_file=case_file,
        gate_context=objective,
        on_result=merge_into_case_file,
        max_steps=max_steps,
    )
    return case_file, history


def run_impact_analyst(case_file, impact_script):
    """Runs every observed event through the Impact Analyst; collects the
    resulting candidate edges. This is what turns raw events into typed,
    labeled graph relations (the edge's `relation` + `technique` fields)."""
    edges = []
    for event in case_file["events"]:
        edges.extend(impact_script(event))
    # de-dupe identical (src, dst, relation) triples that multiple events might reassert
    seen = set()
    deduped = []
    for e in edges:
        key = (e["src"], e["dst"], e["relation"])
        if key not in seen:
            seen.add(key)
            deduped.append(e)
    return deduped


def build_ledger(case_file):
    """The Forensic Soundness Agent's append-only record: every artifact
    actually examined, tagged with the activity category it belongs to, so
    coverage can be checked against the methodology checklist."""
    return [
        {"artifact": ev["id"], "activity": ev["activity"], "why": "surfaced by Collector's investigation", "result": ev}
        for ev in case_file["events"]
    ]


def run_forensic_soundness(ledger, checklist_categories, forensic_script):
    per_category = {cat: forensic_script(cat, ledger) for cat in checklist_categories}
    missing = [cat for cat, verdict in per_category.items() if not verdict["covered"]]
    return {"per_category": per_category, "missing": missing}


def run_supervisor(findings, ledger, forensic_result, seed_alert, supervisor_script):
    return supervisor_script(findings, ledger, forensic_result, seed_alert)
