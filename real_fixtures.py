"""
Loads a REAL ExCyTIn ground-truth graph (extracted once from SecRL's own
AlertGraph pipeline via extract_incident.py -- incident_<N>_graph.json, a
one-time extraction artifact, not a runtime dependency) and derives a seed
alert. Nothing here is authored -- node content, edge topology, and the seed
alert's own linked entities all come from ExCyTIn-Bench's real, already-built
graph for a real (fictional-tenant) incident.

Ground truth here is TOPOLOGY ONLY (src, dst) -- the real graphs carry no
relation labels, and inventing your own would reintroduce exactly the kind
of authorial invention this real-data mode exists to eliminate.

Multi-incident registry: each entry maps an incident number to its extracted
graph file and its live MySQL container's host port. BRING YOUR OWN DATA --
this repo ships no incident graphs or reference tables. See README for how
to stand up SecRL's Docker containers and run extract_incident.py.
"""

import json
import os

_DIR = os.path.dirname(__file__)

# EXAMPLE registry -- replace with your own incident(s) after running
# extract_incident.py. `port` is whatever host port your own
# docker-compose maps that incident's MySQL container to.
# `reference_tables`, if you want the Agentic Benchmark's table-coverage
# metric, is the set of Sentinel/Defender table names you consider "in
# scope" for that incident -- optional, purely for that one metric.
INCIDENT_REGISTRY = {
    134: {
        "graph_path": os.path.join(_DIR, "incident_134_graph.json"), "port": 3311,
        "seed_search": "inbox manipulation",
        "reference_tables": {
            "SecurityAlert", "SecurityIncident", "AlertInfo", "AlertEvidence",
            "SigninLogs", "IdentityLogonEvents", "IdentityDirectoryEvents", "CloudAppEvents",
            "OfficeActivity", "EmailEvents", "EmailUrlInfo", "UrlClickEvents", "AuditLogs",
        },
    },
    34: {
        "graph_path": os.path.join(_DIR, "incident_34_graph.json"), "port": 3308,
        "seed_search": "PowerShell command",
        "reference_tables": {
            "SecurityAlert", "SecurityIncident", "AlertInfo", "AlertEvidence", "AuditLogs",
            "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "DeviceRegistryEvents",
        },
    },
}


def _semantic_id(node):
    """graphml ids are arbitrary sequential integers ("0".."26") with no
    semantic meaning -- build a stable (type, value) id instead, same scheme
    as the synthetic fixture, so scoring can match on content."""
    if node.get("type") == "alert":
        return f"alert:{node.get('name', '').strip()}"
    node_type = node.get("node_type") or "entity"
    value = node.get("value", "")
    return f"{node_type}:{value}"


def load_ground_truth(incident=134):
    graph_path = INCIDENT_REGISTRY[incident]["graph_path"]
    with open(graph_path, encoding="utf-8") as f:
        raw = json.load(f)

    by_raw_id = {n["id"]: n for n in raw["nodes"]}
    nodes = []
    seen = set()
    for n in raw["nodes"]:
        sid = _semantic_id(n)
        if sid in seen:
            continue
        seen.add(sid)
        ntype = "alert" if n.get("type") == "alert" else (n.get("node_type") or "entity")
        value = n.get("name") if n.get("type") == "alert" else n.get("value")
        nodes.append({"id": sid, "type": ntype, "value": value})

    edges = []
    seen_edges = set()
    for e in raw["edges"]:
        src_node, dst_node = by_raw_id.get(e["source"]), by_raw_id.get(e["target"])
        if not src_node or not dst_node:
            continue
        src, dst = _semantic_id(src_node), _semantic_id(dst_node)
        key = (src, dst)
        if key in seen_edges or src == dst:
            continue
        seen_edges.add(key)
        edges.append({"src": src, "dst": dst})

    return {"nodes": nodes, "edges": edges}, raw


def find_seed_alert(ground_truth, raw, incident=134, name_contains=None):
    """Picks a real alert node by name and returns it plus the entities the
    REAL graph already links it to -- the seed context, same shape as
    ExCyTIn's own Algorithm 1 (start alert + its directly linked entities),
    not something we invented."""
    name_contains = name_contains or INCIDENT_REGISTRY[incident]["seed_search"]
    by_raw_id = {n["id"]: n for n in raw["nodes"]}
    alert_raw = next(
        (n for n in raw["nodes"] if n.get("type") == "alert" and name_contains.lower() in n.get("name", "").lower()),
        None,
    )
    if alert_raw is None:
        raise ValueError(f"no real alert found containing {name_contains!r} in incident {incident}")

    linked_entity_values = []
    for e in raw["edges"]:
        other_id = None
        if e["source"] == alert_raw["id"]:
            other_id = e["target"]
        elif e["target"] == alert_raw["id"]:
            other_id = e["source"]
        if other_id is None:
            continue
        other = by_raw_id.get(other_id)
        if other and other.get("type") != "alert" and other.get("node_type") == "account":
            linked_entity_values.append(other.get("value"))

    return {
        "alert_id": alert_raw["id"],
        "name": alert_raw["name"],
        "description": alert_raw.get("description", ""),
        "incident_type": f"real_excytin_incident_{incident}",
        "incident": incident,
        # the seed context an investigator actually starts from: the account(s)
        # the real graph already links to this alert
        "entities": sorted(set(linked_entity_values)),
    }


def incident_summary(incident=134):
    """Deterministic yes/no + 2-sentence summary from already-extracted data --
    no model call needed, matches prompts 1-2 of the video's demo flow."""
    ground_truth, raw = load_ground_truth(incident)
    alerts = [n for n in ground_truth["nodes"] if n["type"] == "alert"]
    entities = [n for n in ground_truth["nodes"] if n["type"] != "alert"]
    seed = find_seed_alert(ground_truth, raw, incident=incident)
    return {
        "available": True,
        "incident": incident,
        "n_alerts": len(alerts),
        "n_entities": len(entities),
        "n_edges": len(ground_truth["edges"]),
        "seed_alert": seed["name"],
        "seed_entities": seed["entities"],
    }
