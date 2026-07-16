"""
The 3 mechanical roles: Completeness Checker, Timeline Builder, Summarizer.

Deterministic by design, not as a cut corner: none of these three require
open-ended interpretation of ambiguous evidence, so keeping them rule-based
buys reproducibility and auditability for free -- the same principle a real
forensic process applies (mechanical steps should be mechanical).
"""

from tools import submit_findings


def completeness_checker(case_file, seed_alert):
    """Entity-graph coverage: did the Collector pull every entity the seed
    alert itself names? (Distinct from the Forensic Soundness Agent, which
    checks methodology-category coverage, not entity coverage.)"""
    found_users = {val for (etype, val) in case_file["entities"] if etype == "user"}
    required_users = set(seed_alert.get("entities", []))
    missing = sorted(required_users - found_users)
    return {"complete": len(missing) == 0, "missing_entities": missing}


def timeline_builder(case_file):
    return sorted(case_file["events"], key=lambda e: e["timestamp"])


def _node_from_id(node_id):
    ntype, _, value = node_id.partition(":")
    return {"id": node_id, "type": ntype, "value": value}


def summarizer(edges, timeline):
    node_ids = set()
    for e in edges:
        node_ids.add(e["src"])
        node_ids.add(e["dst"])
    nodes = [_node_from_id(nid) for nid in sorted(node_ids)]

    if timeline:
        narrative = (
            f"Reconstructed {len(nodes)} entities and {len(edges)} relations from "
            f"{len(timeline)} examined events, spanning {timeline[0]['timestamp']} to {timeline[-1]['timestamp']}."
        )
    else:
        narrative = f"Reconstructed {len(nodes)} entities and {len(edges)} relations; no events examined."

    findings = submit_findings(nodes, edges)
    findings["narrative"] = narrative
    return findings
