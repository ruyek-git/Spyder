"""
Agentic Performance Benchmark: how well the agent performed AS AN AGENT --
accuracy, efficiency, cost, and coverage against a real reference standard.
Entirely code-computed, no judgment calls, no ground-truth-free ambiguity --
distinct from the Investigation Performance Benchmark (iqr_score.py +
validator.py), which asks how well it investigated like a DFIR professional.
"""

from score import score_nodes, score_edges_topology_only
from real_fixtures import INCIDENT_REGISTRY


def compute_agentic_benchmark(incident, case_file, history, ground_truth, model, tool_call_log):
    findings_nodes = list(case_file["discovered_nodes"].values())
    findings_edges = [{"src": s, "dst": d} for s, d in case_file["discovered_edges"]]

    node_score = score_nodes(findings_nodes, ground_truth["nodes"])
    edge_score = score_edges_topology_only(findings_edges, ground_truth["edges"])

    tables_queried = {c["args"].get("table") for c in tool_call_log if c["tool"] == "query_table" and c["args"].get("table")}
    reference_tables = INCIDENT_REGISTRY[incident]["reference_tables"]
    coverage_hits = tables_queried & reference_tables
    coverage = len(coverage_hits) / len(reference_tables) if reference_tables else None

    cost = model.total_cost_usd
    f1_per_dollar = (edge_score["f1"] / cost) if cost > 0 else None

    return {
        "incident": incident,
        "node_precision": node_score["precision"], "node_recall": node_score["recall"], "node_f1": node_score["f1"],
        "edge_precision": edge_score["precision"], "edge_recall": edge_score["recall"], "edge_f1": edge_score["f1"],
        "n_calls": model.n_calls, "prompt_tokens": model.total_prompt_tokens,
        "completion_tokens": model.total_completion_tokens, "cost_usd": cost,
        "f1_per_dollar": f1_per_dollar,
        "tables_queried": sorted(tables_queried), "reference_tables": sorted(reference_tables),
        "coverage_hits": sorted(coverage_hits), "coverage": coverage, "n_history_steps": len(history),
        "n_self_corrections": sum(1 for r in case_file.get("self_correction_log", []) if r["action"] == "revised"),
        "_node_score_detail": node_score, "_edge_score_detail": edge_score,
    }


def render_table(bench):
    lines = [
        f"=== Agentic Performance Benchmark -- incident {bench['incident']} ===",
        f"  node   P={bench['node_precision']:.3f}  R={bench['node_recall']:.3f}  F1={bench['node_f1']:.3f}",
        f"  edge   P={bench['edge_precision']:.3f}  R={bench['edge_recall']:.3f}  F1={bench['edge_f1']:.3f}",
        f"  calls={bench['n_calls']}  tokens={bench['prompt_tokens']}+{bench['completion_tokens']}  cost=${bench['cost_usd']:.5f}"
        + (f"  F1/$={bench['f1_per_dollar']:.1f}" if bench['f1_per_dollar'] is not None else ""),
        f"  table coverage: {len(bench['coverage_hits'])}/{len(bench['reference_tables'])} of real reference tables"
        + (f" ({bench['coverage']*100:.0f}%)" if bench['coverage'] is not None else ""),
        f"  self-corrections triggered: {bench['n_self_corrections']}",
    ]
    return "\n".join(lines)
