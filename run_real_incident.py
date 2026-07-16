"""
Full real end-to-end run: a real live model (OpenRouter) investigates the
real, already-running incident_134 MySQL database, and its findings are
scored against the real ground-truth graph SecRL's own AlertGraph pipeline
built -- topology only (no invented relation labels).

Nothing in this path is authored by us: not the incident, not the ground
truth, not the tool results, not the investigator's decisions. This is the
answer to "is this real."

Requires OPENROUTER_API_KEY in a .env file (see .env.example), and your own
incident_134 Docker container reachable at 127.0.0.1:3311 (see README for
how to stand this up from SecRL). Needs mysql-connector-python.
"""

from real_fixtures import load_ground_truth, find_seed_alert
from real_collector import make_real_collector_model, run_real_collector
from sql_tools import SqlToolBelt
from score import score_nodes, score_edges_topology_only


def main():
    ground_truth, raw = load_ground_truth()
    seed_alert = find_seed_alert(ground_truth, raw)
    print(f"[seed] {seed_alert['name']!r} -- entities: {seed_alert['entities']}\n")
    print(f"[ground truth] {len(ground_truth['nodes'])} nodes, {len(ground_truth['edges'])} edges (real, from SecRL's own graph)\n")

    tools_belt = SqlToolBelt(port=3311)  # incident_134
    model = make_real_collector_model(seed_alert)

    case_file, history = run_real_collector(model, tools_belt.as_dict())
    tools_belt.close()

    findings_nodes = list(case_file["discovered_nodes"].values())
    findings_edges = [{"src": s, "dst": d} for s, d in case_file["discovered_edges"]]

    node_score = score_nodes(findings_nodes, ground_truth["nodes"])
    edge_score = score_edges_topology_only(findings_edges, ground_truth["edges"])

    print(f"[collector] {len(history)} steps, {len(tools_belt.call_log)} tool calls")
    print(f"[findings] {len(findings_nodes)} nodes, {len(findings_edges)} edges\n")
    print(f"node  P={node_score['precision']:.3f} R={node_score['recall']:.3f} F1={node_score['f1']:.3f}")
    print(f"edge  P={edge_score['precision']:.3f} R={edge_score['recall']:.3f} F1={edge_score['f1']:.3f}\n")
    print(f"[usage] {model.n_calls} real API calls, {model.total_prompt_tokens} prompt + "
          f"{model.total_completion_tokens} completion tokens -- ${model.total_cost_usd:.5f}")


if __name__ == "__main__":
    main()
