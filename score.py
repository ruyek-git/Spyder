"""
Node/edge precision-recall-F1 scoring against the ground-truth incident graph.
DB-free, judge-free -- deterministic set math, the honest substitute for
ExCyTIn-Bench's gamma=0.4 path-decay LLM-judged reward (see secgym/evaluator.py).

Always report F1 (precision AND recall), never recall alone -- recall-only
scoring rewards the degenerate "submit every event as a node" strategy.
"""


def _canon_node(node_id):
    return node_id.strip().lower()


def _canon_edge(edge):
    return (edge["src"].strip().lower(), edge["dst"].strip().lower(), edge["relation"].strip().lower())


def _prf1(tp_count, pred_count, gt_count):
    precision = tp_count / pred_count if pred_count else 0.0
    recall = tp_count / gt_count if gt_count else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return precision, recall, f1


def score_nodes(predicted_nodes, gt_nodes):
    pred_ids = {_canon_node(n["id"]) for n in predicted_nodes}
    gt_ids = {_canon_node(n["id"]) for n in gt_nodes}
    tp, fp, fn = pred_ids & gt_ids, pred_ids - gt_ids, gt_ids - pred_ids
    precision, recall, f1 = _prf1(len(tp), len(pred_ids), len(gt_ids))
    return {"precision": precision, "recall": recall, "f1": f1, "tp": sorted(tp), "fp": sorted(fp), "fn": sorted(fn)}


def score_edges(predicted_edges, gt_edges):
    pred_set = {_canon_edge(e) for e in predicted_edges}
    gt_set = {_canon_edge(e) for e in gt_edges}
    tp, fp, fn = pred_set & gt_set, pred_set - gt_set, gt_set - pred_set
    precision, recall, f1 = _prf1(len(tp), len(pred_set), len(gt_set))
    return {"precision": precision, "recall": recall, "f1": f1, "tp": sorted(tp), "fp": sorted(fp), "fn": sorted(fn)}


def score_edges_topology_only(predicted_edges, gt_edges):
    """(src, dst) match only, no relation required -- for ground truth that
    carries no relation labels (the real ExCyTIn graph), so we don't invent
    labels just to force a stricter match than the source data supports."""
    def canon(e):
        return (_canon_node(e["src"]), _canon_node(e["dst"]))
    pred_set = {canon(e) for e in predicted_edges}
    gt_set = {canon(e) for e in gt_edges}
    tp, fp, fn = pred_set & gt_set, pred_set - gt_set, gt_set - pred_set
    precision, recall, f1 = _prf1(len(tp), len(pred_set), len(gt_set))
    return {"precision": precision, "recall": recall, "f1": f1, "tp": sorted(tp), "fp": sorted(fp), "fn": sorted(fn)}


def score_findings(findings, ground_truth):
    return {
        "nodes": score_nodes(findings.get("nodes", []), ground_truth["nodes"]),
        "edges": score_edges(findings.get("edges", []), ground_truth["edges"]),
    }


def self_test(ground_truth):
    """GT-vs-GT must score a perfect 1.0/1.0 on both nodes and edges -- guards
    the canonicalization contract. If this ever fails, trust nothing else."""
    result = score_findings(ground_truth, ground_truth)
    assert result["nodes"]["f1"] == 1.0, f"GT-vs-GT node F1 != 1.0: {result['nodes']}"
    assert result["edges"]["f1"] == 1.0, f"GT-vs-GT edge F1 != 1.0: {result['edges']}"
    return result
