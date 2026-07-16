"""
Investigation Quality Rubric (IQR) -- the 5 components that need ground
truth and are therefore pure code, not agent judgment (the other 2,
evidentiary chain-of-custody and root-cause/remediation soundness, need no
ground truth and are Validator's own judgment calls -- see validator.py).

Grounded in NIST SP 800-61's Detection & Analysis phase criteria (correlate
events, prioritize by impact, document findings with evidence), not
invented from scratch.
"""

import json
from datetime import datetime


def _parse_techniques(raw_value):
    if not raw_value:
        return set()
    try:
        val = json.loads(raw_value) if isinstance(raw_value, str) else raw_value
    except (json.JSONDecodeError, TypeError):
        return set()
    if isinstance(val, list):
        return set(val)
    return set()


def _parse_time(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def initial_access_accuracy(case_file, raw_ground_truth):
    """Proxy: the earliest-timestamped real alert is treated as the likely
    entry point. Score = whether the investigator's own retrieved evidence
    includes that alert. A simplification, not a MITRE-tactic classifier --
    stated plainly rather than oversold."""
    alert_rows = [n for n in raw_ground_truth["nodes"] if n.get("type") == "alert"]
    timed = []
    for a in alert_rows:
        entry = json.loads(a["entry"]) if a.get("entry") else {}
        t = _parse_time(entry.get("TimeGenerated"))
        if t:
            timed.append((t, a["name"]))
    if not timed:
        return {"score": None, "reason": "no timestamped alerts in ground truth"}
    timed.sort(key=lambda x: x[0])
    true_initial_alert = timed[0][1]

    found_alert_names = set()
    for row in case_file.get("raw_rows", []):
        name = row.get("AlertName") or row.get("DisplayName")
        if name:
            found_alert_names.add(name)

    hit = true_initial_alert in found_alert_names
    return {"score": 1.0 if hit else 0.0, "true_initial_alert": true_initial_alert, "found": hit}


def _kendall_tau(pairs):
    """pairs: list of (true_rank, agent_rank) for items both share. Simple
    O(n^2) concordance count -- fine at our scale (single-digit to low-tens
    of shared alerts), no scipy dependency needed."""
    n = len(pairs)
    if n < 2:
        return None
    concordant = discordant = 0
    for i in range(n):
        for j in range(i + 1, n):
            true_diff = pairs[i][0] - pairs[j][0]
            agent_diff = pairs[i][1] - pairs[j][1]
            if true_diff == 0 or agent_diff == 0:
                continue
            if (true_diff > 0) == (agent_diff > 0):
                concordant += 1
            else:
                discordant += 1
    total = concordant + discordant
    if total == 0:
        return None
    return (concordant - discordant) / total


def timeline_sequencing_accuracy(case_file, raw_ground_truth):
    """Kendall's tau between the real chronological order of alerts and the
    order the investigator actually retrieved them in, restricted to alerts
    present in both. Node/edge F1 has no notion of order at all -- this is
    the metric that actually tests it."""
    alert_rows = [n for n in raw_ground_truth["nodes"] if n.get("type") == "alert"]
    true_time = {}
    for a in alert_rows:
        entry = json.loads(a["entry"]) if a.get("entry") else {}
        t = _parse_time(entry.get("TimeGenerated"))
        if t:
            true_time[a["name"]] = t

    agent_order = []
    seen = set()
    for row in case_file.get("raw_rows", []):
        name = row.get("AlertName") or row.get("DisplayName")
        t = _parse_time(row.get("TimeGenerated"))
        if name and t and name in true_time and name not in seen:
            agent_order.append((name, t))
            seen.add(name)

    if len(agent_order) < 2:
        return {"score": None, "reason": "fewer than 2 shared timestamped alerts to compare order on", "n_shared": len(agent_order)}

    true_ranked = sorted(true_time.items(), key=lambda x: x[1])
    true_rank = {name: i for i, (name, _) in enumerate(true_ranked)}
    agent_rank = {name: i for i, (name, _) in enumerate(agent_order)}
    pairs = [(true_rank[n], agent_rank[n]) for n in agent_rank]
    tau = _kendall_tau(pairs)
    return {"score": tau, "n_shared": len(agent_order)}


def attack_technique_precision_recall(case_file, raw_ground_truth):
    """Real MITRE technique tags already sit on every alert row (both in
    ground truth and in what the investigator retrieved) -- no invented
    labels, just extracting a field that's already there."""
    true_techniques = set()
    for n in raw_ground_truth["nodes"]:
        if n.get("type") != "alert":
            continue
        entry = json.loads(n["entry"]) if n.get("entry") else {}
        true_techniques |= _parse_techniques(entry.get("Techniques"))

    found_techniques = set()
    for row in case_file.get("raw_rows", []):
        found_techniques |= _parse_techniques(row.get("Techniques"))

    if not true_techniques:
        return {"score": None, "reason": "no techniques tagged in ground truth"}
    tp = found_techniques & true_techniques
    precision = len(tp) / len(found_techniques) if found_techniques else 0.0
    recall = len(tp) / len(true_techniques) if true_techniques else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "precision": precision, "recall": recall, "f1": f1,
        "true_techniques": sorted(true_techniques), "found_techniques": sorted(found_techniques),
    }


def risk_weighted_scope(node_score, beta=2.0):
    """Same node precision/recall score.py already computes, reweighted:
    a real DFIR reviewer penalizes a missed compromised asset (false
    negative) more than an over-flagged one (false positive) -- symmetric
    F1 doesn't reflect that asymmetry, F-beta with beta>1 does."""
    p, r = node_score["precision"], node_score["recall"]
    if p == 0 and r == 0:
        return {"f_beta": 0.0, "beta": beta}
    f_beta = (1 + beta ** 2) * p * r / (beta ** 2 * p + r) if (beta ** 2 * p + r) else 0.0
    return {"f_beta": f_beta, "beta": beta, "precision": p, "recall": r}


def triage_efficiency(history, ground_truth):
    """Step index of the first tool call that surfaced a real (ground-truth)
    node -- a proxy for whether the investigation pursued the high-signal
    lead first, vs. wandering before finding anything real."""
    from real_impact_analyst import extract_entities_and_edges

    gt_ids = {n["id"].lower() for n in ground_truth["nodes"]}
    for h in history:
        if not h.get("executed") or h["action"].get("tool") != "query_table":
            continue
        result = h.get("result")
        if not isinstance(result, list):
            continue
        for row in result:
            if not isinstance(row, dict):
                continue
            nodes, _ = extract_entities_and_edges(row)
            for n in nodes:
                if n["id"].lower() in gt_ids:
                    return {"first_hit_step": h["step"], "found": True}
    return {"first_hit_step": None, "found": False}


def compute_iqr_code_components(case_file, history, ground_truth, raw_ground_truth, node_score):
    """Runs all 5 code-computable IQR components. Validator adds the other 2
    (evidentiary chain-of-custody, root-cause/remediation soundness) via its
    own judgment calls."""
    return {
        "initial_access_accuracy": initial_access_accuracy(case_file, raw_ground_truth),
        "timeline_sequencing": timeline_sequencing_accuracy(case_file, raw_ground_truth),
        "attack_technique_pr": attack_technique_precision_recall(case_file, raw_ground_truth),
        "risk_weighted_scope": risk_weighted_scope(node_score),
        "triage_efficiency": triage_efficiency(history, ground_truth),
    }
