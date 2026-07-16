"""
The demo runner matching the video's 6-prompt flow:

    python demo.py check 134
    python demo.py check 34
    python demo.py investigate 134            (shows Agentic Benchmark table only)
    python demo.py investigate 134 --verbose  (also prints the live trace: every
                                                real tool call and result as it happens)
    python demo.py investigate 34
    python demo.py validate          (Validator on both: 1-sentence-per-incident + IQR table each)
    python demo.py compare           (Comparator, cross-incident synthesis)

investigate/validate/compare persist their results to results_<incident>.json
/ validator_<incident>.json so each step can be a separate command/take
during recording -- state doesn't need to survive in one process.

Needs mysql-connector-python (pip install mysql-connector-python, or run
inside a venv that already has it, e.g. SecRL's own).
"""

import json
import os
import sys

_DIR = os.path.dirname(__file__)


def _result_path(incident):
    return os.path.join(_DIR, f"results_{incident}.json")


def _validator_path(incident):
    return os.path.join(_DIR, f"validator_{incident}.json")


def cmd_check(incident):
    from real_fixtures import incident_summary
    s = incident_summary(incident)
    print(f"Do you have the incident graph and details of alert {incident}? Yes.")
    seed = s["seed_alert"]
    entities = ", ".join(s["seed_entities"])
    print(f"The seed alert is \"{seed}\", linked to entities [{entities}]; "
          f"the real graph has {s['n_alerts']} alerts and {s['n_entities']} entities across {s['n_edges']} edges.")


def cmd_investigate(incident, verbose=False):
    from real_fixtures import load_ground_truth, find_seed_alert, INCIDENT_REGISTRY
    from real_collector import make_real_collector_model, run_real_collector
    from sql_tools import SqlToolBelt
    from agentic_benchmark import compute_agentic_benchmark, render_table

    ground_truth, raw = load_ground_truth(incident)
    seed_alert = find_seed_alert(ground_truth, raw, incident=incident)

    if verbose:
        print(f"seed alert: \"{seed_alert['name']}\" -- entities: {', '.join(seed_alert['entities'])}")

    port = INCIDENT_REGISTRY[incident]["port"]
    tools_belt = SqlToolBelt(port=port)
    model = make_real_collector_model(seed_alert)

    case_file, history = run_real_collector(model, tools_belt.as_dict(), max_steps=20, trace=verbose)
    tool_call_log = tools_belt.call_log
    tools_belt.close()

    if verbose:
        print()

    bench = compute_agentic_benchmark(incident, case_file, history, ground_truth, model, tool_call_log)

    # persist for validate/compare (edges are a set of tuples -> list of pairs for JSON)
    save = {
        "incident": incident,
        "seed_alert": seed_alert,
        "case_file": {
            "raw_rows": case_file["raw_rows"],
            "discovered_nodes": case_file["discovered_nodes"],
            "discovered_edges": [list(e) for e in case_file["discovered_edges"]],
            "self_correction_log": case_file.get("self_correction_log", []),
        },
        "history": history,
        "agentic_benchmark": bench,
    }
    with open(_result_path(incident), "w", encoding="utf-8") as f:
        json.dump(save, f, default=str)

    print(render_table(bench))


def cmd_validate():
    from real_fixtures import load_ground_truth
    from score import score_nodes
    from validator import validate_investigation, one_sentence_summary, render_iqr_table
    from models import JudgeModel

    judge = JudgeModel()
    summaries, tables = [], []
    for incident in (134, 34):
        with open(_result_path(incident), encoding="utf-8") as f:
            saved = json.load(f)
        ground_truth, raw = load_ground_truth(incident)
        case_file = dict(saved["case_file"])
        case_file["discovered_edges"] = {tuple(e) for e in case_file["discovered_edges"]}
        node_score = score_nodes(list(case_file["discovered_nodes"].values()), ground_truth["nodes"])

        result = validate_investigation(case_file, saved["history"], ground_truth, raw, node_score, judge=judge)
        with open(_validator_path(incident), "w", encoding="utf-8") as f:
            json.dump(result, f, default=str)

        summaries.append(one_sentence_summary(result, incident))
        tables.append(render_iqr_table(result, incident))

    for s in summaries:
        print(s)
    print()
    for t in tables:
        print(t)
        print()


def cmd_compare():
    from comparator import compare_incidents
    with open(_result_path(134), encoding="utf-8") as f:
        r134 = json.load(f)
    with open(_result_path(34), encoding="utf-8") as f:
        r34 = json.load(f)
    with open(_validator_path(134), encoding="utf-8") as f:
        v134 = json.load(f)
    with open(_validator_path(34), encoding="utf-8") as f:
        v34 = json.load(f)

    result = compare_incidents(r134["agentic_benchmark"], v134, r34["agentic_benchmark"], v34)
    print(result["synthesis"])
    print(f"\n[usage] comparator: {result['judge_usage']['n_calls']} calls, ${result['judge_usage']['cost_usd']:.5f}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    command = sys.argv[1]
    flags = {a for a in sys.argv[2:] if a.startswith("-")}
    positional = [a for a in sys.argv[2:] if not a.startswith("-")]
    verbose = "--verbose" in flags or "-v" in flags

    if command == "check":
        cmd_check(int(positional[0]))
    elif command == "investigate":
        cmd_investigate(int(positional[0]), verbose=verbose)
    elif command == "validate":
        cmd_validate()
    elif command == "compare":
        cmd_compare()
    else:
        print(f"unknown command: {command}")
        sys.exit(1)
