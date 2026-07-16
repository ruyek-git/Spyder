"""
Runs {rule floor, fleet with a weak Collector, fleet with a strong Collector}
against {clean, noisy} variants of the same incident, scores each against the
ground-truth graph, and renders the matrix. Zero API calls -- everything here
runs on deterministic FakeModel scripts.
"""

from fixtures import build_incident, SEED_ALERT
from fleet import run_fleet
from baseline import rule_baseline
from models import fake_collector_strong, fake_collector_weak
from score import score_findings, self_test
from matrix import render_matrix
from report import render_report


def main():
    _, gt_for_selftest = build_incident("clean")
    self_test(gt_for_selftest)
    print("[self-test] ground-truth-vs-ground-truth F1 = 1.0 on nodes and edges -- canonicalization contract OK\n")

    results = {}
    for realism in ("clean", "noisy"):
        logs, ground_truth = build_incident(realism)
        results[realism] = {}

        floor_findings = rule_baseline(logs)
        results[realism]["rule_baseline"] = {
            "score": score_findings(floor_findings, ground_truth),
            "findings": floor_findings,
        }

        for name, script in (("fleet_weak", fake_collector_weak), ("fleet_strong", fake_collector_strong)):
            fleet_result = run_fleet(logs, SEED_ALERT, script)
            results[realism][name] = {
                "score": score_findings(fleet_result["findings"], ground_truth),
                "findings": fleet_result["findings"],
                "fleet": fleet_result,
            }

    render_matrix(results)
    report_path = render_report(results)
    print(f"\n[report] wrote {report_path} -- open it in a browser")

    # Validity gate: on clean data, careful and careless collection can look
    # identical (nothing to trip either one up) -- but the fleet must never
    # score BELOW the floor, and under real noise the ordering must be strict.
    # This assertion is the eval's self-check; if it ever fails, trust
    # nothing else this run printed.
    clean_strong = results["clean"]["fleet_strong"]["score"]["edges"]["f1"]
    clean_weak = results["clean"]["fleet_weak"]["score"]["edges"]["f1"]
    clean_floor = results["clean"]["rule_baseline"]["score"]["edges"]["f1"]
    assert clean_strong >= clean_weak >= clean_floor, "validity gate failed on clean case"

    noisy_strong = results["noisy"]["fleet_strong"]["score"]["edges"]["f1"]
    noisy_weak = results["noisy"]["fleet_weak"]["score"]["edges"]["f1"]
    noisy_floor = results["noisy"]["rule_baseline"]["score"]["edges"]["f1"]
    assert noisy_strong > noisy_weak > noisy_floor, "validity gate failed on noisy case -- eval does not discriminate under realistic noise"

    print("\n[validity gate] strong >= weak >= floor (clean), strong > weak > floor (noisy) -- OK")


if __name__ == "__main__":
    main()
