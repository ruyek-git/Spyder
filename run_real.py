"""
Runs the Collector role against a REAL model (via OpenRouter) while every
other role stays exactly as in run.py -- same Goal-Guard, same Completeness
Checker, same Impact Analyst, same Forensic Soundness Agent, same Supervisor.
This is a deliberately separate, OPT-IN entry point: run.py itself must stay
zero-cost and network-free for anyone (a reviewer included) who just wants
to see the harness run.

Uses a cheap paid model (~$0.02-0.03/M tokens), not a :free one -- OpenRouter's
free-tier daily quota turned out to be shared account-wide, not per-key, and
was already exhausted by other automation sharing this account. A full
clean+noisy run costs a fraction of a cent; exact cost is printed at the end.

Requires OPENROUTER_API_KEY in graphgauntlet/.env (gitignored).
"""

from fixtures import build_incident, SEED_ALERT
from fleet import run_fleet
from score import score_findings
from models import OpenRouterModel


def main():
    real_collector = OpenRouterModel()
    print(f"[model] {real_collector.model} via OpenRouter\n")

    for realism in ("clean", "noisy"):
        print(f"=== {realism.upper()} ===")
        logs, ground_truth = build_incident(realism)
        result = run_fleet(logs, SEED_ALERT, real_collector)
        score = score_findings(result["findings"], ground_truth)

        print(f"  node F1={score['nodes']['f1']:.3f}  edge F1={score['edges']['f1']:.3f}")
        print(f"  collector steps: {result['n_collector_steps']}  Goal-Guard vetoes: {result['n_goal_guard_vetoes']}")
        print(f"  Completeness Checker: complete={result['completeness']['complete']}, missing={result['completeness']['missing_entities']}")
        print(f"  Forensic Soundness -- not examined: {result['forensic_result']['missing'] or 'none'}")
        print(f"  Supervisor: approved={result['verdict']['approved']} -- {result['verdict']['reason']}")
        print(f"  findings: {len(result['findings']['nodes'])} nodes, {len(result['findings']['edges'])} edges")
        print()

    print(f"[usage] {real_collector.n_calls} real API calls, "
          f"{real_collector.total_prompt_tokens} prompt + {real_collector.total_completion_tokens} completion tokens "
          f"-- ${real_collector.total_cost_usd:.5f} actual cost")


if __name__ == "__main__":
    main()
