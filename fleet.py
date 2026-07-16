"""
Orchestrates all 8 roles into one investigation: Goal-Guard gates the
Collector in real time, Completeness Checker verifies entity-graph coverage,
Impact Analyst characterizes relations, Timeline Builder orders events, the
Forensic Soundness Agent keeps the audit ledger and checks methodology
coverage, Summarizer produces the structured findings, and the Supervisor
reviews the whole thing at the end and can force a redo.

All 8 roles run in every configuration -- what varies between "strong" and
"weak" runs is only the Collector's own investigative strategy.
"""

from tools import ToolBelt
from reasoning_agents import run_collector, run_impact_analyst, build_ledger, run_forensic_soundness, run_supervisor
from mechanical import completeness_checker, timeline_builder, summarizer
from fixtures import FORENSIC_CHECKLIST
from models import fake_goal_guard, fake_impact_analyst, fake_forensic_soundness, fake_supervisor


def run_fleet(logs, seed_alert, collector_script, max_redo=0,
              goal_guard_script=fake_goal_guard,
              impact_script=fake_impact_analyst,
              forensic_script=fake_forensic_soundness,
              supervisor_script=fake_supervisor):
    checklist = FORENSIC_CHECKLIST[seed_alert["incident_type"]]
    attempts_log = []

    for attempt in range(max_redo + 1):
        tools_belt = ToolBelt(logs)
        case_file, collector_history = run_collector(tools_belt.as_dict(), seed_alert, collector_script, goal_guard_script)

        completeness = completeness_checker(case_file, seed_alert)
        edges = run_impact_analyst(case_file, impact_script)
        timeline = timeline_builder(case_file)
        ledger = build_ledger(case_file)
        forensic_result = run_forensic_soundness(ledger, checklist, forensic_script)
        findings = summarizer(edges, timeline)
        verdict = run_supervisor(findings, ledger, forensic_result, seed_alert, supervisor_script)

        n_vetoes = sum(1 for h in collector_history if h.get("goal_guard") and not h["goal_guard"]["approved"])

        attempt_record = {
            "attempt": attempt + 1,
            "completeness": completeness,
            "forensic_result": forensic_result,
            "verdict": verdict,
            "n_goal_guard_vetoes": n_vetoes,
            "n_collector_steps": len(collector_history),
        }
        attempts_log.append(attempt_record)

        if verdict["approved"] or attempt == max_redo:
            return {
                "findings": findings,
                "completeness": completeness,
                "ledger": ledger,
                "forensic_result": forensic_result,
                "verdict": verdict,
                "n_goal_guard_vetoes": n_vetoes,
                "n_collector_steps": len(collector_history),
                "attempts": attempts_log,
            }

    raise AssertionError("unreachable")  # loop always returns on attempt == max_redo
