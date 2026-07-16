"""
Comparator: purely observational cross-incident synthesis. Takes both
incidents' Agentic Performance Benchmark (F1/cost/coverage) and Investigation
Performance Benchmark (IQR) results and produces the actual research finding
-- does the same agent, same model, hold up consistently across a genuinely
different incident type, or is there a real capability gap? No authority to
redo anything -- it reports, it doesn't act.
"""

import json

from models import JudgeModel

COMPARE_PROMPT = """You are a research analyst synthesizing a cross-incident benchmark. The
SAME investigator agent (same model, same tools, same prompt template) was
run once on each of two structurally different real incidents. Do not
re-derive scores -- they're given below. Your job is synthesis only:
identify whether performance is consistent across incident type, or whether
there's a real capability gap, and name a plausible reason grounded in what
differs between the two incidents (structural density, entity types
involved, table families needed).

INCIDENT A (134 -- BEC / identity-and-email-centric):
Agentic Benchmark: {agentic_a}
Investigation Benchmark (IQR): {iqr_a}

INCIDENT B (34 -- ransomware precursor / endpoint-centric):
Agentic Benchmark: {agentic_b}
Investigation Benchmark (IQR): {iqr_b}

Write a findings summary in under 150 words: (1) the headline consistency-
or-gap finding, (2) the single most notable divergence between the two
incidents' results, (3) one caveat about sample size (N=1 per incident --
illustrative, not statistically robust)."""


def compare_incidents(agentic_a, iqr_a, agentic_b, iqr_b, judge=None):
    judge = judge or JudgeModel()
    synthesis = judge.ask(
        "You are an impartial research analyst. You report findings; you do not have authority to redo or override anything.",
        COMPARE_PROMPT.format(
            agentic_a=json.dumps(agentic_a, default=str)[:1200],
            iqr_a=json.dumps(iqr_a.get("code_components", {}), default=str)[:1200],
            agentic_b=json.dumps(agentic_b, default=str)[:1200],
            iqr_b=json.dumps(iqr_b.get("code_components", {}), default=str)[:1200],
        ),
    )
    return {
        "synthesis": synthesis,
        "judge_usage": {"n_calls": judge.n_calls, "cost_usd": judge.total_cost_usd},
    }
