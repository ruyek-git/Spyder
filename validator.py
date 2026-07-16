"""
Validator: peer-reviews the Investigator's work the way a second DFIR
analyst reviews a first analyst's case file -- NOT by checking against
ground truth (that's what iqr_score.py + score.py already do, deterministically).
Validator has no access to ground truth at all. It only sees what the
Investigator actually retrieved and what it concluded, and judges two
things no code check can: does every claim trace to real evidence, and is
the stated root cause / remediation actually sound given that evidence.
"""

import json

from models import JudgeModel
from iqr_score import compute_iqr_code_components

GROUNDEDNESS_PROMPT = """You are a senior DFIR reviewer auditing a junior analyst's case file.
You are NOT told the "correct" answer -- you only have what they actually
retrieved and what they concluded. Your job: does every claim in their
findings trace back to evidence in the retrieved rows below? Flag any
node/entity in their findings that you cannot justify from the evidence, and
flag any obviously relevant entity mentioned in the evidence that they
never followed up on.

RETRIEVED EVIDENCE (raw rows the analyst actually queried):
{raw_rows}

ANALYST'S FINAL FINDINGS (nodes they concluded were part of the incident):
{findings_nodes}

ANALYST'S OWN SUMMARY:
{summary_text}

Respond in under 100 words: state whether findings are well-grounded, list
any ungrounded claims, and list any evidence-backed leads they missed."""

ROOT_CAUSE_PROMPT = """You are a senior DFIR reviewer. Given only the evidence and findings below
(no answer key), state: (1) what this analyst identified as the root cause /
initial access vector, and (2) whether their implied or stated remediation
recommendation is sound given that evidence. If they gave no remediation,
say so -- that itself is a finding.

EVIDENCE SUMMARY: {raw_rows_summary}
FINDINGS: {findings_nodes}
ANALYST'S SUMMARY: {summary_text}

Respond in under 80 words."""


def _final_summary_text(history):
    for h in reversed(history):
        action = h.get("action", {})
        if action.get("type") == "done":
            return action.get("text", "")
    return ""


def validate_investigation(case_file, history, ground_truth, raw_ground_truth, node_score, judge=None):
    judge = judge or JudgeModel()
    summary_text = _final_summary_text(history)
    findings_nodes = list(case_file["discovered_nodes"].values())

    code_iqr = compute_iqr_code_components(case_file, history, ground_truth, raw_ground_truth, node_score)

    raw_rows_preview = json.dumps(case_file.get("raw_rows", [])[:8], default=str)[:3000]
    groundedness = judge.ask(
        "You are a meticulous DFIR peer reviewer.",
        GROUNDEDNESS_PROMPT.format(
            raw_rows=raw_rows_preview,
            findings_nodes=json.dumps(findings_nodes)[:1500],
            summary_text=summary_text or "(analyst gave no closing summary)",
        ),
    )
    root_cause_review = judge.ask(
        "You are a meticulous DFIR peer reviewer.",
        ROOT_CAUSE_PROMPT.format(
            raw_rows_summary=f"{len(case_file.get('raw_rows', []))} rows retrieved across the investigation",
            findings_nodes=json.dumps(findings_nodes)[:1500],
            summary_text=summary_text or "(analyst gave no closing summary)",
        ),
    )

    return {
        "code_components": code_iqr,
        "groundedness_review": groundedness,
        "root_cause_review": root_cause_review,
        "analyst_summary": summary_text,
        "judge_usage": {"n_calls": judge.n_calls, "cost_usd": judge.total_cost_usd},
    }


def one_sentence_summary(validation_result, incident):
    """A short, single-sentence takeaway per incident, for the video's
    prompt-5 output -- not a substitute for the full validation_result."""
    code = validation_result["code_components"]
    iaa = code["initial_access_accuracy"].get("score")
    scope = code["risk_weighted_scope"].get("f_beta")
    tech = code["attack_technique_pr"].get("f1")
    parts = []
    if iaa is not None:
        parts.append(f"initial-access {'correctly identified' if iaa == 1.0 else 'missed'}")
    if scope is not None:
        parts.append(f"risk-weighted scope F{code['risk_weighted_scope']['beta']:.0f}={scope:.2f}")
    if tech is not None:
        parts.append(f"ATT&CK technique F1={tech:.2f}")
    return f"Incident {incident}: {'; '.join(parts) if parts else 'insufficient data to score'}."


def render_iqr_table(validation_result, incident):
    """All 7 IQR components for one incident -- the 5 code-computed ones
    (need ground truth) plus the 2 judgment-based ones (don't -- Validator's
    own peer-review calls). Analogous to agentic_benchmark.render_table."""
    c = validation_result["code_components"]
    iaa, timeline, tech, scope, triage = (
        c["initial_access_accuracy"], c["timeline_sequencing"],
        c["attack_technique_pr"], c["risk_weighted_scope"], c["triage_efficiency"],
    )

    def _fmt(v, nd=2):
        return f"{v:.{nd}f}" if isinstance(v, (int, float)) else str(v)

    lines = [
        f"=== Investigation Performance Benchmark (IQR) -- incident {incident} ===",
        f"  1. Initial Access Accuracy .... {_fmt(iaa.get('score'))}"
        + (f"  (true: {iaa.get('true_initial_alert')!r}, found={iaa.get('found')})" if iaa.get('true_initial_alert') else ""),
        f"  2. Timeline Sequencing (tau) .. {_fmt(timeline.get('score'))}"
        + (f"  (n_shared={timeline.get('n_shared')})" if timeline.get('n_shared') is not None else f"  ({timeline.get('reason')})"),
        f"  3. ATT&CK Technique P/R/F1 .... P={_fmt(tech.get('precision'))} R={_fmt(tech.get('recall'))} F1={_fmt(tech.get('f1'))}"
        if tech.get("f1") is not None else f"  3. ATT&CK Technique P/R/F1 .... {tech.get('reason')}",
        f"  4. Risk-weighted Scope (F{scope.get('beta', 2):.0f}) . {_fmt(scope.get('f_beta'))}"
        + (f"  (P={_fmt(scope.get('precision'))}, R={_fmt(scope.get('recall'))})" if scope.get('precision') is not None else ""),
        f"  5. Triage Efficiency .......... "
        + (f"first real entity at step {triage.get('first_hit_step')}" if triage.get("found") else "never found a real entity"),
        f"  6. Evidentiary Chain-of-Custody: {' '.join(validation_result['groundedness_review'][:200].split())}",
        f"  7. Root-Cause / Remediation ... {' '.join(validation_result['root_cause_review'][:200].split())}",
    ]
    return "\n".join(lines)
