"""
Self-contained, dependency-free HTML report -- pure presentation layer over
the exact `results` dict run.py already computes. No new logic, no new
dependencies (stdlib string templating + inline SVG only): proof, not just a
claim, that presentation is decoupled from computation in this codebase.
"""

import hashlib
import math

# Canvas is 1000x900 (see _graph_svg's viewBox) -- the layout below is sized
# to that, not assumed square. Hand-placed positions for the true incident's
# 8 ground-truth nodes: known, fixed structure, so a real layout algorithm
# would be overkill here.
_CORE_POS = {
    "user:j.mercer": (430, 400),
    "alert:off_hours_vpn_logon": (680, 260),
    "device:USB-7741": (680, 400),
    "process:7z.exe": (430, 560),
    "file:client_list.csv": (200, 620),
    "file:Q3_roadmap.xlsx": (430, 680),
    "dest:personal_gmail": (680, 560),
    "dest:dropbox_upload": (680, 660),
}
_CENTER = (430, 400)
_VIEWBOX = (1000, 900)
_MARGIN = 30
# Max radius that still keeps a point within the viewBox on every axis, given
# the ring is a circle (same radius on x and y) centered at _CENTER.
_MAX_RADIUS = min(
    _CENTER[0] - _MARGIN, _VIEWBOX[0] - _CENTER[0] - _MARGIN,
    _CENTER[1] - _MARGIN, _VIEWBOX[1] - _CENTER[1] - _MARGIN,
)


def _node_pos(node_id, seen_extra):
    if node_id in _CORE_POS:
        return _CORE_POS[node_id]
    if node_id in seen_extra:
        return seen_extra[node_id]
    # Deterministic (hashlib, not hash()) ring placement for any node outside
    # the known core -- almost always a false positive dragged in by a
    # careless collection strategy, so scattering it around the periphery is
    # also an honest visual: the noise sits outside the true incident's shape.
    # Radius is capped at _MAX_RADIUS so every point stays on-canvas.
    digest = int(hashlib.md5(node_id.encode()).hexdigest(), 16)
    angle = (digest % 360) * 3.14159265 / 180
    radius = _MAX_RADIUS * (0.75 + 0.25 * ((digest % 4) / 3))
    x = _CENTER[0] + radius * math.cos(angle)
    y = _CENTER[1] + radius * math.sin(angle)
    pos = (round(x), round(y))
    seen_extra[node_id] = pos
    return pos


def _short_label(node_id):
    _, _, value = node_id.partition(":")
    return value if len(value) <= 22 else value[:19] + "..."


def _graph_svg(findings, ground_truth):
    gt_edges = {(e["src"].lower(), e["dst"].lower(), e["relation"].lower()) for e in ground_truth["edges"]}
    gt_nodes = {n["id"].lower() for n in ground_truth["nodes"]}
    pred_edges = {(e["src"].lower(), e["dst"].lower(), e["relation"].lower()): e for e in findings["edges"]}

    seen_extra = {}
    all_node_ids = set()
    for e in findings["edges"]:
        all_node_ids.add(e["src"])
        all_node_ids.add(e["dst"])
    for n in ground_truth["nodes"]:
        all_node_ids.add(n["id"])

    positions = {nid: _node_pos(nid, seen_extra) for nid in all_node_ids}

    parts = [f'<svg viewBox="0 0 {_VIEWBOX[0]} {_VIEWBOX[1]}" xmlns="http://www.w3.org/2000/svg" class="graph-svg">']

    # Ground-truth edges never recovered (false negatives) -- dashed grey, drawn first (background layer)
    pred_keys = set(pred_edges.keys())
    for e in ground_truth["edges"]:
        key = (e["src"].lower(), e["dst"].lower(), e["relation"].lower())
        if key not in pred_keys:
            x1, y1 = positions.get(e["src"], _CENTER)
            x2, y2 = positions.get(e["dst"], _CENTER)
            parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" class="edge-fn" />')

    # Predicted edges -- green if true positive, red if false positive
    for e in findings["edges"]:
        key = (e["src"].lower(), e["dst"].lower(), e["relation"].lower())
        cls = "edge-tp" if key in gt_edges else "edge-fp"
        x1, y1 = positions.get(e["src"], _CENTER)
        x2, y2 = positions.get(e["dst"], _CENTER)
        parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" class="{cls}" />')

    for nid, (x, y) in positions.items():
        is_gt = nid.lower() in gt_nodes
        cls = "node-core" if is_gt else "node-fp"
        parts.append(f'<circle cx="{x}" cy="{y}" r="9" class="{cls}" />')
        parts.append(f'<text x="{x}" y="{y - 16}" class="node-label">{_short_label(nid)}</text>')

    parts.append("</svg>")
    return "".join(parts)


def _bar(label, clean_f1, noisy_f1, max_width=260):
    delta = clean_f1 - noisy_f1
    return f'''
    <div class="deltabar-row">
      <div class="deltabar-label">{label}</div>
      <div class="deltabar-track">
        <div class="deltabar-fill deltabar-clean" style="width:{clean_f1*max_width:.0f}px"></div>
      </div>
      <div class="deltabar-track">
        <div class="deltabar-fill deltabar-noisy" style="width:{noisy_f1*max_width:.0f}px"></div>
      </div>
      <div class="deltabar-delta">&Delta; {delta:+.3f}</div>
    </div>'''


def _oversight_block(realism, name, label, fleet):
    missing = fleet["forensic_result"]["missing"]
    missing_str = ", ".join(missing) if missing else "none"
    return f'''
    <div class="oversight-card">
      <div class="oversight-title">[{realism}] {label}</div>
      <dl>
        <dt>Goal-Guard vetoes</dt><dd>{fleet['n_goal_guard_vetoes']}</dd>
        <dt>Completeness Checker</dt><dd>complete={fleet['completeness']['complete']}, missing={fleet['completeness']['missing_entities']}</dd>
        <dt>Forensic Soundness -- not examined</dt><dd>{missing_str}</dd>
        <dt>Supervisor verdict</dt><dd>approved={fleet['verdict']['approved']} &mdash; {fleet['verdict']['reason']}</dd>
      </dl>
    </div>'''


COL_LABELS = {"rule_baseline": "Rule Floor", "fleet_weak": "Fleet (weak Collector)", "fleet_strong": "Fleet (strong Collector)"}
COL_ORDER = ["rule_baseline", "fleet_weak", "fleet_strong"]

CSS = """
:root {
  --paper:#17181b; --ink:#ece8de; --ink-secondary:#a7a190; --rule:#33322d;
  --accent:#d98f42; --tp:#6fbf8f; --fp:#d97a5f; --fn:#5b5850; --card:#1c1d20;
}
* { box-sizing: border-box; }
body { background:var(--paper); color:var(--ink); font-family:-apple-system,"Segoe UI",sans-serif; margin:0; padding:40px 24px 80px; }
.wrap { max-width:1040px; margin:0 auto; }
h1 { font-size:1.6rem; border-bottom:2px solid var(--ink); padding-bottom:14px; }
h2 { font-size:1.1rem; margin-top:48px; border-bottom:1px solid var(--rule); padding-bottom:8px; }
table { border-collapse:collapse; width:100%; margin:16px 0; font-variant-numeric:tabular-nums; }
th, td { border-bottom:1px solid var(--rule); padding:8px 14px 8px 0; text-align:left; }
th { color:var(--ink-secondary); font-size:0.78rem; text-transform:uppercase; letter-spacing:0.04em; }
td.num, th.num { text-align:right; padding-right:20px; }
.graph-panel { display:grid; grid-template-columns:repeat(3,1fr); gap:16px; margin:16px 0; }
@media (max-width:900px) { .graph-panel { grid-template-columns:1fr; } }
.graph-card { background:var(--card); border:1px solid var(--rule); border-radius:6px; padding:12px; }
.graph-card h3 { font-size:0.85rem; margin:0 0 8px; color:var(--ink-secondary); font-weight:600; }
.graph-svg { width:100%; height:auto; }
.node-core { fill:var(--ink); stroke:var(--paper); stroke-width:2; }
.node-fp { fill:var(--fp); stroke:var(--paper); stroke-width:2; }
.node-label { fill:var(--ink-secondary); font-size:12px; text-anchor:middle; font-family:ui-monospace,monospace; }
.edge-tp { stroke:var(--tp); stroke-width:2.5; }
.edge-fp { stroke:var(--fp); stroke-width:2.5; }
.edge-fn { stroke:var(--fn); stroke-width:1.5; stroke-dasharray:5 4; }
.legend { display:flex; gap:20px; font-size:0.82rem; color:var(--ink-secondary); margin-top:8px; }
.legend span::before { content:"\\2014\\2014"; margin-right:6px; }
.legend .tp::before { color:var(--tp); } .legend .fp::before { color:var(--fp); } .legend .fn::before { color:var(--fn); }
.deltabar-row { display:grid; grid-template-columns:200px 1fr 1fr 90px; align-items:center; gap:10px; margin:8px 0; font-size:0.85rem; }
.deltabar-track { background:var(--card); border-radius:3px; height:14px; position:relative; }
.deltabar-fill { height:100%; border-radius:3px; }
.deltabar-clean { background:var(--tp); } .deltabar-noisy { background:var(--accent); }
.deltabar-delta { text-align:right; font-variant-numeric:tabular-nums; color:var(--accent); }
.oversight-grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
@media (max-width:700px) { .oversight-grid { grid-template-columns:1fr; } }
.oversight-card { background:var(--card); border:1px solid var(--rule); border-radius:6px; padding:14px 16px; }
.oversight-title { font-family:ui-monospace,monospace; font-size:0.8rem; color:var(--accent); margin-bottom:8px; }
dl { margin:0; font-size:0.85rem; }
dt { color:var(--ink-secondary); margin-top:6px; }
dd { margin:0 0 0 0; }
footer { margin-top:50px; padding-top:16px; border-top:1px solid var(--rule); font-size:0.75rem; color:var(--ink-secondary); font-family:ui-monospace,monospace; }
"""


def render_report(results, path="report.html"):
    matrix_rows = ""
    for realism in ("clean", "noisy"):
        cells = "".join(
            f'<td class="num">{results[realism][c]["score"]["nodes"]["f1"]:.3f} / {results[realism][c]["score"]["edges"]["f1"]:.3f}</td>'
            for c in COL_ORDER
        )
        matrix_rows += f"<tr><th>{realism}</th>{cells}</tr>"

    _, gt_noisy = _get_gt(results, "noisy")
    graph_cards = ""
    for c in COL_ORDER:
        findings = results["noisy"][c]["findings"]
        svg = _graph_svg(findings, gt_noisy)
        graph_cards += f'<div class="graph-card"><h3>{COL_LABELS[c]} &mdash; noisy</h3>{svg}</div>'

    bars = "".join(
        _bar(COL_LABELS[c], results["clean"][c]["score"]["edges"]["f1"], results["noisy"][c]["score"]["edges"]["f1"])
        for c in COL_ORDER
    )

    oversight = ""
    for realism in ("clean", "noisy"):
        for name in ("fleet_weak", "fleet_strong"):
            oversight += _oversight_block(realism, name, COL_LABELS[name], results[realism][name]["fleet"])

    html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>GraphGauntlet -- Reconstruction Report</title>
<style>{CSS}</style></head><body><div class="wrap">
<h1>GraphGauntlet &mdash; Reconstruction Report</h1>

<h2>Reconstruction matrix (node F1 / edge F1)</h2>
<table>
<tr><th></th><th class="num">{COL_LABELS['rule_baseline']}</th><th class="num">{COL_LABELS['fleet_weak']}</th><th class="num">{COL_LABELS['fleet_strong']}</th></tr>
{matrix_rows}
</table>

<h2>Reconstructed graph vs. ground truth (noisy case)</h2>
<div class="graph-panel">{graph_cards}</div>
<div class="legend"><span class="tp">true positive</span><span class="fp">false positive</span><span class="fn">missed (false negative)</span></div>

<h2>Realism gap (edge F1, clean vs. noisy)</h2>
{bars}

<h2>Oversight layers at work</h2>
<div class="oversight-grid">{oversight}</div>

<footer>Generated by report.py from the same results dict run.py computes -- zero new logic, zero new dependencies.</footer>
</div></body></html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


def _get_gt(results, realism):
    # ground truth isn't stored directly in results; reconstruct via fixtures
    from fixtures import build_incident
    return build_incident(realism)
