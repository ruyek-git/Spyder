"""
Renders the real incident graphs (134, 34) to a self-contained HTML file,
using node positions already computed by networkx's spring_layout (a real
force-directed computation from the actual graph structure -- not a guessed
or hand-placed layout). This renderer itself is pure stdlib (no networkx
dependency at render time; that was a one-time layout-computation step).
"""

import json
import html

TYPE_COLOR = {
    "alert": "#d97706",
    "account": "#6fbf8f",
    "ip": "#d97a5f",
    "url": "#7aa2d9",
    "process": "#c77adf",
    "host": "#e0b84d",
    "file": "#8a8372",
    "mailbox": "#5fb8bf",
    "mailmessage": "#5f9bd9",
    "cloud-application": "#bf5f9b",
}
DEFAULT_COLOR = "#a7a190"


def _label_for(node):
    if node.get("type") == "alert":
        return node.get("name") or "?"
    return f"{node.get('node_type') or 'entity'}:{node.get('value')}"


def _short(label, n=28):
    return label if len(label) <= n else label[: n - 1] + "…"


def _color_for(node):
    if node.get("type") == "alert":
        return TYPE_COLOR["alert"]
    return TYPE_COLOR.get(node.get("node_type"), DEFAULT_COLOR)


def render_incident(layout, title, width=980, height=760, margin=60):
    nodes = layout["nodes"]
    edges = layout["edges"]

    xs = [n["x"] for n in nodes]
    ys = [n["y"] for n in nodes]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)

    def sx(x):
        return margin + (x - min_x) / (max_x - min_x or 1) * (width - 2 * margin)

    def sy(y):
        return margin + (y - min_y) / (max_y - min_y or 1) * (height - 2 * margin)

    pos = {n["id"]: (sx(n["x"]), sy(n["y"])) for n in nodes}

    parts = [f'<div class="incident-panel"><h2>{html.escape(title)}</h2>',
             f'<div class="meta">{len(nodes)} nodes &middot; {len(edges)} edges &middot; real graph, force-directed layout (networkx spring_layout, seed=42)</div>',
             f'<svg viewBox="0 0 {width} {height}" class="graph-svg" role="img">',
             f'<title>{html.escape(title)} incident graph</title>']

    for e in edges:
        if e["source"] in pos and e["target"] in pos:
            x1, y1 = pos[e["source"]]
            x2, y2 = pos[e["target"]]
            parts.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" class="edge" />')

    for n in nodes:
        x, y = pos[n["id"]]
        label = _label_for(n)
        color = _color_for(n)
        is_alert = n.get("type") == "alert"
        r = 10 if is_alert else 6
        cls = "node-alert" if is_alert else "node-entity"
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" class="{cls}" style="fill:{color}">'
                     f'<title>{html.escape(label)}</title></circle>')
        parts.append(f'<text x="{x:.1f}" y="{y - r - 5:.1f}" class="node-label">{html.escape(_short(label))}</text>')

    parts.append("</svg></div>")
    return "".join(parts)


CSS = """
:root {
  --paper:#17181b; --ink:#ece8de; --ink-secondary:#a7a190; --rule:#33322d; --card:#1c1d20;
}
* { box-sizing: border-box; }
body { background:var(--paper); color:var(--ink); font-family:-apple-system,"Segoe UI",sans-serif; margin:0; padding:32px 20px 80px; }
h1 { font-size:1.4rem; border-bottom:2px solid var(--ink); padding-bottom:12px; }
.incident-panel { background:var(--card); border:1px solid var(--rule); border-radius:8px; padding:18px; margin:20px 0; }
.incident-panel h2 { margin:0 0 4px; font-size:1.1rem; }
.meta { color:var(--ink-secondary); font-size:0.8rem; margin-bottom:10px; font-family:ui-monospace,monospace; }
.graph-svg { width:100%; height:auto; background:#101113; border-radius:6px; }
.edge { stroke:#4a4842; stroke-width:1; }
.node-alert { stroke:#17181b; stroke-width:1.5; }
.node-entity { stroke:#17181b; stroke-width:1; }
.node-label { fill:#c9c4b6; font-size:9px; font-family:ui-monospace,monospace; text-anchor:middle; }
.legend { display:flex; flex-wrap:wrap; gap:14px; margin:16px 0 0; font-size:0.8rem; }
.legend span { display:inline-flex; align-items:center; gap:6px; }
.legend i { width:12px; height:12px; border-radius:50%; display:inline-block; }
"""


def build_page(incidents):
    """incidents: list of (layout_dict, title) tuples, in display order."""
    legend_items = "".join(
        f'<span><i style="background:{c}"></i>{k}</span>' for k, c in TYPE_COLOR.items()
    )
    body = (
        "<h1>Incident graphs</h1>"
        f'<div class="legend">{legend_items}</div>'
        + "".join(render_incident(layout, title) for layout, title in incidents)
    )
    return f"<!doctype html><html><head><meta charset='utf-8'><title>Incident Graphs</title><style>{CSS}</style></head><body>{body}</body></html>"


if __name__ == "__main__":
    import sys

    incident_ids = sys.argv[1:] or ["134", "34"]
    incidents = []
    for iid in incident_ids:
        with open(f"incident_{iid}_layout.json", encoding="utf-8") as f:
            incidents.append((json.load(f), f"Incident {iid}"))

    html_out = build_page(incidents)
    with open("incident_graphs.html", "w", encoding="utf-8") as f:
        f.write(html_out)
    print(f"wrote incident_graphs.html for incidents: {', '.join(incident_ids)}")
