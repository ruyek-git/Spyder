"""
Extracts one incident's ground-truth graph from SecRL's own AlertGraph
graphml export into the JSON schema real_fixtures.py expects, and computes
a force-directed layout for render_incident_graphs.py.

Needs networkx -- a one-time extraction dependency, not a runtime one for
the rest of Spyder (pip install networkx, or run this inside SecRL's own
venv which already has it).

Usage:
    python extract_incident.py <path/to/incident_N.graphml> <incident_number>

This writes incident_<N>_graph.json (used by real_fixtures.py for scoring)
and incident_<N>_layout.json (used by render_incident_graphs.py). Both are
gitignored -- they're your own extracted data, not something to commit.

Attribute mapping below assumes your graphml nodes already carry the same
flat attributes ExCyTIn's own AlertGraph construction uses: `type`
("alert" or "entity"), and for alerts `name`/`description`/`entry`; for
entities `node_type`/`value`/`identifier_fields`. If your SecRL export
names these differently, run `python -c "import networkx as nx; G =
nx.read_graphml('your.graphml'); print(dict(list(G.nodes(data=True))[0]))"`
first to see your actual attribute names and adjust ATTR mapping below.
"""

import json
import sys

try:
    import networkx as nx
except ImportError:
    print("This script needs networkx: pip install networkx")
    sys.exit(1)


def extract_graph(graphml_path):
    G = nx.read_graphml(graphml_path)
    nodes = []
    for node_id, attrs in G.nodes(data=True):
        node = {"id": node_id, "type": attrs.get("type", "entity")}
        if node.get("type") == "alert":
            node["name"] = attrs.get("name", "")
            node["description"] = attrs.get("description", "")
            node["entry"] = attrs.get("entry", "")
        else:
            node["node_type"] = attrs.get("node_type", "entity")
            node["value"] = attrs.get("value", "")
            node["identifier_fields"] = attrs.get("identifier_fields", "")
        nodes.append(node)

    edges = [{"source": u, "target": v} for u, v in G.edges()]
    return {"nodes": nodes, "edges": edges}, G


def compute_layout(graph, G, seed=42):
    pos = nx.spring_layout(G, seed=seed)
    nodes = []
    for n in graph["nodes"]:
        x, y = pos[n["id"]]
        nodes.append({**n, "x": float(x), "y": float(y)})
    return {"nodes": nodes, "edges": graph["edges"]}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    graphml_path, incident = sys.argv[1], sys.argv[2]

    graph, G = extract_graph(graphml_path)
    with open(f"incident_{incident}_graph.json", "w", encoding="utf-8") as f:
        json.dump(graph, f)
    print(f"wrote incident_{incident}_graph.json -- {len(graph['nodes'])} nodes, {len(graph['edges'])} edges")

    layout = compute_layout(graph, G)
    with open(f"incident_{incident}_layout.json", "w", encoding="utf-8") as f:
        json.dump(layout, f)
    print(f"wrote incident_{incident}_layout.json")

    print(f"\nNext: add incident {incident} to INCIDENT_REGISTRY in real_fixtures.py "
          f"with its live DB port and a seed_search string, then run "
          f"`python render_incident_graphs.py` to render the graph.")
