# Spyder

A DFIR-agent investigation and evaluation harness, built on top of
[ExCyTIn-Bench](https://github.com/microsoft/SecRL) (arXiv:2507.14201)'s
log &rarr; investigation-graph &rarr; graph-anchored scoring approach.

Three agents investigate a real security incident and are scored two
different ways:

- **Investigator** &mdash; a live LLM (via OpenRouter) issues real, read-only
  SQL against a real incident database, with up to 2 self-correction passes.
- **Validator** &mdash; peer-reviews the Investigator's case file the way a
  second analyst would: no access to ground truth, only judges whether every
  claim traces to actual retrieved evidence.
- **Comparator** &mdash; synthesizes findings across incidents.

Every investigation's output is scored by two independent benchmarks: the
**Agentic Performance Benchmark** (fully code-computed &mdash; node/edge
P/R/F1, cost, tokens, F1 per dollar, table coverage) and the
**Investigation Performance Benchmark / IQR** (5 code-computed DFIR-
methodology metrics, grounded in NIST SP 800-61, plus 2 components that are
the Validator's own ground-truth-free judgment &mdash; chain-of-custody and
root-cause soundness).

**This repo ships no incident data.** Bring your own ExCyTIn database and
your own API key &mdash; see setup below.

## Screenshots

The live dashboard (`dashboard_server.py`), from an actual run against real
ExCyTIn incident data:

**Prompts & results** &mdash; the 6 demo prompts with real output, including
the Agentic Performance Benchmark table:
![Prompts and results](screenshots/prompts-and-results.png)

**Incident graphs** &mdash; real force-directed graphs (networkx
spring_layout) over the actual incident ground truth:
![Incident graphs](screenshots/incident-graphs.png)

**Live console** &mdash; click a prompt, watch the real investigation run:
real SQL queries, real row counts, the model's own reasoning, streamed live:
![Live console](screenshots/live-console.png)

**Investigation Benchmark (IQR)** &mdash; the Validator's 7-component peer
review, including the 2 judgment-based components:
![IQR benchmark table](screenshots/prompts-and-results-iqr.png)

## Quick start (zero setup, zero cost)

A deterministic synthetic demo needs nothing &mdash; no database, no API
key, no dependencies beyond the Python 3.10+ standard library:

```
python run.py
```

Runs a hand-authored insider-threat incident through a rule-based floor and
weak/strong scripted agents, and reports the realism-gap (clean vs. noisy
telemetry) finding. This validates the scoring logic works before you touch
any real infrastructure.

## Real mode: bring your own ExCyTIn data

1. **Stand up SecRL.** Clone [microsoft/SecRL](https://github.com/microsoft/SecRL)
   and follow its own instructions to get at least one incident's MySQL
   container running (Docker, `mysql:9.0` images, one container per
   incident). Note the host port it's mapped to.

2. **Get an incident's ground-truth graph.** SecRL's own graph-construction
   pipeline (AlertGraph) produces a `.graphml` file per incident. Extract it
   into the JSON schema this repo uses:

   ```
   pip install networkx
   python extract_incident.py path/to/incident_N.graphml N
   ```

   This writes `incident_N_graph.json` (ground truth for scoring) and
   `incident_N_layout.json` (for the graph visualizer). Both are gitignored
   &mdash; they're your own extracted data, not something to commit.

3. **Register your incident.** Edit `INCIDENT_REGISTRY` in `real_fixtures.py`
   &mdash; set the port your Docker container maps to, and a `seed_search`
   string that matches one of the incident's real alert names.

4. **Set your API key.** Copy `.env.example` to `.env` and add your own
   `OPENROUTER_API_KEY` ([openrouter.ai](https://openrouter.ai)). Any
   OpenAI-compatible tool-calling model works &mdash; see `models.py`.

5. **Install the one real dependency:**

   ```
   pip install mysql-connector-python
   ```

6. **Run it:**

   ```
   python demo.py check <incident>
   python demo.py investigate <incident> --verbose
   python demo.py validate
   python demo.py compare
   ```

   `investigate`/`validate`/`compare` persist their results to
   `results_<incident>.json` / `validator_<incident>.json` between steps
   (also gitignored).

## Optional: live dashboard

A small local web app: architecture diagrams, your incident graphs, the 6
demo prompts, and a live console that runs real commands against your setup
and streams the output as it happens.

```
python dashboard_server.py
```

Binds to `127.0.0.1` by default (localhost only) with HTTP Basic Auth &mdash;
credentials print to the console on startup (set `SPYDER_USER`/`SPYDER_PASS`
to choose your own). To expose it beyond localhost, set `SPYDER_HOST=0.0.0.0`
&mdash; only do this on a network you trust, it's plain HTTP.

## Optional: MCP server

`mcp_server.py` exposes the same read-only SQL tool belt the Investigator
uses over the [Model Context Protocol](https://modelcontextprotocol.io), so
any MCP client (Claude Desktop, Claude Code, another agent framework) can
investigate your database directly.

```
pip install mcp mysql-connector-python
python mcp_server.py
```

## Layout

| File | Role |
|---|---|
| `real_fixtures.py` | Loads your extracted ground-truth graph, derives the seed alert |
| `sql_tools.py` | Read-only SQL tool belt over your live incident database |
| `real_collector.py` | The Investigator: live model + SQL tools + self-correction loop |
| `real_impact_analyst.py` | Parses real alert rows into typed entity nodes/edges |
| `agent_core.py` | Shared tool-use loop executor (model-agnostic) |
| `models.py` | OpenRouter model adapter + cost tracking |
| `score.py` | Node/edge precision/recall/F1 vs. ground truth |
| `agentic_benchmark.py` | The code-computed Agentic Performance Benchmark |
| `iqr_score.py` | The 5 code-computed IQR components |
| `validator.py` | The Validator agent: peer review + IQR table |
| `comparator.py` | The Comparator agent: cross-incident synthesis |
| `demo.py` | CLI: `check` / `investigate` / `validate` / `compare` |
| `trace.py` | Live investigation trace printing |
| `mcp_server.py` | MCP server wrapping the SQL tool belt |
| `dashboard_server.py` / `dashboard.html` | Local live dashboard |
| `extract_incident.py` | One-time graphml &rarr; JSON extraction |
| `render_incident_graphs.py` | Force-directed incident graph visualizer |
| `run.py` | Zero-cost synthetic demo (no DB, no API key needed) |
| `fixtures.py` | The synthetic demo's hand-authored incident |

## What's real vs. synthetic

The `real_*` files and `demo.py`/`dashboard_server.py` are **fully real**:
live model calls, live SQL against a live database, real ground truth, no
fabricated content anywhere in that path. `run.py`/`fixtures.py` are a
**deterministic synthetic demo** (hand-authored incident, scripted agents,
zero API cost) that only validates the scoring logic works &mdash; not a
benchmark result.

## License

MIT &mdash; see `LICENSE`. Built on top of
[ExCyTIn-Bench](https://github.com/microsoft/SecRL) (Microsoft Research);
this repo includes none of its data, only code that consumes data you
extract yourself.
