"""
Web server for the Spyder dashboard. Serves dashboard.html and, on
/run/<n>, executes one of the 6 real demo.py commands live -- real SQL
queries, real OpenRouter calls -- streaming each print()'d line to the
browser over Server-Sent Events as it happens, by temporarily redirecting
stdout to an SSE-writing file-like object.

Needs mysql-connector-python (pip install mysql-connector-python).

Usage:
    python dashboard_server.py [port]

Binds to 127.0.0.1 by default -- localhost only, nothing exposed to your
network. Protected with HTTP Basic Auth: set SPYDER_USER / SPYDER_PASS
environment variables, or a random password is generated and printed once
at startup. To expose beyond localhost (e.g. to record a demo from another
machine), set SPYDER_HOST=0.0.0.0 -- know that this is plain HTTP, not
HTTPS, so credentials are only base64-encoded on the wire, not encrypted.
Only do this on a network you trust, and only temporarily.
"""

import base64
import io
import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AUTH_USER = os.environ.get("SPYDER_USER", "spyder")
AUTH_PASS = os.environ.get("SPYDER_PASS") or secrets.token_urlsafe(12)
_EXPECTED_AUTH = "Basic " + base64.b64encode(f"{AUTH_USER}:{AUTH_PASS}".encode()).decode()

_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _DIR)

import demo as demo_mod

PAGE_PATH = os.path.join(_DIR, "dashboard.html")

PROMPTS = {
    1: lambda: demo_mod.cmd_check(134),
    2: lambda: demo_mod.cmd_check(34),
    3: lambda: demo_mod.cmd_investigate(134, verbose=True),
    4: lambda: demo_mod.cmd_investigate(34, verbose=True),
    5: lambda: demo_mod.cmd_validate(),
    6: lambda: demo_mod.cmd_compare(),
}


class _SSEWriter(io.TextIOBase):
    """A stdout replacement that emits each completed line as an SSE event immediately.

    Suppresses the plain-text benchmark table blocks (demo.py still prints
    them for CLI users) since the dashboard renders those as a real HTML
    table from structured data instead -- see _emit_agentic_table /
    _emit_iqr_tables below, called after fn() returns."""

    def __init__(self, wfile):
        self.wfile = wfile
        self.buf = ""
        self.suppress_remaining = 0

    def write(self, s):
        self.buf += s
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self._handle_line(line)
        return len(s)

    def _handle_line(self, line):
        if line.startswith("=== Agentic Performance Benchmark"):
            self.suppress_remaining = 5
            return
        if line.startswith("=== Investigation Performance Benchmark"):
            self.suppress_remaining = 7
            return
        if self.suppress_remaining > 0:
            self.suppress_remaining -= 1
            return
        self._emit(line)

    def _emit(self, line):
        payload = f"data: {json.dumps(line)}\n\n".encode("utf-8")
        try:
            self.wfile.write(payload)
            self.wfile.flush()
        except Exception:
            pass

    def emit_event(self, event_name, obj):
        payload = f"event: {event_name}\ndata: {json.dumps(obj)}\n\n".encode("utf-8")
        try:
            self.wfile.write(payload)
            self.wfile.flush()
        except Exception:
            pass

    def flush(self):
        if self.buf:
            self._handle_line(self.buf)
            self.buf = ""


def _agentic_table_payload(incident):
    with open(demo_mod._result_path(incident), encoding="utf-8") as f:
        saved = json.load(f)
    b = saved["agentic_benchmark"]
    return {
        "type": "agentic",
        "incident": incident,
        "node": {"precision": b["node_precision"], "recall": b["node_recall"], "f1": b["node_f1"]},
        "edge": {"precision": b["edge_precision"], "recall": b["edge_recall"], "f1": b["edge_f1"]},
        "calls": b["n_calls"], "prompt_tokens": b["prompt_tokens"], "completion_tokens": b["completion_tokens"],
        "cost_usd": b["cost_usd"], "f1_per_dollar": b["f1_per_dollar"],
        "coverage_hits": len(b["coverage_hits"]), "reference_tables": len(b["reference_tables"]),
        "coverage_pct": round(b["coverage"] * 100) if b["coverage"] is not None else None,
        "self_corrections": b["n_self_corrections"],
    }


def _iqr_table_payload(incident):
    with open(demo_mod._validator_path(incident), encoding="utf-8") as f:
        r = json.load(f)
    c = r["code_components"]
    iaa, timeline, tech, scope, triage = (
        c["initial_access_accuracy"], c["timeline_sequencing"],
        c["attack_technique_pr"], c["risk_weighted_scope"], c["triage_efficiency"],
    )

    def fmt(v, nd=2):
        return f"{v:.{nd}f}" if isinstance(v, (int, float)) else str(v)

    rows = [
        {"n": 1, "label": "Initial Access Accuracy", "value": fmt(iaa.get("score")),
         "detail": f"true: {iaa['true_initial_alert']!r}, found={iaa.get('found')}" if iaa.get("true_initial_alert") else ""},
        {"n": 2, "label": "Timeline Sequencing (tau)", "value": fmt(timeline.get("score")),
         "detail": f"n_shared={timeline.get('n_shared')}" if timeline.get("n_shared") is not None else str(timeline.get("reason") or "")},
        {"n": 3, "label": "ATT&CK Technique P/R/F1",
         "value": f"P={fmt(tech.get('precision'))} R={fmt(tech.get('recall'))} F1={fmt(tech.get('f1'))}" if tech.get("f1") is not None else str(tech.get("reason") or ""),
         "detail": ""},
        {"n": 4, "label": f"Risk-weighted Scope (F{scope.get('beta', 2):.0f})", "value": fmt(scope.get("f_beta")),
         "detail": f"P={fmt(scope.get('precision'))}, R={fmt(scope.get('recall'))}" if scope.get("precision") is not None else ""},
        {"n": 5, "label": "Triage Efficiency",
         "value": f"first real entity at step {triage.get('first_hit_step')}" if triage.get("found") else "never found a real entity",
         "detail": ""},
        {"n": 6, "label": "Evidentiary Chain-of-Custody", "value": " ".join(r["groundedness_review"][:280].split()), "detail": ""},
        {"n": 7, "label": "Root-Cause / Remediation", "value": " ".join(r["root_cause_review"][:280].split()), "detail": ""},
    ]
    return {"type": "iqr", "incident": incident, "rows": rows}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _authorized(self):
        return self.headers.get("Authorization") == _EXPECTED_AUTH

    def _require_auth(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="spyder dashboard"')
        self.end_headers()

    def do_GET(self):
        if not self._authorized():
            self._require_auth()
            return
        if self.path in ("/", "/index.html", "/dashboard.html"):
            self._serve_page()
        elif self.path == "/ping":
            self._pong()
        elif self.path.startswith("/run/"):
            self._run_prompt()
        else:
            self.send_response(404)
            self.end_headers()

    def _pong(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def _serve_page(self):
        with open(PAGE_PATH, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _run_prompt(self):
        try:
            n = int(self.path.rsplit("/", 1)[-1])
        except ValueError:
            self.send_response(400)
            self.end_headers()
            return
        fn = PROMPTS.get(n)
        if fn is None:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        writer = _SSEWriter(self.wfile)
        old_stdout = sys.stdout
        sys.stdout = writer
        try:
            fn()
            if n in (3, 4):
                writer.emit_event("table", _agentic_table_payload(134 if n == 3 else 34))
            elif n == 5:
                writer.emit_event("table", _iqr_table_payload(134))
                writer.emit_event("table", _iqr_table_payload(34))
        except Exception as e:
            writer._emit(f"ERROR: {e}")
        finally:
            writer.flush()
            sys.stdout = old_stdout
        try:
            self.wfile.write(b"event: done\ndata: {}\n\n")
            self.wfile.flush()
        except Exception:
            pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    host = os.environ.get("SPYDER_HOST", "127.0.0.1")
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Spyder dashboard server on http://{host}:{port}/")
    print(f"login: {AUTH_USER} / {AUTH_PASS}")
    if "SPYDER_PASS" not in os.environ:
        print("(password was randomly generated -- set SPYDER_PASS to choose your own)")
    if host != "127.0.0.1":
        print("WARNING: bound beyond localhost -- plain HTTP, only do this on a trusted network")
    server.serve_forever()
