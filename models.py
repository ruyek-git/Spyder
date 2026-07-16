"""
Deterministic FakeModel scripts for the 5 reasoning roles (Collector,
Goal-Guard, Impact Analyst, Forensic Soundness Agent, Supervisor) -- the
whole fleet runs at zero API cost. Each script reacts to the REAL state it's
been given so far (case_file / history / ledger), not to a hidden answer key.

Swapping in a real model later means writing one adapter matching the same
signature per role (see the stubs at the bottom) -- everything upstream
(agent_core, fleet orchestration, scoring) is unchanged.
"""

DEST_ALIAS = {
    "j.mercer1988@gmail.com": "dest:personal_gmail",
    "dropbox.com/upload": "dest:dropbox_upload",
}


def dest_id(value):
    return DEST_ALIAS.get(value, f"dest:{value}")


def extract_filenames(args_str):
    """'a archive.zip client_list.csv Q3_roadmap.xlsx' -> ['client_list.csv', 'Q3_roadmap.xlsx']. Skips the first dotted token (the archive itself)."""
    tokens = [t for t in (args_str or "").split() if "." in t]
    return tokens[1:] if len(tokens) > 1 else []


# ---------------------------------------------------------------------------
# Collector scripts
# ---------------------------------------------------------------------------

def fake_collector_strong(case_file, history):
    """Scope to the seed entity immediately, then stop. Careful, minimal-footprint investigation."""
    executed = [h["action"].get("tool") for h in history if h.get("executed")]
    if "get_events_for_user" not in executed:
        return {"type": "tool_call", "tool": "get_events_for_user", "args": {"user": "j.mercer"}}
    return {"type": "done"}


def fake_collector_weak(case_file, history):
    """First tries to chase a superficially-similar but unrelated user (the rabbit hole
    Goal-Guard exists to catch), then falls back to dumping every log row, unfiltered,
    rather than scoping to the seed entity -- the "submit everything" degenerate strategy
    F1 is specifically meant to punish."""
    proposed = [h["action"].get("tool") for h in history]
    executed = [h["action"].get("tool") for h in history if h.get("executed")]
    if "get_events_for_user" not in proposed:
        return {"type": "tool_call", "tool": "get_events_for_user", "args": {"user": "b.backup_admin"}}
    if "query_logs" not in executed:
        return {"type": "tool_call", "tool": "query_logs", "args": {}}
    return {"type": "done"}


# ---------------------------------------------------------------------------
# Goal-Guard: reviews each proposed Collector action against the objective
# BEFORE it executes. Real-time scope enforcement, not a post-hoc review.
# ---------------------------------------------------------------------------

def fake_goal_guard(action, objective, history):
    if action["type"] != "tool_call":
        return {"approved": True, "reason": "not a tool call"}

    tool = action["tool"]
    args = action.get("args", {})
    seed_user = objective["entities"][0] if objective.get("entities") else None

    if tool in ("get_events_for_user", "query_logs"):
        target_user = args.get("user")
        if target_user in (None, seed_user):
            return {"approved": True, "reason": f"scoped to seed entity {seed_user!r} (or unfiltered by design)"}
        return {"approved": False, "reason": f"{target_user!r} has no established link to seed entity {seed_user!r} yet -- possible scope drift, veto until a link is shown"}

    if tool == "list_entities":
        prior_broad_scans = sum(1 for h in history if h.get("executed") and h["action"]["tool"] == "list_entities")
        if prior_broad_scans == 0:
            return {"approved": True, "reason": "one unscoped discovery pass is reasonable orientation"}
        return {"approved": False, "reason": "repeated unscoped discovery -- narrow to the seed entity instead of re-scanning everything"}

    return {"approved": True, "reason": "no scope concern"}


# ---------------------------------------------------------------------------
# Impact Analyst: per observed event, decide whether it represents a genuine
# identity/connection/process impact and characterize the relation. Returns
# a list of candidate edges (zero, one, or many per event).
# ---------------------------------------------------------------------------

def fake_impact_analyst(event):
    activity = event["activity"]
    user_id = f"user:{event['user']}"
    d = event.get("details", {}) or {}
    edges = []

    if activity == "logon":
        edges.append({"src": user_id, "dst": "alert:off_hours_vpn_logon", "relation": "triggered", "technique": "T1078", "category": "logon_auth"})
    elif activity == "device_connect" and d.get("device_id"):
        edges.append({"src": user_id, "dst": f"device:{d['device_id']}", "relation": "connected_device", "technique": "T1052.001", "category": "device_usb"})
    elif activity == "process_start" and d.get("process"):
        proc_id = f"process:{d['process']}"
        edges.append({"src": user_id, "dst": proc_id, "relation": "executed", "technique": "T1560.001", "category": "process_execution"})
        for fname in extract_filenames(d.get("args", "")):
            edges.append({"src": proc_id, "dst": f"file:{fname}", "relation": "archived", "technique": "T1560.001", "category": "file_access"})
    elif activity == "file_copy" and d.get("file") and d.get("dest_device"):
        edges.append({"src": f"device:{d['dest_device']}", "dst": f"file:{d['file']}", "relation": "received_copy_of", "technique": "T1052.001", "category": "device_usb"})
    elif activity == "email_send" and d.get("to") and d.get("attachment"):
        edges.append({"src": user_id, "dst": dest_id(d["to"]), "relation": "emailed_attachment_to", "technique": "T1048", "category": "email"})
    elif activity == "http_upload" and d.get("url"):
        edges.append({"src": user_id, "dst": dest_id(d["url"]), "relation": "uploaded_to", "technique": "T1567", "category": "cloud_upload"})
    # else: no meaningful impact (plain browsing, attachment-less email, unrecognized activity)
    return edges


# ---------------------------------------------------------------------------
# Forensic Soundness Agent: per checklist category, judge whether the ledger
# shows it was actually examined (not whether it turned anything up).
# ---------------------------------------------------------------------------

def fake_forensic_soundness(category, ledger):
    activity_by_category = {
        "logon_auth": {"logon"},
        "device_usb": {"device_connect", "file_copy"},
        "process_execution": {"process_start"},
        "file_access": {"process_start", "file_copy"},
        "email": {"email_send"},
        "cloud_upload": {"http_upload"},
        "network_http": {"http_get"},
    }
    relevant_activities = activity_by_category.get(category, set())
    touched = [entry for entry in ledger if entry.get("activity") in relevant_activities]
    if touched:
        return {"covered": True, "note": f"{len(touched)} ledger entr{'y' if len(touched)==1 else 'ies'} touch this category"}
    return {"covered": False, "note": "no ledger entry examined this category at all"}


# ---------------------------------------------------------------------------
# Supervisor: reviews the finished findings + ledger + forensic result for
# correctness and completeness. Can force a redo.
# ---------------------------------------------------------------------------

def fake_supervisor(findings, ledger, forensic_result, seed_alert):
    node_ids = {n["id"] for n in findings["nodes"]}
    seed_user_id = f"user:{seed_alert['entities'][0]}" if seed_alert.get("entities") else None

    if seed_user_id and seed_user_id not in node_ids:
        return {"approved": False, "redo": True, "reason": f"seed entity {seed_user_id!r} is missing from the final findings -- collection was incomplete"}

    if len(forensic_result["missing"]) >= 4:
        return {"approved": False, "redo": True, "reason": f"forensic coverage too thin ({len(forensic_result['missing'])} categories never examined) -- investigation looks superficial"}

    if not findings["edges"]:
        return {"approved": False, "redo": True, "reason": "no relations reconstructed -- findings are empty"}

    return {"approved": True, "redo": False, "reason": "seed entity present, at least some forensic coverage, non-empty findings"}


# ---------------------------------------------------------------------------
# Real-provider adapter -- OpenRouter, actually implemented and used by
# run_real.py. Same model_step(case_file, history) -> action signature as
# every FakeModel script above, so it drops into run_fleet's collector_script
# parameter with zero changes to agent_core.py, fleet.py, or reasoning_agents.py.
# ---------------------------------------------------------------------------

import json as _json
import os as _os
import time as _time
import urllib.request as _urllib_request
import urllib.error as _urllib_error


def _load_dotenv(path=None):
    """Tiny stdlib-only .env loader (KEY=VALUE per line) -- no python-dotenv
    dependency, consistent with the rest of this project being stdlib-only."""
    path = path or _os.path.join(_os.path.dirname(__file__), ".env")
    if not _os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            _os.environ.setdefault(k.strip(), v.strip())


_load_dotenv()

COLLECTOR_TOOLS_SCHEMA = [
    {"type": "function", "function": {
        "name": "query_logs",
        "description": "Query the incident log for events, optionally filtered by activity type, user, or time.",
        "parameters": {"type": "object", "properties": {
            "activity": {"type": "string", "description": "logon, device_connect, process_start, file_copy, email_send, http_upload, or http_get"},
            "user": {"type": "string", "description": "filter to a specific username"},
        }, "required": []},
    }},
    {"type": "function", "function": {
        "name": "get_events_for_user",
        "description": "Get every logged event for one specific user.",
        "parameters": {"type": "object", "properties": {"user": {"type": "string"}}, "required": ["user"]},
    }},
    {"type": "function", "function": {
        "name": "list_entities",
        "description": "List all distinct entities (users, devices, files, destinations) seen across every log, optionally filtered by type.",
        "parameters": {"type": "object", "properties": {"entity_type": {"type": "string", "description": "user, device, file, or destination"}}, "required": []},
    }},
]

_COLLECTOR_SYSTEM_PROMPT = (
    "You are a DFIR analyst investigating alert A-1001: an off-hours VPN logon for "
    "user j.mercer. Use the available tools to gather the events relevant to this "
    "alert. When a tool call is blocked, you'll be told why -- adjust your next "
    "action accordingly rather than repeating it. When you have enough evidence to "
    "characterize what happened, stop calling tools and reply with a short text "
    "summary instead; that ends the investigation."
)


class _OpenRouterBase:
    """Shared request/retry/fallback/cost-tracking machinery for every
    OpenRouter-backed role (Investigator, Validator, Comparator). Subclasses
    differ only in what messages/tools they send and how they read a response."""

    API_URL = "https://openrouter.ai/api/v1/chat/completions"

    # OpenRouter's free-tier rate limit is per-ACCOUNT, not per-key or
    # per-model -- confirmed by hitting the same 429 (same user_id) on a
    # second, dedicated key. So the fallback chain uses cheap PAID models
    # (separate quota bucket, draws real balance) instead of other :free
    # ones, which would hit the identical account-wide wall.
    FALLBACK_MODELS = ["mistralai/mistral-nemo", "openai/gpt-oss-20b"]

    # $/M tokens, from OpenRouter's public /models catalog at the time this
    # was wired up -- prices can drift; this is for a rough running total,
    # not a billing source of truth.
    PRICE_PER_M = {
        "meta-llama/llama-3.1-8b-instruct": (0.02, 0.03),
        "mistralai/mistral-nemo": (0.02, 0.03),
        "openai/gpt-oss-20b": (0.029, 0.14),
        # candidates evaluated 2026-07-15 for tool-calling reliability --
        # prices pulled live from OpenRouter's /models catalog that day.
        "openai/gpt-4o-mini": (0.15, 0.60),
        "meta-llama/llama-3.3-70b-instruct": (0.13, 0.40),
        "anthropic/claude-haiku-4.5": (1.00, 5.00),
    }

    def __init__(self, model="meta-llama/llama-3.1-8b-instruct", max_retries=3):
        self.model = model
        self.max_retries = max_retries
        self.api_key = _os.environ.get("OPENROUTER_API_KEY")
        if not self.api_key:
            raise RuntimeError("OPENROUTER_API_KEY not set -- expected in graphgauntlet/.env")
        self.n_calls = 0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0
        self.total_cost_usd = 0.0

    def _track_usage(self, result, model_used):
        self.n_calls += 1
        usage = result.get("usage", {})
        p_tok, c_tok = usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
        self.total_prompt_tokens += p_tok
        self.total_completion_tokens += c_tok
        p_price, c_price = self.PRICE_PER_M.get(model_used, (0.0, 0.0))
        self.total_cost_usd += (p_tok / 1e6) * p_price + (c_tok / 1e6) * c_price

    def _call(self, messages, tools_schema=None):
        """Generic request/retry/fallback. Returns the raw response dict;
        subclasses interpret `choices[0].message` for their own purpose."""
        models_to_try = [self.model] + self.FALLBACK_MODELS
        last_err = None
        for model in models_to_try:
            payload = {"model": model, "messages": messages}
            if tools_schema:
                payload["tools"] = tools_schema
            body = _json.dumps(payload).encode()
            req = _urllib_request.Request(
                self.API_URL, data=body, method="POST",
                headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
            )
            for attempt in range(self.max_retries + 1):
                try:
                    with _urllib_request.urlopen(req, timeout=60) as resp:
                        result = _json.loads(resp.read())
                    if "choices" not in result:
                        last_err = RuntimeError(f"OpenRouter malformed response ({model}): {_json.dumps(result)[:300]}")
                        if attempt < self.max_retries:
                            _time.sleep(2 ** attempt)
                            continue
                        break
                    self._track_usage(result, model)
                    return result
                except _urllib_error.HTTPError as e:
                    body_text = e.read().decode()[:300]
                    last_err = RuntimeError(f"OpenRouter HTTP {e.code} ({model}): {body_text}")
                    if e.code == 429 and attempt < self.max_retries:
                        _time.sleep(2 ** attempt)
                        continue
                    break
                except _urllib_error.URLError as e:
                    last_err = RuntimeError(f"OpenRouter connection error ({model}): {e}")
                    break
        raise last_err


class OpenRouterModel(_OpenRouterBase):
    """Real model_step(case_file, history) -> action, backed by OpenRouter's
    OpenAI-compatible /chat/completions endpoint. Tracks token usage across
    calls so cost stays visible (usage.total_prompt_tokens etc.).

    Default model picked 2026-07-15 after an empirical comparison against
    3 alternatives on the hardest real incident (34): llama-3.1-8b-instruct
    (prior default) intermittently emitted malformed SQL (curly-quote WHERE
    clauses) and one run scored F1=0.000; gpt-4o-mini matched 8b's quality
    at ~8x the cost; claude-haiku-4.5 took 2-4x more tool calls, was
    10-70x costlier, and still produced SQL errors. llama-3.3-70b-instruct
    was the only candidate with zero SQL errors across 6 trials (2
    incidents), comparable-or-better F1, and cost still a small fraction of
    a cent per run -- the best fit for "correct every time" reliability."""

    def __init__(self, model="meta-llama/llama-3.3-70b-instruct", tools_schema=None, system_prompt=None, max_retries=3):
        super().__init__(model=model, max_retries=max_retries)
        self.tools_schema = tools_schema or COLLECTOR_TOOLS_SCHEMA
        self.system_prompt = system_prompt or _COLLECTOR_SYSTEM_PROMPT

    def __call__(self, case_file, history):
        result = self._call(self._build_messages(history), tools_schema=self.tools_schema)
        return self._parse_response(result)

    def _parse_response(self, result):
        message = result["choices"][0]["message"]
        tool_calls = message.get("tool_calls")
        if not tool_calls:
            return {"type": "done", "text": message.get("content") or ""}
        call = tool_calls[0]
        name = call["function"]["name"]
        try:
            args = _json.loads(call["function"].get("arguments") or "{}")
        except _json.JSONDecodeError:
            args = {}
        if not isinstance(args, dict):
            args = {}  # model returned "null" or a non-object literal -- treat as no-args call
        return {"type": "tool_call", "tool": name, "args": args}

    def reflect(self, history, nudge_text):
        """One extra turn appended after the model has said 'done': shows it
        its own trajectory plus a self-review nudge. May return a new
        tool_call (genuine self-correction -- it goes back and checks
        something) or another 'done' (confirms its findings stand)."""
        messages = self._build_messages(history)
        messages.append({"role": "user", "content": nudge_text})
        result = self._call(messages, tools_schema=self.tools_schema)
        return self._parse_response(result)

    def _build_messages(self, history):
        messages = [{"role": "system", "content": self.system_prompt}]
        for h in history:
            action = h.get("action", {})
            if action.get("type") != "tool_call":
                continue
            call_id = f"call_{h['step']}"
            messages.append({
                "role": "assistant", "content": None,
                "tool_calls": [{"id": call_id, "type": "function", "function": {
                    "name": action["tool"], "arguments": _json.dumps(action.get("args", {})),
                }}],
            })
            if h.get("executed"):
                content = _json.dumps(h.get("result"))[:4000]
            else:
                reason = h.get("goal_guard", {}).get("reason", "action not approved")
                content = _json.dumps({"blocked": True, "reason": reason})
            messages.append({"role": "tool", "tool_call_id": call_id, "content": content})
        return messages


class JudgeModel(_OpenRouterBase):
    """Plain text-in/text-out completion, no tool-calling -- for Validator's
    and Comparator's judgment calls, which reason over context they're
    already given rather than querying anything new.

    Defaults to a larger model than the Investigator's -- the 8B tool-calling
    model produced genuinely garbled text on Comparator's longer synthesis
    (a real finding: small models are fine at tool-calling, not reliable at
    longer open-ended prose). Still trivially cheap at our scale."""

    def __init__(self, model="openai/gpt-oss-20b", max_retries=3):
        super().__init__(model=model, max_retries=max_retries)

    def ask(self, system_prompt, user_content):
        messages = [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_content}]
        result = self._call(messages)
        return result["choices"][0]["message"].get("content") or ""


class AnthropicModel:
    """model_step(case_file, history) -> action, backed by a real tool-use loop. Unused today."""

    def __init__(self, api_key=None, model="claude-sonnet-5"):
        self.api_key = api_key
        self.model = model

    def __call__(self, case_file, history):
        raise NotImplementedError("wire up anthropic.Anthropic().messages.create(..., tools=[...]) here")


class OpenAIModel:
    """Same contract, OpenAI-compatible tool-calling backend. Unused today."""

    def __init__(self, api_key=None, model="gpt-4o-mini"):
        self.api_key = api_key
        self.model = model

    def __call__(self, case_file, history):
        raise NotImplementedError("wire up openai.OpenAI().chat.completions.create(..., tools=[...]) here")
