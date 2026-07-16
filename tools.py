"""
Read-only investigation tools plus the single structured terminal tool.

Making the final answer a structured tool call (submit_findings) rather than
prose is what makes scoring deterministic set math -- no LLM judge required.
"""


class ToolBelt:
    """Bound query tools over one incident's raw logs."""

    def __init__(self, logs):
        self.logs = logs
        self.call_log = []  # every call made, for the Forensic Soundness ledger

    def query_logs(self, activity=None, user=None, since=None, limit=50):
        rows = self.logs
        if activity is not None:
            rows = [r for r in rows if r["activity"] == activity]
        if user is not None:
            rows = [r for r in rows if r["user"] == user]
        if since is not None:
            rows = [r for r in rows if r["timestamp"] >= since]
        result = rows[:limit]
        self.call_log.append({"tool": "query_logs", "args": {"activity": activity, "user": user, "since": since}, "n_results": len(result)})
        return result

    def get_events_for_user(self, user, limit=50):
        result = [r for r in self.logs if r["user"] == user][:limit]
        self.call_log.append({"tool": "get_events_for_user", "args": {"user": user}, "n_results": len(result)})
        return result

    def list_entities(self, entity_type=None):
        """entity_type in {'user','device','file','destination', None}."""
        entities = set()
        for r in self.logs:
            entities.add(("user", r["user"]))
            d = r.get("details", {}) or {}
            if r["activity"] == "device_connect" and d.get("device_id"):
                entities.add(("device", d["device_id"]))
            if r["activity"] in ("file_copy",) and d.get("file"):
                entities.add(("file", d["file"]))
            if r["activity"] == "email_send" and d.get("to"):
                entities.add(("destination", d["to"]))
            if r["activity"] == "http_upload" and d.get("url"):
                entities.add(("destination", d["url"]))
        if entity_type is not None:
            entities = {e for e in entities if e[0] == entity_type}
        result = sorted(entities)
        self.call_log.append({"tool": "list_entities", "args": {"entity_type": entity_type}, "n_results": len(result)})
        return result

    def as_dict(self):
        return {
            "query_logs": self.query_logs,
            "get_events_for_user": self.get_events_for_user,
            "list_entities": self.list_entities,
        }


def submit_findings(nodes, edges):
    """The only scorable output. Terminates the investigation."""
    return {"nodes": nodes, "edges": edges}
