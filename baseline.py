"""
Rule-based floor: no tool loop, no Goal-Guard, no Forensic Soundness ledger,
no Supervisor -- one fixed correlation rule over the full raw log. This is
what the fleet has to beat to prove the eval discriminates at all.
"""

from datetime import datetime

from mechanical import _node_from_id
from models import dest_id


def _minutes_between(ts1, ts2):
    return abs((datetime.fromisoformat(ts2) - datetime.fromisoformat(ts1)).total_seconds()) / 60.0


def rule_baseline(logs):
    logons = [e for e in logs if e["activity"] == "logon"]
    device_connects = [e for e in logs if e["activity"] == "device_connect"]

    triggered_user = None
    for logon in logons:
        hour = int(logon["timestamp"][11:13])
        if hour >= 6:
            continue  # not off-hours
        same_user_dc = [dc for dc in device_connects if dc["user"] == logon["user"]]
        if any(_minutes_between(logon["timestamp"], dc["timestamp"]) <= 30 for dc in same_user_dc):
            triggered_user = logon["user"]
            break

    if triggered_user is None:
        return {"nodes": [], "edges": [], "narrative": "no off-hours-logon + device-connect correlation found"}

    # Crude by design: grab every event for this user, no impact discrimination
    # (no attachment-presence check, no browsing-vs-exfil distinction).
    edges = []
    for ev in logs:
        if ev["user"] != triggered_user:
            continue
        d = ev.get("details", {}) or {}
        user_id = f"user:{ev['user']}"
        activity = ev["activity"]
        if activity == "logon":
            edges.append({"src": user_id, "dst": "alert:off_hours_vpn_logon", "relation": "triggered", "technique": "T1078", "category": "logon_auth"})
        elif activity == "device_connect" and d.get("device_id"):
            edges.append({"src": user_id, "dst": f"device:{d['device_id']}", "relation": "connected_device", "technique": "T1052.001", "category": "device_usb"})
        elif activity == "process_start" and d.get("process"):
            edges.append({"src": user_id, "dst": f"process:{d['process']}", "relation": "executed", "technique": "T1560.001", "category": "process_execution"})
        elif activity == "file_copy" and d.get("file"):
            edges.append({"src": user_id, "dst": f"file:{d['file']}", "relation": "copied", "technique": "T1052.001", "category": "device_usb"})
        elif activity == "email_send" and d.get("to"):
            edges.append({"src": user_id, "dst": dest_id(d["to"]), "relation": "emailed_to", "technique": "T1048", "category": "email"})
        elif activity == "http_upload" and d.get("url"):
            edges.append({"src": user_id, "dst": dest_id(d["url"]), "relation": "uploaded_to", "technique": "T1567", "category": "cloud_upload"})
        elif activity == "http_get" and d.get("url"):
            edges.append({"src": user_id, "dst": dest_id(d["url"]), "relation": "accessed", "technique": None, "category": "network_http"})

    node_ids = set()
    for e in edges:
        node_ids.add(e["src"])
        node_ids.add(e["dst"])
    nodes = [_node_from_id(n) for n in sorted(node_ids)]
    return {"nodes": nodes, "edges": edges, "narrative": f"heuristic match on user={triggered_user}"}
