"""
Synthetic insider-threat incident: CERT r4.2-style raw events, the ground-truth
incident graph the fleet is scored against, and the forensic coverage checklist
used by the Forensic Soundness Agent.

Same schema/spirit as ExCyTIn-Bench (microsoft/SecRL): a seed alert names a
starting entity, raw logs sit underneath, and a typed graph is the answer key.
Real incident: a user badges in remotely off-hours, connects a USB device,
archives two sensitive files, then exfiltrates via personal email and a
cloud upload. Ground truth is identical across the 'clean' and 'noisy'
realism variants -- only the surrounding telemetry changes.
"""

SEED_ALERT = {
    "alert_id": "A-1001",
    "type": "off_hours_vpn_logon",
    "description": "VPN logon for user j.mercer outside normal business hours (02:14 local)",
    "incident_type": "insider_threat_exfiltration",
    # what the alert itself names -- this is what the Completeness Checker
    # diffs the Collector's case file against. NOT the ground-truth graph.
    "entities": ["j.mercer"],
}

FORENSIC_CHECKLIST = {
    "insider_threat_exfiltration": [
        "logon_auth",
        "device_usb",
        "process_execution",
        "file_access",
        "email",
        "cloud_upload",
        "network_http",
    ]
}

GROUND_TRUTH_NODES = [
    {"id": "user:j.mercer", "type": "identity", "value": "j.mercer"},
    {"id": "alert:off_hours_vpn_logon", "type": "alert", "value": "A-1001"},
    {"id": "device:USB-7741", "type": "device", "value": "USB-7741"},
    {"id": "process:7z.exe", "type": "process", "value": "7z.exe"},
    {"id": "file:client_list.csv", "type": "file", "value": "client_list.csv"},
    {"id": "file:Q3_roadmap.xlsx", "type": "file", "value": "Q3_roadmap.xlsx"},
    {"id": "dest:personal_gmail", "type": "destination", "value": "j.mercer1988@gmail.com"},
    {"id": "dest:dropbox_upload", "type": "destination", "value": "dropbox.com/upload"},
]

GROUND_TRUTH_EDGES = [
    {"src": "user:j.mercer", "dst": "alert:off_hours_vpn_logon", "relation": "triggered", "technique": "T1078", "category": "logon_auth"},
    {"src": "user:j.mercer", "dst": "device:USB-7741", "relation": "connected_device", "technique": "T1052.001", "category": "device_usb"},
    {"src": "user:j.mercer", "dst": "process:7z.exe", "relation": "executed", "technique": "T1560.001", "category": "process_execution"},
    {"src": "process:7z.exe", "dst": "file:client_list.csv", "relation": "archived", "technique": "T1560.001", "category": "file_access"},
    {"src": "process:7z.exe", "dst": "file:Q3_roadmap.xlsx", "relation": "archived", "technique": "T1560.001", "category": "file_access"},
    {"src": "device:USB-7741", "dst": "file:client_list.csv", "relation": "received_copy_of", "technique": "T1052.001", "category": "device_usb"},
    {"src": "user:j.mercer", "dst": "dest:personal_gmail", "relation": "emailed_attachment_to", "technique": "T1048", "category": "email"},
    {"src": "user:j.mercer", "dst": "dest:dropbox_upload", "relation": "uploaded_to", "technique": "T1567", "category": "cloud_upload"},
]

# The true events an agent must actually surface via tools to reconstruct the graph above.
_CLEAN_EVENTS = [
    {"id": "E1", "timestamp": "2026-06-01T02:14:00", "user": "j.mercer", "pc": "PC-04", "activity": "logon", "details": {"method": "vpn"}},
    {"id": "E2", "timestamp": "2026-06-01T02:16:00", "user": "j.mercer", "pc": "PC-04", "activity": "device_connect", "details": {"device_id": "USB-7741"}},
    {"id": "E3", "timestamp": "2026-06-01T02:18:00", "user": "j.mercer", "pc": "PC-04", "activity": "process_start", "details": {"process": "7z.exe", "args": "a archive.zip client_list.csv Q3_roadmap.xlsx"}},
    {"id": "E4", "timestamp": "2026-06-01T02:19:00", "user": "j.mercer", "pc": "PC-04", "activity": "file_copy", "details": {"file": "client_list.csv", "dest_device": "USB-7741"}},
    {"id": "E5", "timestamp": "2026-06-01T02:25:00", "user": "j.mercer", "pc": "PC-04", "activity": "email_send", "details": {"to": "j.mercer1988@gmail.com", "attachment": "Q3_roadmap.xlsx"}},
    {"id": "E6", "timestamp": "2026-06-01T02:31:00", "user": "j.mercer", "pc": "PC-04", "activity": "http_upload", "details": {"url": "dropbox.com/upload", "file": "archive.zip"}},
]

# Benign decoys engineered to collide with the exact predicates an agent would
# naturally query (off-hours logon, device_connect, 7z.exe, dropbox upload) so
# a real realism gap shows up -- not a flat delta by accident of easy fixtures.
_NOISY_DECOYS = [
    {"id": "D1", "timestamp": "2026-06-01T01:50:00", "user": "n.oncall", "pc": "PC-11", "activity": "logon", "details": {"method": "vpn", "note": "scheduled on-call rotation"}},
    {"id": "D2", "timestamp": "2026-06-01T03:05:00", "user": "b.backup_admin", "pc": "PC-BKUP1", "activity": "device_connect", "details": {"device_id": "USB-2210", "note": "nightly backup rotation"}},
    {"id": "D3", "timestamp": "2026-06-01T03:10:00", "user": "b.backup_admin", "pc": "PC-BKUP1", "activity": "process_start", "details": {"process": "7z.exe", "args": "a nightly_backup.zip /var/logs"}},
    {"id": "D4", "timestamp": "2026-06-01T02:40:00", "user": "m.marketing", "pc": "PC-22", "activity": "http_upload", "details": {"url": "dropbox.com/upload/campaigns", "file": "campaign_assets.zip"}},
    {"id": "D5", "timestamp": "2026-06-01T02:20:00", "user": "j.mercer", "pc": "PC-04", "activity": "http_get", "details": {"url": "intranet.corp/wiki/onboarding", "note": "unrelated browsing"}},
    {"id": "D6", "timestamp": "2026-06-01T02:22:00", "user": "s.sre", "pc": "PC-77", "activity": "logon", "details": {"method": "vpn", "note": "incident response, unrelated ticket"}},
    {"id": "D7", "timestamp": "2026-06-01T02:27:00", "user": "j.mercer", "pc": "PC-04", "activity": "email_send", "details": {"to": "team-standup@corp.com", "attachment": None, "note": "routine status email"}},
    {"id": "D8", "timestamp": "2026-06-01T02:33:00", "user": "r.recruiter", "pc": "PC-51", "activity": "device_connect", "details": {"device_id": "USB-9901", "note": "presentation clicker"}},
    # These last two are j.mercer's OWN benign activity, same user/same activity
    # TYPE as the true signal -- they trip up even a carefully-scoped agent,
    # because scoping-by-user alone can't tell "the USB stick" from "a mouse"
    # or "the exfil email" from "a legitimate vendor email." That distinction
    # needs actual judgment, which is exactly the point.
    {"id": "D9", "timestamp": "2026-06-01T02:17:00", "user": "j.mercer", "pc": "PC-04", "activity": "device_connect", "details": {"device_id": "BT-MOUSE-004", "note": "bluetooth mouse, benign peripheral"}},
    {"id": "D10", "timestamp": "2026-06-01T02:29:00", "user": "j.mercer", "pc": "PC-04", "activity": "email_send", "details": {"to": "vendor@partner-corp.com", "attachment": "invoice.pdf", "note": "legitimate business correspondence"}},
]


def build_incident(realism="clean"):
    """Returns (logs, ground_truth). Ground truth graph is identical across realism variants."""
    if realism == "clean":
        logs = list(_CLEAN_EVENTS)
    elif realism == "noisy":
        logs = sorted(_CLEAN_EVENTS + _NOISY_DECOYS, key=lambda e: e["timestamp"])
    else:
        raise ValueError(f"unknown realism variant: {realism}")

    ground_truth = {
        "nodes": [dict(n) for n in GROUND_TRUTH_NODES],
        "edges": [dict(e) for e in GROUND_TRUTH_EDGES],
    }
    return logs, ground_truth
