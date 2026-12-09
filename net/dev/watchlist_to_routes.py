#!/usr/bin/env python3
"""Convert the Witness audit watchlist (watchlist.json, 87 NIST/NSA/DISA rules)
into routing rules (routes.json) for the Syslog.Routing engine.

Mapping:
  - Windows rules  -> conditions on `eventid` (the union of every event_ids in the
                      rule's any_of branches). Log/provider/logon_types are not
                      expressible in the router grammar, so they are folded into
                      the rule name + a note.
  - text rules     -> conditions on `message` with a `regex` operator (the rule's
                      `text` pattern verbatim).
  - `any` rules    -> skipped (no message condition; e.g. sender-silence).
  - severity high/medium/low -> each emitted rule is ENABLED for high, disabled for
                      medium/low (so the high-value ones are live out of the box).

Every rule gets a sensible default action you can change in the UI:
  - high   -> webhook to $SIEM_URL (env, default https://siem.example.com/ingest)
  - medium -> logfile to $ALERT_DIR (env, default D:\\alerts)
  - low    -> logfile to $ALERT_DIR
The NIST controls and source are embedded in the rule name so they survive in the UI.
"""
import json
import os
import re
import sys

SIEM = os.environ.get("SIEM_URL", "https://siem.example.com/ingest")
ALERT_DIR = os.environ.get("ALERT_DIR", r"D:\alerts")
COLLECTORS = os.environ.get("COLLECTORS_DIR", r"D:\SyslogV2\collectors")

# Map a watchlist rule id (or pattern) to a read-only evidence collector script.
# These are the "observe, don't mutate" actions: they run a script that only reads state.
COLLECTOR_MAP = [
    # new service installed -> hash the binary
    (re.compile(r"service-installed|scheduled-task|code-integrity|msi-installed"), "collect-service-hash.ps1"),
    # audit/log cleared or lost -> snapshot the event logs
    (re.compile(r"audit-log-cleared|audit-loss|rsyslog-stopped|auditd-stopped"), "collect-eventlog-snapshot.ps1"),
    # account/group/rights/ACL changes -> snapshot identities
    (re.compile(r"account-|group-|priv-group|user-rights|admin-acl|sid-history|dsrm|password-"), "collect-privilege-change.ps1"),
    # defender / firewall -> snapshot protection state
    (re.compile(r"defender|firewall"), "collect-defender-state.ps1"),
    # rhel / linux families -> snapshot host state
    (re.compile(r"^rhel-"), "collect-linux-state.ps1"),
]


def collector_for(rid):
    for pat, script in COLLECTOR_MAP:
        if pat.search(rid):
            return script
    return None


def action_for(severity, rid):
    """pick actions: always notify; add a read-only collector when one matches."""
    actions = []
    script = collector_for(rid)
    if script:
        # pass the source IP so the linux collector can SSH to the host the log came from
        actions.append({
            "type": "collect",
            "program": COLLECTORS + "\\" + script,
            "arguments": "--eventid {eventid} --hostname {hostname} --sourceip {sourceip} --message {message}",
        })
    if severity == "high":
        actions.append({"type": "webhook", "url": SIEM, "format": "json"})
    else:
        actions.append({"type": "logfile", "path": ALERT_DIR, "format": "raw"})
    return actions


src = sys.argv[1] if len(sys.argv) > 1 else "watchlist.json"
dst = sys.argv[2] if len(sys.argv) > 2 else "routes.json"

wl = json.load(open(src, encoding="utf-8"))
out = []
rank = 0


def collect_event_ids(match):
    ids = []

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "event_ids":
                    ids.extend(v)
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(match)
    # de-dup, keep order
    seen = set()
    uniq = []
    for i in ids:
        if i not in seen:
            seen.add(i)
            uniq.append(i)
    return uniq




def slug(s):
    s = re.sub(r"[^a-zA-Z0-9]+", "-", s).strip("-").lower()
    return re.sub(r"-+", "-", s)


for r in wl["rules"]:
    if not r.get("enabled", True):
        continue
    plat = r.get("platform", "any")
    match = r.get("match", {})
    sev = r.get("severity", "medium")
    flag = r.get("flag", "always")
    nist = ", ".join(r.get("nist", []))
    rid = r.get("id", "")

    conditions = []
    extra_note = ""

    eids = collect_event_ids(match)
    text = match.get("text")

    if eids:
        conditions.append({"field": "eventid", "op": "in", "values": [str(e) for e in eids]})
    elif text:
        # text rules are regex alternations; use as-is
        conditions.append({"field": "message", "op": "regex", "values": [text]})
    else:
        # no message-level condition (e.g. sender-silence) — skip for routing
        continue

    # Fold non-expressible qualifiers into the name for operator awareness.
    if match.get("log"):
        extra_note += f" [{match['log']}"
        if match.get("provider"):
            extra_note += f"/{match['provider']}"
        extra_note += "]"
    if match.get("logon_types"):
        extra_note += f" (logon types {','.join(str(x) for x in match['logon_types'])})"

    name = f"{r.get('title', rid)}{extra_note}"
    tag = f" — {plat.upper()} · {sev} · {flag}"
    if nist:
        tag += f" · NIST {nist}"

    rank += 1
    out.append({
        "id": "wl-" + slug(rid),
        "name": (name + tag)[:200],
        "enabled": sev == "high",
        "rank": rank * 10,
        "conditions": conditions,
        "actions": action_for(sev, rid),
    })

catalog = {"catalog_version": 1, "rules": out}
json.dump(catalog, open(dst, "w", encoding="utf-8"), indent=2)

print(f"wrote {dst}: {len(out)} routing rules from {len(wl['rules'])} watchlist rules")
from collections import Counter
print("enabled:", sum(1 for x in out if x["enabled"]), "/", len(out))
print("by action:", Counter(a["type"] for x in out for a in x["actions"]))
