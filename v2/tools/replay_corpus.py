"""NEW SERVER: run real production messages through the new parser and compare
with what the current server made of them. Reads the file from export_sample.py.

    py -3.11 tools\\replay_corpus.py sample_20261208.jsonl.gz
    py -3.11 tools\\replay_corpus.py sample_20261208.jsonl.gz --show-real   (examples NOT masked)

Writes replay_<file name>.txt next to the sample and prints it. Examples in
the report are masked (names, users, addresses) unless --show-real is given,
so the report is the thing to send back.

What it checks, per sender:
  PROBLEM  facility or severity differs        (the PRI number is read differently)
  PROBLEM  event ID differs, or the old server found one and the new did not
  PROBLEM  host differs, apart from the cases below
  PROBLEM  the parser raised an error           (should never happen)
  note     old used a DNS or alias name where the new one has the IP
           (the new server has no DNS lookup or aliases yet: phase 1 to-do)
  note     new found an event ID the old one missed
  note     no syslog header found (stored whole, as the old server did too)
  note     no <PRI> at all: old says user.info, the new one uses RFC 3164's user.notice
"""
import base64
import ipaddress
import gzip
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from syslog_core.parser import parse  # noqa: E402
from syslog_core.redact import IPV4, Redactor  # noqa: E402

PROBLEMS = ("severity/facility differ", "event ID differs", "event ID missed", "host differs", "parser error")
NOTES = ("old used DNS/alias name", "new found event ID", "no syslog header", "no PRI: RFC default")


def norm_host(h):
    """The old server's rules: lower case, FQDN cut to its first label."""
    if not h:
        return ""
    h = h.strip().lower()
    if "." in h and not IPV4.fullmatch(h):
        parts = h.split(".")
        if len(parts) >= 3 or (len(parts) == 2 and len(parts[-1]) > 3):
            h = parts[0]
    return h


def is_ip(h):
    if not h:
        return False
    try:
        ipaddress.ip_address(h.split("%")[0])
        return True
    except ValueError:
        return False


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    path, show_real = args[0], "--show-real" in args
    red = None
    per_sender = defaultdict(Counter)
    examples = defaultdict(list)
    total = Counter()
    rows = []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))
    if not show_real:
        red = Redactor([r["old"].get("hostname") for r in rows])

    def mask(s):
        if s is None or not red or rows[0].get("redacted"):
            return s
        return red.ip(s) if is_ip(s) else red.text(str(s))

    for r in rows:
        raw = base64.b64decode(r["raw"])
        ip = r.get("source_ip") or ""
        old = r["old"]
        sender = ip
        per_sender[sender]["messages"] += 1
        try:
            when = datetime.fromisoformat(r["received_at"]).astimezone(timezone.utc) if r.get("received_at") else None
            new = parse(raw, ip or None, when)
        except Exception as e:                                       # noqa: BLE001
            found = [("parser error", f"{type(e).__name__}: {e}")]
            new = None
        else:
            found = []
            no_pri = not re.match(rb"\s*<\d{1,3}>", raw)
            if (old.get("facility"), old.get("severity")) != (new.facility, new.severity) \
                    and old.get("facility") is not None:
                found.append(("no PRI: RFC default" if no_pri else "severity/facility differ",
                              f"old {old.get('facility')}/{old.get('severity')}, new {new.facility}/{new.severity}"))
            oe, ne = old.get("event_id"), new.event_id
            if oe is not None and ne is None:
                found.append(("event ID missed", f"old {oe}, new none"))
            elif oe is not None and ne != oe:
                found.append(("event ID differs", f"old {oe}, new {ne}"))
            elif oe is None and ne is not None:
                found.append(("new found event ID", f"new {ne}"))
            oh, nh = norm_host(old.get("hostname")), norm_host(new.hostname)
            if oh and oh != nh and oh != "unknown":
                if nh == norm_host(ip) and not is_ip(oh):
                    found.append(("old used DNS/alias name", f"old {mask(oh)}, new {mask(nh)}"))
                else:
                    found.append(("host differs", f"old {mask(oh)}, new {mask(nh)}"))
            if new.source_ts is None and new.app_name is None:
                found.append(("no syslog header", ""))
        for cat, detail in found:
            per_sender[sender][cat] += 1
            total[cat] += 1
            if len(examples[(sender, cat)]) < 3:
                text = raw.decode("utf-8", "replace").replace("\r", " ").replace("\n", " ")
                examples[(sender, cat)].append((detail, mask(text)[:400]))
        total["messages"] += 1

    hosts = {}
    for r in rows:
        hosts.setdefault(r.get("source_ip") or "", r["old"].get("hostname") or "")
    problems = sum(total[c] for c in PROBLEMS)
    out = [f"Replay of {os.path.basename(path)}: {total['messages']:,} messages from {len(per_sender)} senders",
           f"Problems: {problems:,}   " + ", ".join(f"{c} {total[c]:,}" for c in PROBLEMS if total[c]),
           "Notes: " + (", ".join(f"{c} {total[c]:,}" for c in NOTES if total[c]) or "none"),
           "Examples are " + ("NOT masked (--show-real)." if show_real else "masked."), ""]
    out.append(f"{'SENDER':<34}{'MSGS':>7}  " + "  ".join(f"{c[:14]:>14}" for c in PROBLEMS + NOTES))
    for s, c in sorted(per_sender.items(), key=lambda kv: -sum(kv[1][p] for p in PROBLEMS)):
        name = f"{mask(hosts.get(s)) or ''} ({mask(s) or 'no IP'})"
        out.append(f"{name[:33]:<34}{c['messages']:>7}  " + "  ".join(f"{c[k]:>14}" for k in PROBLEMS + NOTES))
    for (s, cat), ex in sorted(examples.items(), key=lambda kv: (kv[0][1] not in PROBLEMS, kv[0])):
        out.append("")
        out.append(f"[{'PROBLEM' if cat in PROBLEMS else 'note'}] {cat}: {mask(hosts.get(s)) or ''} ({mask(s)})")
        for detail, text in ex:
            out.append(f"    {detail}" if detail else "    -")
            out.append(f"      {text}")
    report = "\n".join(out) + "\n"
    rp = os.path.join(os.path.dirname(os.path.abspath(path)),
                      "replay_" + re.sub(r"\.jsonl\.gz$", "", os.path.basename(path)) + ".txt")
    with open(rp, "w", encoding="utf-8") as f:
        f.write(report)
    print(report)
    print(f"Report written to {rp}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
