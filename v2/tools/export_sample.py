"""PRODUCTION SERVER: export a sample of real messages for parser testing. Read-only.
Standard library only, so it runs with the Python the current server already has.

    python export_sample.py              -> last 3 days, up to 300 kinds of message per sender
    python export_sample.py 7            -> last 7 days
    python export_sample.py 3 --redact   -> names, users and addresses masked (see below)

Output: D:\\Syslog_Server\\SyslogServer\\compare\\sample_YYYYMMDD.jsonl.gz
(change with --out=FOLDER). Each line holds one message's original bytes plus
what the current server made of it (host, program, event ID, facility,
severity), so the new server's parser can be checked against both.

It keeps different KINDS of message rather than the most frequent ones: per
sender, at most 3 messages of each program + event ID + message shape, and at
most 300 per sender, 50,000 in all.

Where the file goes:
  * The full file stays on your network. Copy it to the new server and run
        py -3.11 tools\\replay_corpus.py sample_YYYYMMDD.jsonl.gz
    That report (counts and masked examples) is what to send back.
  * --redact makes a masked copy: IP and MAC addresses, host names, user and
    domain names, SIDs, e-mail addresses and FQDNs are replaced with stand-ins
    (the same value always gets the same stand-in). Review it before it leaves
    the network, and check it against your site's rules for audit data:
    masking is pattern-based and can miss things.
"""
import base64
import gzip
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timedelta

DB = r"D:\Syslog_Server\SyslogServer\syslog.db"
OUT = r"D:\Syslog_Server\SyslogServer\compare"
PER_KIND, PER_SENDER, TOTAL, CHUNK = 3, 300, 50_000, 20_000

# ── masking: a copy of syslog_core/redact.py (keep the two the same) ──

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
                  r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}"
                  r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])")
MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
SID = re.compile(r"S-1-5-21(?:-\d+){3,4}")
DOMAIN_USER = re.compile(r"\b([A-Za-z][\w-]{0,30})\\([\w.$-]{1,64})")
LABELLED = re.compile(
    r"((?:Account Name|Account Domain|User Name|Target User Name|Subject User Name|TargetUserName|"
    r"SubjectUserName|Workstation Name|Source Workstation|Client Name|Computer|ComputerName|"
    r"Logon Account|Caller Computer Name|Service Name|Network Address|Source Network Address|"
    r"password for invalid user|password for|publickey for|keyboard-interactive/pam for|for invalid user|"
    r"for user|invalid user|user|USER|by|rhost|ruser|acct)[=:\s\"]{1,4})([^\s\"',;\]\)\(]{1,128})")
SUDO = re.compile(r"(sudo(?:\[\d+\])?:\s+)([^\s:]{1,64})(\s+:)")
FQDN = re.compile(r"\b(?:[A-Za-z0-9-]{1,63}\.){2,}[A-Za-z]{2,24}\b")
KEEP = {"-", "N/A", "n/a", "NULL", "null", "SYSTEM", "LOCAL", "NT", "AUTHORITY", "root", "0", "0x0",
        "unknown", "Unknown", "%%1833", "%%1842", "%%1843"}


class Redactor:
    def __init__(self, hosts=()):
        self.maps = {}
        self.hosts = sorted({h for h in hosts if h and len(h) > 2}, key=len, reverse=True)
        self._host_set = {h.lower() for h in self.hosts}
        self._host_re = (re.compile(r"(?i)\b(" + "|".join(re.escape(h) for h in self.hosts) + r")\b")
                         if self.hosts else None)

    def _stand_in(self, kind: str, value: str) -> str:
        m = self.maps.setdefault(kind, {})
        key = value.lower()
        if key not in m:
            n = len(m) + 1
            m[key] = {"ip": f"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}",
                      "ip6": f"fd00::{n:x}", "user": f"user{n:04d}", "host": f"host{n:04d}",
                      "mail": f"user{n:04d}@example.test", "sid": f"S-1-5-21-1-2-3-{1000 + n}",
                      "dom": f"DOM{n:02d}", "fqdn": f"fqdn{n:04d}.example.test",
                      "mac": f"02:00:00:{(n >> 16) & 255:02x}:{(n >> 8) & 255:02x}:{n & 255:02x}"}[kind]
        out = m[key]
        return out.upper() if kind in ("host", "dom") and value.isupper() else out

    def text(self, s: str) -> str:
        if not s:
            return s
        s = EMAIL.sub(lambda m: self._stand_in("mail", m.group(0)), s)
        s = SID.sub(lambda m: self._stand_in("sid", m.group(0)), s)
        s = MAC.sub(lambda m: self._stand_in("mac", m.group(0)), s)
        s = IPV4.sub(lambda m: self._stand_in("ip", m.group(0)), s)
        s = IPV6.sub(lambda m: self._stand_in("ip6", m.group(0)), s)
        s = FQDN.sub(self._fqdn, s)
        if self._host_re:
            s = self._host_re.sub(lambda m: self._stand_in("host", m.group(0)), s)
        s = DOMAIN_USER.sub(lambda m: self._stand_in("dom", m.group(1)) + "\\" +
                            (m.group(2) if m.group(2) in KEEP else self._stand_in("user", m.group(2))), s)

        s = SUDO.sub(lambda m: m.group(1) + (m.group(2) if m.group(2) in KEEP
                                             else self._stand_in("user", m.group(2))) + m.group(3), s)

        def lab(m):
            v = m.group(2)
            if v in KEEP or v.startswith(("host0", "HOST0", "fqdn0", "user0", "10.", "fd00", "DOM", "S-1-5-21-1-2-3")):
                return m.group(0)
            label = m.group(1).lower()
            kind = ("dom" if "domain" in label else
                    "ip" if "address" in label else
                    "host" if any(k in label for k in ("workstation", "computer", "client", "rhost")) else "user")
            return m.group(1) + self._stand_in(kind, v)
        return LABELLED.sub(lab, s)

    def _fqdn(self, m) -> str:
        """A known host keeps its own stand-in inside a domain name, so
        rhel01.corp.example.com and rhel01 still read as the same machine."""
        first = m.group(0).split(".", 1)[0]
        if first.lower() in self._host_set:
            return self._stand_in("host", first) + ".example.test"
        return self._stand_in("fqdn", m.group(0))

    def ip(self, value: str) -> str:
        if not value:
            return value
        return self._stand_in("ip6" if ":" in value else "ip", value)

# ── sampling ──
DIGITS = re.compile(r"\d+")
HEX = re.compile(r"\b[0-9A-Fa-f]{8,}\b")


def shape(text: str) -> str:
    """What kind of message this is, ignoring the parts that change every time."""
    t = re.sub(r"^<\d+>", "", text[:200])
    t = HEX.sub("x", DIGITS.sub("0", t))
    words = t.split()
    return " ".join(w for w in words[:12] if len(w) < 40)[:90]


def main():
    args = sys.argv[1:]
    db, out_dir, redact = DB, OUT, "--redact" in args
    for a in list(args):
        if a.startswith("--db="):
            db = a.split("=", 1)[1]
        elif a.startswith("--out="):
            out_dir = a.split("=", 1)[1]
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
    nums = [a for a in args if a.isdigit()]
    days = int(nums[0]) if nums else 3
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=60)
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA busy_timeout=60000")
    cutoff = (datetime.now() - timedelta(days=days)).isoformat()
    r = conn.execute("SELECT id FROM messages WHERE received_at >= ? ORDER BY received_at LIMIT 1",
                     (cutoff,)).fetchone()
    if not r:
        print("No messages in that period.")
        return 1
    last_id = r[0] - 1
    kinds, per_sender, picked = {}, {}, []
    scanned, t0 = 0, time.time()
    while len(picked) < TOTAL:
        rows = conn.execute(
            "SELECT id, received_at, source_ip, hostname, app_name, event_id, facility, severity, raw, message "
            "FROM messages WHERE id > ? ORDER BY id LIMIT ?", (last_id, CHUNK)).fetchall()
        if not rows:
            break
        for rid, rcv, ip, host, app, ev, fac, sev, raw, msg in rows:
            raw = raw if isinstance(raw, bytes) else (raw or msg or "").encode("utf-8", "replace")
            ip = ip or ""
            if per_sender.get(ip, 0) >= PER_SENDER:
                continue
            k = (ip, app or "", ev, shape(raw.decode("utf-8", "replace")))
            if kinds.get(k, 0) >= PER_KIND:
                continue
            kinds[k] = kinds.get(k, 0) + 1
            per_sender[ip] = per_sender.get(ip, 0) + 1
            picked.append(dict(id=rid, received_at=rcv, source_ip=ip, raw=raw,
                               old=dict(hostname=host, app_name=app, event_id=ev, facility=fac, severity=sev)))
        last_id = rows[-1][0]
        scanned += len(rows)
        print(f"\r{scanned:,} messages read, {len(picked):,} kept from {len(per_sender)} senders "
              f"({time.time() - t0:.0f}s)", end="", flush=True)
    print()

    red = Redactor([p["old"]["hostname"] for p in picked]) if redact else None
    os.makedirs(out_dir, exist_ok=True)
    name = f"sample_{datetime.now():%Y%m%d}{'_redacted' if redact else ''}.jsonl.gz"
    path = os.path.join(out_dir, name)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        for p in picked:
            raw = p["raw"]
            if red:
                raw = red.text(raw.decode("utf-8", "replace")).encode("utf-8")
                p["source_ip"] = red.ip(p["source_ip"])
                h = p["old"]["hostname"]
                p["old"]["hostname"] = red.ip(h) if h and IPV4.fullmatch(h) else red.text(h) if h else h
            p["raw"] = base64.b64encode(raw).decode("ascii")
            p["redacted"] = bool(red)
            f.write(json.dumps(p, default=str) + "\n")
    print(f"{len(picked):,} messages from {len(per_sender)} senders -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
