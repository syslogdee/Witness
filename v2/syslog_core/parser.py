"""Turn one received syslog frame into a Record.

Handles, in this order:
  * RFC 5424  <PRI>1 TIMESTAMP HOST APP PROCID MSGID [SD] MSG
  * RFC 3164  <PRI>Mmm dd hh:mm:ss HOST TAG[pid]: MSG, and the common variants
              (year in the stamp, fractional seconds, ISO stamp, no hostname)
  * Cisco IOS <PRI>seq: *Mmm dd hh:mm:ss.mmm: %FAC-SEV-MNEMONIC: MSG
  * anything else: kept whole as the message, with the PRI if there is one.

Windows events (SolarWinds Event Log Forwarder, Snare, NXLog) also get their
event ID and the real computer name pulled out of the message text.

parse() never raises: a frame it cannot make sense of is still stored, with
its original bytes in Record.raw.
"""
import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from .records import Record

MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}

PRI_RE = re.compile(r"^<(\d{1,3})>")
# Mmm dd [yyyy] hh:mm:ss[.frac] [TZ]
BSD_TS_RE = re.compile(
    r"^\*?(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?:(?P<year>\d{4})\s+)?"
    r"(?P<h>\d{1,2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.(?P<frac>\d{1,9}))?"
    r"(?:\s+(?P<tz>[A-Z]{3,4}|[+-]\d{2}:?\d{2}))?:?\s+")
ISO_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+")
STRICT_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[+-]\d{2}:\d{2})?\Z")
CISCO_SEQ_RE = re.compile(r"^\d+:\s+")
CISCO_TAG_RE = re.compile(r"^%(?P<fac>[A-Z0-9_]+(?:-[A-Z0-9_]+)*)-(?P<sev>\d)-(?P<mn>[A-Z0-9_]+):\s*")
TAG_RE = re.compile(r"^(?P<tag>[^\s:\[\]]{1,128})(?:\[(?P<pid>[^\]\s]{0,128})\])?:\s?")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-:%]{0,254}\Z")

WINDOWS_HINT_RE = re.compile(
    r"MSWinEventLog|Microsoft-Windows|EventID|Event ID|Security-Auditing|AgentDevice=WindowsLog",
    re.IGNORECASE)
EVENT_ID_PATTERNS = [
    # SolarWinds / Snare tab layout: "... 2026<TAB>4625<TAB>Microsoft-Windows-Security-Auditing"
    re.compile(r"\b20\d{2}\s+(\d{1,5})\s+Microsoft-Windows", re.IGNORECASE),
    re.compile(r"\bEventID[=:\s\"]+(\d{1,5})\b", re.IGNORECASE),
    re.compile(r"\bEvent\s+ID[=:\s]+(\d{1,5})\b", re.IGNORECASE),
    re.compile(r"<EventID[^>]*>(\d{1,5})</EventID>", re.IGNORECASE),
]
WINDOWS_HOST_PATTERNS = [
    re.compile(r"\s(\S+)\s+MSWinEventLog", re.IGNORECASE),
    re.compile(r"Audit (?:Failure|Success)\s+(\S+)\s+\d+\s", re.IGNORECASE),
    re.compile(r"\bComputer(?:Name)?[=:]\s*\"?([^\s\\\",;]+)", re.IGNORECASE),
    re.compile(r"\bWorkstation Name:\s*([^\s\\]+)", re.IGNORECASE),
]
EVENT_TYPES = {"audit success", "audit failure", "success", "failure", "information", "warning",
               "error", "critical", "verbose", "success audit", "failure audit"}
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}\Z")


def _decode(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    return text.replace("\x00", "").strip("\r\n \t")


def _one_line(text: str) -> str:
    """Multi-line messages (Windows forwarders) become one line; raw keeps the original."""
    if "\n" in text or "\r" in text:
        text = re.sub(r"[\r\n]+", " ", text)
    return text.strip()


def _nil(value: str) -> Optional[str]:
    return None if value in ("-", "") else value


def _iso(ts: str) -> Optional[datetime]:
    try:
        ts = ts.replace(" ", "T", 1)
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        m = re.match(r"^(.*?\.)(\d+)(.*)$", ts)
        if m and len(m.group(2)) > 6:
            ts = m.group(1) + m.group(2)[:6] + m.group(3)
        if re.search(r"[+-]\d{4}$", ts):
            ts = ts[:-2] + ":" + ts[-2:]
        if not STRICT_ISO_RE.match(ts):         # RFC 3339 only; fromisoformat alone is lenient
            return None
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def _bsd_time(m: "re.Match", now_local: datetime) -> Optional[datetime]:
    """RFC 3164 stamps are local time with no year. Pick the year that puts the
    stamp nearest to now: a December stamp arriving in early January is last year."""
    try:
        mon = MONTHS[m.group("mon").lower()]
        frac = (m.group("frac") or "0")[:6].ljust(6, "0")
        args = (mon, int(m.group("day")), int(m.group("h")), int(m.group("m")),
                int(m.group("s")), int(frac))
        if m.group("year"):
            ts = datetime(int(m.group("year")), *args)
        else:
            ts = datetime(now_local.year, *args)
            if ts - now_local.replace(tzinfo=None) > timedelta(days=2):
                ts = ts.replace(year=now_local.year - 1)
        tz = m.group("tz")
        if tz and tz[0] in "+-":
            tz = tz.replace(":", "")
            off = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5]))
            return ts.replace(tzinfo=timezone(off if tz[0] == "+" else -off))
        if tz in ("UTC", "GMT"):
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone()                  # sender's local time = ours, with DST rules
    except (KeyError, ValueError):
        return None


def _parse_sd(text: str) -> Tuple[Optional[dict], str]:
    """RFC 5424 STRUCTURED-DATA. Returns (dict or None, rest of the text)."""
    if text.startswith("-"):
        return None, text[1:].lstrip(" ")
    if not text.startswith("["):
        return None, text
    out: dict = {}
    i, n = 0, len(text)
    while i < n and text[i] == "[":
        j = i + 1
        while j < n and text[j] not in " ]":
            j += 1
        sd_id = text[i + 1:j]
        params: dict = {}
        while j < n and text[j] == " ":
            j += 1
            k = j
            while k < n and text[k] != "=":
                k += 1
            name = text[j:k]
            if k + 1 >= n or text[k + 1] != '"':
                return (out or None), text          # malformed: keep it all as message
            k += 2
            val = []
            while k < n and text[k] != '"':
                if text[k] == "\\" and k + 1 < n and text[k + 1] in '"\\]':
                    k += 1
                val.append(text[k])
                k += 1
            value = "".join(val)
            if name in params:
                prev = params[name]
                params[name] = (prev if isinstance(prev, list) else [prev]) + [value]
            else:
                params[name] = value
            j = k + 1
        if j >= n or text[j] != "]":
            return (out or None), text
        out[sd_id] = params
        i = j + 1
    return (out or None), text[i:].lstrip(" ")


def _windows(rec: Record):
    msg = rec.message or ""
    if not WINDOWS_HINT_RE.search(msg):
        return
    if msg.startswith("MSWinEventLog\t"):
        # Snare / SolarWinds forwarder layout: MSWinEventLog, criticality, log,
        # counter, time, EVENT ID, source, user, [SID type,] event type, COMPUTER, ...
        f = msg.split("\t")
        if len(f) > 5 and f[5].strip().isdigit():
            rec.event_id = int(f[5])
        if not rec.hostname or IPV4_RE.match(rec.hostname) or ":" in rec.hostname:
            # The computer name follows the event type: field 9 in the SolarWinds
            # layout (no SID-type field), field 10 in Snare's.
            for i in (8, 9):
                if len(f) > i + 1 and f[i].strip().lower() in EVENT_TYPES:
                    h = f[i + 1].strip()
                    if h and h not in ("-", "N/A") and not IPV4_RE.match(h):
                        rec.hostname = h
                    break
        if rec.event_id is not None:
            return
    for p in EVENT_ID_PATTERNS:
        m = p.search(msg)
        if m:
            rec.event_id = int(m.group(1))
            break
    if not rec.hostname or IPV4_RE.match(rec.hostname) or ":" in rec.hostname:
        for p in WINDOWS_HOST_PATTERNS:
            m = p.search(msg)
            if m:
                h = m.group(1).strip()
                if h and h not in ("-", "N/A") and not IPV4_RE.match(h):
                    rec.hostname = h
                    break


def parse(data: bytes, source_ip: Optional[str], received_at: Optional[datetime] = None,
          now_local: Optional[datetime] = None) -> Record:
    received_at = received_at or datetime.now(timezone.utc)
    now_local = now_local or received_at.astimezone()
    rec = Record(received_at=received_at, raw=bytes(data), source_ip=source_ip)
    try:
        _parse_into(rec, _decode(data), now_local)
    except Exception:                                   # never lose a frame to a parser bug
        rec.message = _one_line(_decode(data))
    if not rec.hostname:
        rec.hostname = source_ip
    return rec


def _parse_into(rec: Record, text: str, now_local: datetime):
    m = PRI_RE.match(text)
    if m and int(m.group(1)) <= 191:
        pri = int(m.group(1))
        rec.facility, rec.severity = pri >> 3, pri & 7
        body = text[m.end():]
    else:
        rec.facility, rec.severity = 1, 5               # RFC 3164 default: user.notice
        body = text

    # ── RFC 5424 ──
    if body.startswith("1 "):
        parts = body[2:].split(" ", 5)
        if len(parts) == 6:
            ts, host, app, proc, msgid, rest = parts
            rec.source_ts = _iso(ts) if ts != "-" else None
            rec.hostname = _nil(host)
            rec.app_name, rec.proc_id, rec.msg_id = _nil(app), _nil(proc), _nil(msgid)
            rec.structured_data, msg = _parse_sd(rest)
            if msg.startswith("\ufeff"):
                msg = msg[1:]
            rec.message = _one_line(msg)
            _windows(rec)
            return

    # ── Cisco sequence number prefix ──
    seq = CISCO_SEQ_RE.match(body)
    if seq:
        body = body[seq.end():]

    # ── timestamp (BSD or ISO) ──
    m = BSD_TS_RE.match(body)
    if m:
        rec.source_ts = _bsd_time(m, now_local)
        body = body[m.end():]
    else:
        m = ISO_TS_RE.match(body)
        if m:
            rec.source_ts = _iso(m.group("ts"))
            body = body[m.end():]

    # ── Cisco %FAC-SEV-MNEMONIC (no hostname in the frame) ──
    c = CISCO_TAG_RE.match(body)
    if c:
        rec.app_name, rec.msg_id = c.group("fac"), c.group("mn")
        rec.message = _one_line(body[c.end():])
        return

    # ── hostname, unless the next token is already the tag ──
    if rec.source_ts is not None:
        first, _, after = body.partition(" ")
        if after and HOST_RE.match(first) and not first.endswith(":") and "[" not in first:
            rec.hostname = first
            body = after
            c = CISCO_TAG_RE.match(body)                # Cisco with "logging origin-id"
            if c:
                rec.app_name, rec.msg_id = c.group("fac"), c.group("mn")
                rec.message = _one_line(body[c.end():])
                return

    t = TAG_RE.match(body)
    if t and not body.startswith("MSWinEventLog"):
        rec.app_name, rec.proc_id = t.group("tag"), _nil(t.group("pid") or "")
        body = body[t.end():]
    elif body.startswith("MSWinEventLog"):
        rec.app_name = "MSWinEventLog"
    rec.message = _one_line(body)
    _windows(rec)
