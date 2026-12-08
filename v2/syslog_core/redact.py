"""Masks names and addresses in log text, keeping its shape.

The same real value always becomes the same stand-in within one run
(10.20.30.40 -> 10.0.0.7 every time, jdoe -> user0003), so a parser sees
exactly the structure it would see in the real message.

tools/export_sample.py carries a copy of this code (it runs on the old
server, which has no syslog_core); keep the two the same.
"""
import re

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
