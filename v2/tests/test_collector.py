"""Collector tests: parser and framing (no database needed), then end to end
over the network into a real PostgreSQL, then a network load test.

    python tests/test_collector.py                       # parser + framing only
    python tests/test_collector.py --writer-dsn "host=localhost dbname=syslog user=syslog_writer password=..."
                                   --admin-dsn  "host=localhost dbname=syslog user=postgres password=..."
                                   [--tls-cert server.crt --tls-key server.key] [--load]

The end-to-end part starts its own collector on spare ports (15514 UDP,
15468 TCP, 16514 TLS), so it can run next to a collector already using 514.
It leaves test rows in the database: run it against a test database.
"""
import argparse
import asyncio
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from syslog_core.collector import DEFAULTS, Collector  # noqa: E402
from syslog_core.listeners import FrameSplitter  # noqa: E402
from syslog_core.parser import parse  # noqa: E402

RESULTS = []
UDP, TCP, TLS = 15514, 15468, 16514


def ipv6_available():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


V6 = ipv6_available()


def check(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{'  ' + str(detail) if detail else ''}", flush=True)


# ── 1. parser ────────────────────────────────────────────────────────────
def parser_tests():
    now = datetime(2026, 12, 7, 12, 0).astimezone()
    p = lambda b: parse(b, "10.9.9.9", now_local=now)  # noqa: E731

    r = p(b'<34>1 2026-12-07T10:00:00.123456789Z dc01 sshd 123 ID47 '
          b'[ex@32473 iut="3" src="A\\"B"][x a="1" a="2"] \xef\xbb\xbfhello')
    check("RFC 5424 header fields", (r.hostname, r.app_name, r.proc_id, r.msg_id, r.facility, r.severity)
          == ("dc01", "sshd", "123", "ID47", 4, 2))
    check("RFC 5424 structured data (escapes, repeated names)",
          r.structured_data == {"ex@32473": {"iut": "3", "src": 'A"B'}, "x": {"a": ["1", "2"]}},
          r.structured_data)
    check("RFC 5424 BOM removed, 9-digit fraction accepted",
          r.message == "hello" and r.source_ts == datetime(2026, 12, 7, 10, 0, 0, 123456, timezone.utc))

    r = p(b"<13>Dec  7 10:01:02 rhel01 sshd[4711]: Failed password for root")
    check("RFC 3164", (r.hostname, r.app_name, r.proc_id, r.message, r.source_ts.hour)
          == ("rhel01", "sshd", "4711", "Failed password for root", 10))

    r = p(b"<30>Dec  7 10:01:02 kernel: no hostname")
    check("RFC 3164 without hostname falls back to sender IP",
          (r.hostname, r.app_name, r.message) == ("10.9.9.9", "kernel", "no hostname"))

    r = p(b"<189>123: *Dec  7 10:01:02.345: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin]")
    check("Cisco IOS", (r.app_name, r.msg_id, r.message, r.hostname, r.facility)
          == ("SEC_LOGIN", "LOGIN_SUCCESS", "Login Success [user: admin]", "10.9.9.9", 23))

    r = p(b"<189>Dec  7 2026 10:01:02 sw01 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down")
    check("Cisco with year and origin hostname", (r.hostname, r.app_name, r.msg_id) == ("sw01", "LINK", "UPDOWN"))

    r = p(b"<14>Dec 07 11:32:59 WIN-DC01 MSWinEventLog\t1\tSecurity\t1234\tMon Dec 07 11:32:56 2026\t4625\t"
          b"Microsoft-Windows-Security-Auditing\tN/A\tAudit Failure\tWIN-DC01\t12544\tAn account failed\r\nline two")
    check("Windows forwarder: event ID, host, one line",
          (r.event_id, r.hostname, "\n" in r.message, r.message.endswith("failed line two"))
          == (4625, "WIN-DC01", False, True))

    r = p(b"<14>Dec 07 11:00:00 10.1.1.22 MSWinEventLog\t1\tSystem\t7\tMon Dec 07 11:32:56 2026\t104\t"
          b"Service Control Manager\tN/A\tInformation\tWIN-FS01\t0\tThe System log file was cleared.")
    check("Windows forwarder, non-Microsoft source: event ID and computer by position",
          (r.event_id, r.hostname) == (104, "WIN-FS01"), (r.event_id, r.hostname))
    r = p(b"<14>Dec 07 11:00:00 10.1.1.23 MSWinEventLog\t1\tSecurity\t9\tMon Dec 07 11:32:56 2026\t4624\t"
          b"Microsoft-Windows-Security-Auditing\tN/A\tN/A\tSuccess Audit\tWIN-APP01\tLogon\t\tAn account was logged on.")
    check("Snare layout (with SID-type field)", (r.event_id, r.hostname) == (4624, "WIN-APP01"), (r.event_id, r.hostname))

    r = p(b"<13>2026-12-07T10:00:00-05:00 host1 app: iso stamp")
    check("ISO stamp in RFC 3164 position", (r.hostname, r.app_name, r.message) == ("host1", "app", "iso stamp"))

    r = parse(b"<13>Dec 31 23:59:59 h t: x", "1.1.1.1", now_local=datetime(2027, 1, 1, 0, 0, 5).astimezone())
    check("December stamp arriving in January is last year", r.source_ts.year == 2026)

    raws = [b"plain text", b"<999>bad pri", b"", b"\x00\xff\xfe<13>", b"<13>1 - - - - - -", b"<13>1 broken"]
    ok = all(parse(x, "1.2.3.4").raw == x for x in raws)
    check("unparseable frames kept whole (never raise, raw kept)", ok)


def redact_copy_test():
    core = (ROOT / "syslog_core" / "redact.py").read_text(encoding="utf-8").split("import re\n", 1)[1].strip()
    tool = (ROOT / "tools" / "export_sample.py").read_text(encoding="utf-8")
    check("export_sample.py carries the same masking code as syslog_core/redact.py", core in tool)


# ── 2. TCP framing ───────────────────────────────────────────────────────
def framing_tests():
    fs = FrameSplitter(100)
    out = fs.feed(b"<13>one\n<13>tw") + fs.feed(b"o\r\n15 <13>octet\nsplit") + fs.feed(b"<13>after\n")
    check("newline + octet framing on one stream, split across reads",
          out == [b"<13>one", b"<13>two", b"<13>octet\nsplit", b"<13>after"], out)
    fs = FrameSplitter(10)
    out = fs.feed(b"<13>abcdefghijklmnop\n<13>ok\n")
    check("over-long line truncated, next frame intact", out == [b"<13>abcdef", b"<13>ok"] and fs.truncated == 1, out)
    fs = FrameSplitter(10)
    out = fs.feed(b"20 <13>abcdefghijklmnop") + fs.feed(b"15 <13>abcdefghijk")
    check("over-long octet frame truncated, next frame intact",
          out == [b"<13>abcdef", b"<13>abcdef"] and fs.truncated == 2, out)
    fs = FrameSplitter(100)
    out = fs.feed(b"<13>no newline at close")
    check("last frame without newline kept at close", out == [] and fs.flush() == [b"<13>no newline at close"])


# ── 3. end to end ────────────────────────────────────────────────────────
class Runner:
    """Runs a Collector on its own thread and event loop."""

    def __init__(self, cfg):
        self.c = Collector(cfg)
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.opened = self.loop.run_until_complete(self.c.start())
        self.ready.set()
        self.loop.run_forever()

    def start(self):
        self.t.start()
        self.ready.wait(30)
        return self.opened

    def stop(self):
        asyncio.run_coroutine_threadsafe(self.c.shutdown(), self.loop).result(120)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.t.join(10)


def e2e_tests(a, admin):
    import psycopg
    spool = Path(tempfile.mkdtemp(prefix="collector_test_"))
    cfg = {k: dict(v) for k, v in DEFAULTS.items()}
    cfg["database"].update(dsn=a.writer_dsn, spool_dir=str(spool / "spool"), flush_interval=0.3)
    cfg["listen"].update(hosts=["127.0.0.1", "::1"] if V6 else ["127.0.0.1"], max_message=2048)
    cfg["udp"].update(port=UDP)
    cfg["tcp"].update(ports=[TCP])
    cfg["status"].update(file=str(spool / "status.json"))
    cfg["log"].update(file="")
    if a.tls_cert:
        cfg["tls"].update(enabled=True, port=TLS, certfile=a.tls_cert, keyfile=a.tls_key)
    run = Runner(cfg)
    opened = run.start()
    expected = (2 if V6 else 1) * (3 if a.tls_cert else 2)
    check("collector started", opened == expected,
          f"{opened} sockets" + ("" if V6 else "; IPv6 not available here, IPv4 only"))

    tag = f"E2E{int(time.time())}"

    def rows(like):
        return admin.execute(
            "SELECT hostname, app_name, event_id, host(source_ip), message, raw FROM syslog.messages "
            "WHERE message LIKE %s ORDER BY id", (like,)).fetchall()

    def wait_rows(like, n, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            r = rows(like)
            if len(r) >= n:
                return r
            time.sleep(0.3)
        return rows(like)

    # UDP, v4 and v6
    u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u4.sendto(f"<13>Dec  7 10:01:02 rhel01 sshd[1]: {tag}-udp4 hello".encode(), ("127.0.0.1", UDP))
    if V6:
        u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        u6.sendto(f"<14>1 - win01 app - - - {tag}-udp6 hello".encode(), ("::1", UDP))
        r = wait_rows(f"{tag}-udp%", 2)
        check("UDP over IPv4 and IPv6 stored",
              sorted((x[0], x[3]) for x in r) == [("rhel01", "127.0.0.1"), ("win01", "::1")], r)
    else:
        r = wait_rows(f"{tag}-udp%", 1)
        check("UDP over IPv4 stored (IPv6 not available here)", [(x[0], x[3]) for x in r] == [("rhel01", "127.0.0.1")])

    # TCP, mixed framing, split writes, oversize, last frame without newline
    s = socket.create_connection(("127.0.0.1", TCP))
    m1 = f"<13>Dec  7 10:01:02 h1 app: {tag}-tcp one".encode()
    m2 = f"<13>Dec  7 10:01:02 h1 app: {tag}-tcp two\nwith newline".encode()
    big = f"<13>Dec  7 10:01:02 h1 app: {tag}-tcp big ".encode() + b"x" * 5000
    stream = m1 + b"\n" + str(len(m2)).encode() + b" " + m2 + big + b"\n"
    for i in range(0, len(stream), 7):
        s.sendall(stream[i:i + 7])
    s.sendall(f"<13>Dec  7 10:01:02 h1 app: {tag}-tcp last".encode())
    s.close()
    r = wait_rows(f"{tag}-tcp%", 4)
    msgs = [x[4] for x in r]
    check("TCP: newline and octet framing, byte-by-byte delivery", len(r) == 4 and msgs[0].endswith("one")
          and msgs[1].endswith("two with newline") and msgs[3].endswith("last"), "" if len(r) == 4 else msgs)
    check("TCP: over-long frame cut to max_message, not dropped", len(r) >= 3 and len(r[2][5]) == 2048)

    # TLS
    if a.tls_cert:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        t = ctx.wrap_socket(socket.create_connection(("127.0.0.1", TLS)), server_hostname="localhost")
        for i in range(3):
            m = f"<34>1 2026-12-07T10:00:00Z tlshost app - - - {tag}-tls {i}".encode()
            t.sendall(str(len(m)).encode() + b" " + m)
        t.close()
        r = wait_rows(f"{tag}-tls%", 3)
        check("TLS (RFC 5425 octet framing) stored", len(r) == 3 and r[0][0] == "tlshost", len(r))
        try:
            plain = socket.create_connection(("127.0.0.1", TLS))
            plain.sendall(b"<13>not tls\n")
            plain.close()
        except OSError:
            pass
        time.sleep(1)
        check("plain text sent to the TLS port is refused, listener keeps running",
              run.c.listeners.stats()[f"tls/{TLS}"]["connections"] >= 1)

    # Windows forwarder through the whole path
    w = (f"<14>Dec 07 11:32:59 WIN-DC01 MSWinEventLog\t1\tSecurity\t1\tMon Dec 07 11:32:56 2026\t4625\t"
         f"Microsoft-Windows-Security-Auditing\tN/A\tAudit Failure\tWIN-DC01\t12544\t{tag}-win failed").encode()
    u4.sendto(w, ("127.0.0.1", UDP))
    r = wait_rows(f"%{tag}-win%", 1)
    check("Windows event stored with event ID and host", bool(r) and r[0][0] == "WIN-DC01" and r[0][2] == 4625)

    # Shutdown writes everything still queued
    s = socket.create_connection(("127.0.0.1", TCP))
    s.sendall(b"".join(f"<13>Dec  7 10:01:02 h app: {tag}-stop {i}\n".encode() for i in range(3000)))
    s.close()
    time.sleep(0.5)
    run.stop()
    n = admin.execute("SELECT count(*) FROM syslog.messages WHERE message LIKE %s", (f"{tag}-stop%",)).fetchone()[0]
    check("stop: every queued message written before exit", n == 3000, f"{n}/3000 written")
    check("status file written", (spool / "status.json").exists())
    bad = admin.execute("SELECT count(*) FROM syslog.verify_integrity()").fetchone()[0]
    check("integrity chain intact after collector writes", bad == 0, bad)
    shutil.rmtree(spool, ignore_errors=True)
    return psycopg


# ── 4. load over the network ─────────────────────────────────────────────
def load_tests(a, admin):
    spool = Path(tempfile.mkdtemp(prefix="collector_load_"))
    cfg = {k: dict(v) for k, v in DEFAULTS.items()}
    cfg["database"].update(dsn=a.writer_dsn, spool_dir=str(spool / "spool"))
    cfg["listen"].update(hosts=["127.0.0.1"])
    cfg["udp"].update(port=UDP)
    cfg["tcp"].update(ports=[TCP])
    cfg["status"].update(file="")
    cfg["log"].update(file="")
    run = Runner(cfg)
    run.start()
    sample = "<14>Dec 07 11:32:59 WIN-DC01 MSWinEventLog\t1\tSecurity\t{i}\tMon Dec 07 11:32:56 2026\t4624\t" \
             "Microsoft-Windows-Security-Auditing\tN/A\tAudit Success\tWIN-DC01\t12544\t{tag} An account was " \
             "successfully logged on. Subject: Security ID: S-1-5-18 Account Name: WIN-DC01$ " + "x" * 300

    def send_udp(tag, rate, seconds):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        n = int(rate * seconds)
        start = time.perf_counter()
        for i in range(n):
            d = start + i / rate - time.perf_counter()
            if d > 0:
                time.sleep(d)
            s.sendto(sample.format(i=i, tag=tag).encode(), ("127.0.0.1", UDP))
        return n

    def landed(tag, n, timeout=60):
        end = time.time() + timeout
        got = 0
        while time.time() < end:
            got = admin.execute("SELECT count(*) FROM syslog.messages WHERE message LIKE %s",
                                (f"%{tag} An account%",)).fetchone()[0]
            if got >= n:
                break
            time.sleep(0.5)
        return got

    t0 = int(time.time())
    for label, rate, secs in (("sustained 556/s (Kiwi's 2M/hour) for 60 s, UDP", 556, 60),
                              ("burst 5,000/s for 10 s, UDP", 5000, 10)):
        tag = f"LOAD{t0}{rate}"
        n = send_udp(tag, rate, secs)
        got = landed(tag, n)
        check(label, got == n, f"{got}/{n} stored")

    tag = f"LOADTCP{t0}"
    s = socket.create_connection(("127.0.0.1", TCP))
    n = 100_000
    start = time.perf_counter()
    s.sendall(b"".join((sample.format(i=i, tag=tag) + "\n").encode() for i in range(n)))
    s.close()
    got = landed(tag, n, 180)
    took = time.perf_counter() - start
    check("max over TCP: 100,000 messages", got == n, f"{got}/{n} in {took:.1f}s = {got / took:,.0f}/s")
    run.stop()
    shutil.rmtree(spool, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--writer-dsn")
    ap.add_argument("--admin-dsn")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--load", action="store_true")
    a = ap.parse_args()
    parser_tests()
    redact_copy_test()
    framing_tests()
    if a.writer_dsn and a.admin_dsn:
        import psycopg
        with psycopg.connect(a.admin_dsn, autocommit=True) as admin:
            e2e_tests(a, admin)
            if a.load:
                load_tests(a, admin)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed" + (f"; FAILED: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
