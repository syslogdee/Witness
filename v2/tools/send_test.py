"""Send test syslog messages to a collector, over UDP, TCP or TLS.

    python tools/send_test.py --host 127.0.0.1                  # one of each format, UDP 514
    python tools/send_test.py --host 127.0.0.1 --proto tcp --port 1468
    python tools/send_test.py --host 127.0.0.1 --proto tls --port 6514 --insecure
    python tools/send_test.py --host 127.0.0.1 --rate 556 --seconds 60 --tag LOAD1

Every message carries a tag (default: SENDTEST-<time>) so it can be found:
    SELECT count(*) FROM syslog.messages WHERE message LIKE '%SENDTEST-...%';
"""
import argparse
import socket
import ssl
import time
from datetime import datetime

SAMPLES = [
    "<34>1 {iso} testhost-5424 sshd 4711 ID47 [origin ip=\"10.0.0.1\"] {tag} RFC 5424 message {n}",
    "<13>{bsd} testhost-3164 sshd[4711]: {tag} RFC 3164 message {n}",
    "<189>{n}: *{bsd}.123: %SEC_LOGIN-5-LOGIN_SUCCESS: {tag} Cisco message {n}",
    "<14>{bsd} TESTWIN01 MSWinEventLog\t1\tSecurity\t{n}\t{ctime}\t4625\t"
    "Microsoft-Windows-Security-Auditing\tN/A\tAudit Failure\tTESTWIN01\t12544\t{tag} Windows message {n}",
]


def frames(tag: str, count: int):
    for n in range(count):
        now = datetime.now().astimezone()
        yield SAMPLES[n % len(SAMPLES)].format(
            iso=now.isoformat(timespec="milliseconds"), bsd=now.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1),
            ctime=now.strftime("%a %b %d %H:%M:%S %Y"), tag=tag, n=n).encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--proto", choices=("udp", "tcp", "tls"), default="udp")
    ap.add_argument("--port", type=int)
    ap.add_argument("--count", type=int, default=4)
    ap.add_argument("--rate", type=float, default=0, help="messages per second (0 = as fast as possible)")
    ap.add_argument("--seconds", type=float, default=0, help="with --rate: send for this long")
    ap.add_argument("--tag", default=f"SENDTEST-{int(time.time())}")
    ap.add_argument("--octet", action="store_true", help="TCP/TLS: octet-counted framing")
    ap.add_argument("--insecure", action="store_true", help="TLS: do not verify the server certificate")
    a = ap.parse_args()
    port = a.port or {"udp": 514, "tcp": 1468, "tls": 6514}[a.proto]
    count = int(a.rate * a.seconds) if a.rate and a.seconds else a.count

    fam = socket.AF_INET6 if ":" in a.host else socket.AF_INET
    if a.proto == "udp":
        s = socket.socket(fam, socket.SOCK_DGRAM)
        send = lambda b: s.sendto(b, (a.host, port))  # noqa: E731
    else:
        s = socket.create_connection((a.host, port), timeout=10)
        if a.proto == "tls":
            ctx = ssl.create_default_context()
            if a.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=a.host)
        if a.octet:
            send = lambda b: s.sendall(str(len(b)).encode() + b" " + b)  # noqa: E731
        else:
            send = lambda b: s.sendall(b + b"\n")  # noqa: E731

    start = time.perf_counter()
    for i, f in enumerate(frames(a.tag, count)):
        if a.rate:
            due = start + i / a.rate
            delay = due - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
        send(f)
    took = time.perf_counter() - start
    s.close()
    print(f"sent {count} messages over {a.proto.upper()} to {a.host}:{port} in {took:.1f}s "
          f"({count / took if took else count:.0f}/s); tag {a.tag}")


if __name__ == "__main__":
    main()
