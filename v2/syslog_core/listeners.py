"""Network listeners: UDP, TCP and TLS syslog, all on one asyncio loop.

Every frame received is parsed (parser.parse never raises) and handed to the
store (store.submit never blocks for long and never raises), so a listener
never stops because of what a sender sent.

TCP and TLS accept both framings from RFC 6587 on the same port, per frame:
  * octet counting:   "<len> <syslog message>"   (RFC 5425 / RFC 6587 3.4.1)
  * newline framing:  "<syslog message>\n"        (RFC 6587 3.4.2, most senders)
"""
import asyncio
import logging
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

from .parser import parse

log = logging.getLogger("syslog_core.listeners")

OCTET_RE = re.compile(rb"^([1-9]\d{0,5}) <")


def _ip(addr) -> Optional[str]:
    if not addr:
        return None
    ip = addr[0]
    if ip.startswith("::ffff:") and "." in ip:      # IPv4 mapped into IPv6
        ip = ip[7:]
    return ip.split("%")[0]


class Counters(dict):
    def __init__(self, *names):
        super().__init__({n: 0 for n in names})

    def add(self, name, n=1):
        self[name] = self.get(name, 0) + n


class FrameSplitter:
    """Cuts a TCP byte stream into syslog frames. Frames longer than max_len
    are truncated to max_len (the rest is skipped), never dropped."""

    def __init__(self, max_len: int):
        self.max_len = max_len
        self.buf = bytearray()
        self.skip = 0                 # bytes still to discard (octet frame too long)
        self.skip_to_lf = False       # discarding the tail of an over-long line
        self.truncated = 0

    def feed(self, data: bytes) -> List[bytes]:
        self.buf += data
        out: List[bytes] = []
        while self.buf:
            if self.skip:
                n = min(self.skip, len(self.buf))
                del self.buf[:n]
                self.skip -= n
                continue
            if self.skip_to_lf:
                i = self.buf.find(b"\n")
                if i < 0:
                    self.buf.clear()
                    break
                del self.buf[:i + 1]
                self.skip_to_lf = False
                continue
            m = OCTET_RE.match(self.buf[:8])
            if m:
                length = int(m.group(1))
                start = len(m.group(1)) + 1
                if len(self.buf) - start >= min(length, self.max_len):
                    take = min(length, self.max_len)
                    out.append(bytes(self.buf[start:start + take]))
                    rest = length - take
                    del self.buf[:start + take]
                    if rest:
                        self.truncated += 1
                        self.skip = rest
                    continue
                break
            i = self.buf.find(b"\n")
            if i >= 0 and i <= self.max_len:
                frame = bytes(self.buf[:i]).rstrip(b"\r\x00")
                del self.buf[:i + 1]
                if frame.strip():
                    out.append(frame)
                continue
            if len(self.buf) > self.max_len:
                out.append(bytes(self.buf[:self.max_len]))
                self.truncated += 1
                del self.buf[:self.max_len]
                self.skip_to_lf = True
                continue
            break
        return out

    def flush(self) -> List[bytes]:
        """Connection closed: whatever is left is the last frame."""
        rest = bytes(self.buf).strip(b"\r\n\x00 ")
        self.buf.clear()
        if self.skip or self.skip_to_lf or not rest:
            return []
        m = OCTET_RE.match(rest[:8])
        if m:
            rest = rest[len(m.group(1)) + 1:]
        return [rest[:self.max_len]]


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, deliver: Callable[[bytes, Optional[str]], None], counters: Counters):
        self.deliver = deliver
        self.c = counters

    def datagram_received(self, data, addr):
        self.c.add("received")
        self.c.add("bytes", len(data))
        self.deliver(data, _ip(addr))

    def error_received(self, exc):
        self.c.add("errors")
        log.debug("UDP error: %s", exc)


class Listeners:
    """Starts and stops every configured listener. `submit` is store.submit."""

    def __init__(self, submit: Callable, max_message: int = 65536,
                 max_connections: int = 2000, idle_timeout: float = 900.0):
        self.submit = submit
        self.max_message = max_message
        self.max_connections = max_connections
        self.idle_timeout = idle_timeout
        self.counters = {}
        self._servers: list = []
        self._transports: list = []
        self._conns: set = set()

    # ── delivery ─────────────────────────────────────────────────────────
    def _deliver(self, data: bytes, ip: Optional[str]):
        if len(data) > self.max_message:
            data = data[:self.max_message]
        self.submit(parse(data, ip, datetime.now(timezone.utc)))

    # ── UDP ──────────────────────────────────────────────────────────────
    async def start_udp(self, hosts: List[str], port: int, rcvbuf: int = 8 * 1024 * 1024):
        c = self.counters.setdefault(f"udp/{port}", Counters("received", "bytes", "errors"))
        loop = asyncio.get_running_loop()
        bound = 0
        for host in hosts:
            fam = socket.AF_INET6 if ":" in host else socket.AF_INET
            try:
                sock = socket.socket(fam, socket.SOCK_DGRAM)
                if fam == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
                except OSError:
                    pass
                sock.bind((host, port))
            except OSError as e:
                log.warning("UDP %s port %d: cannot listen (%s)", host, port, e)
                continue
            t, _ = await loop.create_datagram_endpoint(
                lambda: _UdpProtocol(self._deliver, c), sock=sock)
            self._transports.append(t)
            bound += 1
            log.info("UDP listening on %s port %d (receive buffer %d KB)", host, port,
                     sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) // 1024)
        return bound

    # ── TCP / TLS ────────────────────────────────────────────────────────
    async def start_stream(self, hosts: List[str], port: int,
                           tls: Optional[ssl.SSLContext] = None) -> int:
        name = f"{'tls' if tls else 'tcp'}/{port}"
        c = self.counters.setdefault(name, Counters(
            "received", "bytes", "connections", "open", "refused", "truncated",
            "idle_closed", "errors"))
        bound = 0
        for host in hosts:
            try:
                srv = await asyncio.start_server(
                    lambda r, w: self._handle(r, w, c), host=host, port=port, ssl=tls,
                    reuse_address=True, backlog=512,
                    ssl_handshake_timeout=15 if tls else None)
            except OSError as e:
                log.warning("%s on %s: cannot listen (%s)", name.upper(), host, e)
                continue
            self._servers.append(srv)
            bound += 1
            log.info("%s listening on %s port %d", "TLS" if tls else "TCP", host, port)
        return bound

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      c: Counters):
        ip = _ip(writer.get_extra_info("peername"))
        if len(self._conns) >= self.max_connections:
            c.add("refused")
            writer.close()
            return
        task = asyncio.current_task()
        self._conns.add(task)
        c.add("connections")
        c.add("open")
        fs = FrameSplitter(self.max_message)
        try:
            while True:
                try:
                    data = await asyncio.wait_for(reader.read(65536), self.idle_timeout)
                except asyncio.TimeoutError:
                    c.add("idle_closed")
                    break
                if not data:
                    break
                c.add("bytes", len(data))
                frames = fs.feed(data)
                for f in frames:
                    self._deliver(f, ip)
                c.add("received", len(frames))
        except (ConnectionError, ssl.SSLError, OSError) as e:
            c.add("errors")
            log.debug("connection from %s ended: %s", ip, e)
        except asyncio.CancelledError:
            pass
        finally:
            for f in fs.flush():
                self._deliver(f, ip)
                c.add("received")
            c.add("truncated", fs.truncated)
            c.add("open", -1)
            self._conns.discard(task)
            try:
                writer.close()
            except Exception:
                pass

    # ── shutdown ─────────────────────────────────────────────────────────
    async def close(self):
        for t in self._transports:
            t.close()
        for s in self._servers:
            s.close()
        for task in list(self._conns):
            task.cancel()
        if self._conns:
            await asyncio.wait(list(self._conns), timeout=5)
        for s in self._servers:
            try:
                await asyncio.wait_for(s.wait_closed(), 5)
            except (asyncio.TimeoutError, Exception):
                pass

    def stats(self) -> dict:
        return {k: dict(v) for k, v in self.counters.items()}


def tls_context(certfile: str, keyfile: Optional[str] = None, cafile: Optional[str] = None,
                require_client_cert: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile, keyfile or None)
    if cafile:
        ctx.load_verify_locations(cafile)
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
