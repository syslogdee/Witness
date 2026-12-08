"""The collector service: listeners -> parser -> PgStore.

    python -m syslog_core.collector --config collector.toml

Stops cleanly on Ctrl+C / Ctrl+Break, or when the stop file appears
(stop_collector.bat creates it): listeners close first,
then everything still queued is written or spooled, so nothing received is lost.
Writes a status JSON file every few seconds (counters for every listener and
for the store) for the console and for monitoring.
"""
import argparse
import asyncio
import json
import logging
import logging.handlers
import os
import signal
import sys
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .listeners import Listeners, tls_context
from .store import PgStore

log = logging.getLogger("syslog_core.collector")

DEFAULTS = {
    "database": {"dsn": "", "spool_dir": "spool", "retention_days": 730,
                 "batch_size": 2000, "flush_interval": 1.0},
    "listen": {"hosts": ["0.0.0.0", "::"], "max_message": 65536,
               "max_connections": 2000, "idle_timeout": 900},
    "udp": {"enabled": True, "port": 514, "receive_buffer_mb": 8},
    "tcp": {"enabled": True, "ports": [1468, 601]},
    "tls": {"enabled": False, "port": 6514, "certfile": "", "keyfile": "", "cafile": "",
            "require_client_cert": False},
    "status": {"file": "status.json", "interval": 5, "stop_file": "STOP"},
    "log": {"file": "collector.log", "level": "INFO", "max_mb": 50, "keep": 10},
}


def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        user = tomllib.load(f)
    cfg = {k: dict(v) for k, v in DEFAULTS.items()}
    for section, values in user.items():
        if section not in cfg:
            raise ValueError(f"unknown section [{section}] in {path}")
        for key, value in values.items():
            if key not in cfg[section]:
                raise ValueError(f"unknown setting {key} in [{section}] of {path}")
            cfg[section][key] = value
    if not cfg["database"]["dsn"]:
        cfg["database"]["dsn"] = os.environ.get("SYSLOG_DSN", "")
    if not cfg["database"]["dsn"]:
        raise ValueError("no database dsn: set [database] dsn or the SYSLOG_DSN variable")
    base = Path(path).resolve().parent
    for section, key in (("database", "spool_dir"), ("status", "file"), ("status", "stop_file"),
                         ("log", "file"),
                         ("tls", "certfile"), ("tls", "keyfile"), ("tls", "cafile")):
        v = cfg[section][key]
        if v and not Path(v).is_absolute():
            cfg[section][key] = str(base / v)
    return cfg


def setup_logging(cfg: dict):
    root = logging.getLogger()
    root.setLevel(cfg["log"]["level"].upper())
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    if cfg["log"]["file"]:
        Path(cfg["log"]["file"]).parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            cfg["log"]["file"], maxBytes=int(cfg["log"]["max_mb"]) * 1024 * 1024,
            backupCount=int(cfg["log"]["keep"]), encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    root.addHandler(sh)


class Collector:
    def __init__(self, cfg: dict, store=None):
        self.cfg = cfg
        db = cfg["database"]
        self.store = store or PgStore(db["dsn"], db["spool_dir"],
                                      batch_size=int(db["batch_size"]),
                                      flush_interval=float(db["flush_interval"]),
                                      retention_days=int(db["retention_days"]))
        ls = cfg["listen"]
        self.listeners = Listeners(self.store.submit, int(ls["max_message"]),
                                   int(ls["max_connections"]), float(ls["idle_timeout"]))
        self.started = time.time()
        self._stop = None

    async def start(self) -> int:
        """Start the store and every enabled listener. Returns how many sockets are open."""
        self.store.start()
        hosts = list(self.cfg["listen"]["hosts"])
        n = 0
        if self.cfg["udp"]["enabled"]:
            n += await self.listeners.start_udp(
                hosts, int(self.cfg["udp"]["port"]),
                int(self.cfg["udp"]["receive_buffer_mb"]) * 1024 * 1024)
        if self.cfg["tcp"]["enabled"]:
            for port in self.cfg["tcp"]["ports"]:
                n += await self.listeners.start_stream(hosts, int(port))
        t = self.cfg["tls"]
        if t["enabled"]:
            ctx = tls_context(t["certfile"], t["keyfile"], t["cafile"], t["require_client_cert"])
            n += await self.listeners.start_stream(hosts, int(t["port"]), ctx)
        return n

    def stats(self) -> dict:
        return {
            "version": __version__,
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "uptime_s": int(time.time() - self.started),
            "listeners": self.listeners.stats(),
            "store": self.store.stats(),
        }

    def write_status(self):
        path = self.cfg["status"]["file"]
        if not path:
            return
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.stats(), f, indent=2, default=str)
            os.replace(tmp, path)
        except OSError as e:
            log.warning("cannot write status file: %s", e)

    async def run(self):
        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()

        def request_stop(*_):
            loop.call_soon_threadsafe(self._stop.set)

        for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if sig is not None:
                try:
                    signal.signal(sig, request_stop)
                except (ValueError, OSError):
                    pass

        stop_file = self.cfg["status"]["stop_file"]
        if stop_file and os.path.exists(stop_file):
            os.remove(stop_file)                        # left over from an earlier stop
        opened = await self.start()
        if opened == 0:
            log.error("no listener could start; stopping")
            await self.shutdown()
            return 2
        log.info("collector %s running; %d sockets open", __version__, opened)
        interval = float(self.cfg["status"]["interval"])
        last_log = time.time()
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), interval)
            except asyncio.TimeoutError:
                pass
            self.write_status()
            stop_file = self.cfg["status"]["stop_file"]
            if stop_file and os.path.exists(stop_file):
                log.info("stop requested by %s", stop_file)
                break
            if time.time() - last_log >= 60:
                last_log = time.time()
                s = self.stats()
                recv = sum(v.get("received", 0) for v in s["listeners"].values())
                st = s["store"]
                log.info("received %d, written %s, queue %s, spool %s, db %s",
                         recv, st.get("written"), st.get("queue_depth"),
                         st.get("spool_files"), "up" if st.get("db_up") else "DOWN")
        await self.shutdown()
        return 0

    def stop(self):
        if self._stop is not None:
            self._stop.set()

    async def shutdown(self):
        log.info("stopping: closing listeners")
        await self.listeners.close()
        log.info("stopping: writing what is still queued")
        await asyncio.get_running_loop().run_in_executor(None, self.store.stop)
        self.write_status()
        stop_file = self.cfg["status"]["stop_file"]
        if stop_file and os.path.exists(stop_file):
            try:
                os.remove(stop_file)                    # tells "--stop" we are done
            except OSError:
                pass
        log.info("stopped")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Syslog collector")
    ap.add_argument("--config", required=True, help="path to collector.toml")
    ap.add_argument("--check", action="store_true", help="check the config and the database, then exit")
    ap.add_argument("--stop", action="store_true", help="ask the running collector to stop cleanly, and wait")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    if a.stop:
        stop_file = cfg["status"]["stop_file"]
        Path(stop_file).parent.mkdir(parents=True, exist_ok=True)
        Path(stop_file).touch()
        print("stop requested; waiting for the collector to finish writing...")
        for _ in range(240):
            if not os.path.exists(stop_file):
                print("collector stopped")
                return 0
            time.sleep(0.5)
        os.remove(stop_file)
        print("no running collector answered within 2 minutes (is it running?)")
        return 1
    setup_logging(cfg)
    if a.check:
        import psycopg
        with psycopg.connect(cfg["database"]["dsn"], connect_timeout=10) as conn:
            n = conn.execute("SELECT count(*) FROM syslog.ingest_batches").fetchone()[0]
        print(f"config OK; database reachable; {n} batches stored so far")
        return 0
    return asyncio.run(Collector(cfg).run())


if __name__ == "__main__":
    sys.exit(main())
