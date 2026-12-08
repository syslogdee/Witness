"""Disk spool: holds batches the database could not take, until it can.

Each batch is one JSON-lines file, written to a .tmp name and renamed, so a
crash never leaves a half-written batch that looks complete. Files replay
oldest first. A file that cannot be read is moved to quarantine, never deleted.
"""
import json
import os
import threading
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .records import Record


class Spool:
    def __init__(self, directory: str, max_bytes: int = 100 * 1024**3):
        self.dir = Path(directory)
        self.quarantine = self.dir / "quarantine"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.quarantine.mkdir(exist_ok=True)
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._seq = 0
        for tmp in self.dir.glob("*.tmp"):      # leftovers from a crash mid-write
            tmp.rename(self.quarantine / tmp.name)
        files = list(self.dir.glob("*.jsonl"))
        self._files, self._bytes = len(files), sum(f.stat().st_size for f in files)

    def _name(self) -> str:
        self._seq += 1
        return f"{time.strftime('%Y%m%dT%H%M%S')}_{time.time_ns() % 10**9:09d}_{self._seq:06d}.jsonl"

    def size(self) -> Tuple[int, int]:
        """(files, bytes) waiting in the spool."""
        return self._files, self._bytes

    def _forget(self, path: Path):
        try:
            n = path.stat().st_size
        except OSError:
            return
        with self._lock:
            self._files -= 1
            self._bytes -= n

    def put(self, records: List[Record]) -> bool:
        """Write a batch to disk. False if the spool is full (caller counts a drop)."""
        if not records:
            return True
        with self._lock:
            if self._bytes >= self.max_bytes:
                return False
            final = self.dir / self._name()
            tmp = final.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                for r in records:
                    f.write(json.dumps(r.to_spool(), separators=(",", ":")))
                    f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, final)
            self._files += 1
            self._bytes += final.stat().st_size
            return True

    def put_quarantine(self, records: List[Record]):
        """Keep rows the database refused, for inspection. Never counted as spooled."""
        with self._lock:
            path = self.quarantine / self._name()
            with open(path, "w", encoding="utf-8") as f:
                for r in records:
                    f.write(json.dumps(r.to_spool(), separators=(",", ":")) + "\n")

    def oldest(self) -> Optional[Path]:
        files = sorted(self.dir.glob("*.jsonl"))
        return files[0] if files else None

    def read(self, path: Path) -> Optional[List[Record]]:
        """Records in a spool file, or None (and the file is quarantined) if unreadable."""
        try:
            with open(path, encoding="utf-8") as f:
                return [Record.from_spool(json.loads(line)) for line in f if line.strip()]
        except (OSError, ValueError, KeyError, TypeError):
            self.set_aside(path)
            return None

    def done(self, path: Path):
        self._forget(path)
        path.unlink(missing_ok=True)

    def set_aside(self, path: Path):
        self._forget(path)
        try:
            path.rename(self.quarantine / path.name)
        except OSError:
            pass
