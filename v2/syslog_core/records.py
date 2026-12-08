"""The message record handed from the collector to storage."""
import base64
import ipaddress
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from typing import Optional


def _clean_text(value: Optional[str], limit: int = 0) -> Optional[str]:
    """PostgreSQL text cannot hold NUL characters; strip them (raw keeps the bytes)."""
    if value is None:
        return None
    value = str(value).replace("\x00", "")
    return value[:limit] if limit else value


def _clean_ip(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(str(value).split("%")[0]))
    except ValueError:
        return None


@dataclass(slots=True)
class Record:
    """One received syslog message. Only received_at and raw are required."""
    received_at: datetime
    raw: bytes
    source_ip: Optional[str] = None
    hostname: Optional[str] = None
    source_ts: Optional[datetime] = None
    facility: Optional[int] = None
    severity: Optional[int] = None
    app_name: Optional[str] = None
    proc_id: Optional[str] = None
    msg_id: Optional[str] = None
    event_id: Optional[int] = None
    message: Optional[str] = None
    structured_data: Optional[dict] = field(default=None)

    def normalized(self) -> "Record":
        """Copy with values made safe for the database."""
        rec = Record(**{f.name: getattr(self, f.name) for f in fields(self)})
        if rec.received_at.tzinfo is None:
            rec.received_at = rec.received_at.astimezone()
        rec.received_at = rec.received_at.astimezone(timezone.utc)
        if rec.source_ts is not None and rec.source_ts.tzinfo is None:
            rec.source_ts = rec.source_ts.astimezone()
        rec.raw = bytes(rec.raw or b"")
        rec.source_ip = _clean_ip(rec.source_ip)
        rec.hostname = _clean_text(rec.hostname, 255)
        rec.app_name = _clean_text(rec.app_name, 255)
        rec.proc_id = _clean_text(rec.proc_id, 128)
        rec.msg_id = _clean_text(rec.msg_id, 128)
        rec.message = _clean_text(rec.message)
        for name in ("facility", "severity"):
            v = getattr(rec, name)
            setattr(rec, name, int(v) if v is not None and 0 <= int(v) <= 32767 else None)
        if rec.event_id is not None:
            try:
                rec.event_id = int(rec.event_id)
                if not -2**31 <= rec.event_id < 2**31:
                    rec.event_id = None
            except (TypeError, ValueError):
                rec.event_id = None
        return rec

    # ── spool (disk) form ──
    def to_spool(self) -> dict:
        d = {f.name: getattr(self, f.name) for f in fields(self)}
        d["received_at"] = self.received_at.isoformat()
        d["source_ts"] = self.source_ts.isoformat() if self.source_ts else None
        d["raw"] = base64.b64encode(self.raw).decode("ascii")
        return d

    @classmethod
    def from_spool(cls, d: dict) -> "Record":
        d = dict(d)
        d["received_at"] = datetime.fromisoformat(d["received_at"])
        d["source_ts"] = datetime.fromisoformat(d["source_ts"]) if d.get("source_ts") else None
        d["raw"] = base64.b64decode(d["raw"])
        return cls(**d)
