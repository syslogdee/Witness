"""PRODUCTION SERVER side of the daily comparison. Read-only; standard library only.

Counts the messages the current (old) server stored, per sender IP per hour,
for one day, and writes them to a small CSV for compare_day.py on the new server.

    python old_counts.py                 -> yesterday
    python old_counts.py 2026-12-07      -> that day
    python old_counts.py 7               -> each of the last 7 days

Output: D:\\Syslog_Server\\SyslogServer\\compare\\old_counts_YYYY-MM-DD.csv
(change with --out=FOLDER). Copy the CSV to the new server's compare\\in folder.

The old server stores received_at in local time; the CSV holds UTC hours so
the new server (which stores UTC) can line them up exactly.
"""
import csv
import os
import sqlite3
import sys
import time
from datetime import date, datetime, timedelta, timezone

DB = r"D:\Syslog_Server\SyslogServer\syslog.db"
OUT = r"D:\Syslog_Server\SyslogServer\compare"


def connect(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=60)
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA busy_timeout=60000")
    return conn


def utc_hour(local_hour: str) -> str:
    """'2026-12-07T13' (local) -> '2026-12-07T18' (UTC), with this machine's DST rules."""
    dt = datetime.strptime(local_hour, "%Y-%m-%dT%H").astimezone()
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H")


def count_day(conn, day: date, out_dir: str) -> str:
    lo = day.isoformat() + "T00:00:00"
    hi = (day + timedelta(days=1)).isoformat() + "T00:00:00"
    t0 = time.time()
    # "+source_ip" stops SQLite from picking the source_ip index and scanning the
    # whole table; the received_at index limits the read to this one day.
    rows = conn.execute(
        "SELECT source_ip, substr(received_at, 1, 13) AS hr, count(*), min(hostname) "
        "FROM messages WHERE received_at >= ? AND received_at < ? "
        "GROUP BY +source_ip, hr", (lo, hi)).fetchall()
    newest = conn.execute("SELECT max(received_at) FROM messages").fetchone()[0] or ""
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"old_counts_{day.isoformat()}.csv")
    tmp = path + ".tmp"
    total = 0
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["# local_day", day.isoformat(), "utc_offset_at_noon",
                    datetime(day.year, day.month, day.day, 12).astimezone().strftime("%z"),
                    "newest_received", newest, "generated", datetime.now().isoformat(timespec="seconds")])
        w.writerow(["utc_hour", "source_ip", "hostname", "count"])
        for ip, hr, n, host in rows:
            total += n
            w.writerow([utc_hour(hr), ip or "", host or "", n])
    os.replace(tmp, path)
    complete = newest[:10] > day.isoformat()
    print(f"{day}: {total:,} messages from {len({r[0] for r in rows})} senders "
          f"in {time.time() - t0:.0f}s -> {path}"
          + ("" if complete else "  (WARNING: day not finished yet; counts are partial)"))
    return path


def main():
    args = sys.argv[1:]
    out_dir, db = OUT, DB
    for a in list(args):
        if a.startswith("--out="):
            out_dir = a.split("=", 1)[1]
            args.remove(a)
        elif a.startswith("--db="):
            db = a.split("=", 1)[1]
            args.remove(a)
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
    today = date.today()
    if not args:
        days = [today - timedelta(days=1)]
    elif args[0].isdigit() and len(args[0]) <= 3:
        days = [today - timedelta(days=i) for i in range(int(args[0]), 0, -1)]
    else:
        days = [date.fromisoformat(args[0])]
    conn = connect(db)
    for d in days:
        count_day(conn, d, out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
