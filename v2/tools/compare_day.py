"""NEW SERVER side of the daily comparison: old server versus new, per sender.

    py -3.11 tools\\compare_day.py                 -> every old_counts_*.csv in compare\\in not yet compared
    py -3.11 tools\\compare_day.py 2026-12-07      -> that day again

Reads the database settings from collector.toml (or --config=PATH). Input CSVs
come from old_counts.py on the production server; copy them to compare\\in
under the collector's data folder (D:\\SyslogV2\\compare\\in by default).

Writes, under D:\\SyslogV2\\compare\\reports:
    compare_YYYY-MM-DD.txt   the readable report
    compare_YYYY-MM-DD.csv   one row per sender, both counts and the verdict
    history.csv              one line per day: the 30-day evidence for cutover

A sender matches when the two counts differ by no more than 0.1% (minimum 2
messages): a message arriving on the hour can land in different hours on the
two servers, and the old server drops UDP under load. Hours before the new
server first heard from a sender are left out (dual-send not set up yet).
"""
import csv
import glob
import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg  # noqa: E402
from syslog_core.collector import load_config  # noqa: E402

BASE = r"D:\SyslogV2\compare"
IGNORE = {"127.0.0.1", "::1"}          # send_test.py and local tests


def tolerance(old: int) -> int:
    return max(2, round(old * 0.001))


def utc_hours_of_local_day(day: date):
    lo = datetime(day.year, day.month, day.day).astimezone()
    hi = (datetime(day.year, day.month, day.day) + timedelta(days=1)).astimezone()
    return lo.astimezone(timezone.utc), hi.astimezone(timezone.utc)


def read_old(path):
    meta, rows = {}, []
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.reader(f)
        head = next(r)
        meta = dict(zip(head[0::2], head[1::2]))
        next(r)
        for hr, ip, host, n in r:
            rows.append((hr, ip, host, int(n)))
    return meta, rows


def compare(conn, old_csv: str, out_dir: str) -> dict:
    meta, old_rows = read_old(old_csv)
    day = date.fromisoformat(meta["# local_day"])
    lo, hi = utc_hours_of_local_day(day)
    new_rows = conn.execute(
        "SELECT to_char(date_trunc('hour', received_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD\"T\"HH24'), "
        "       host(source_ip), min(hostname), count(*) "
        "  FROM syslog.messages WHERE received_at >= %s AND received_at < %s GROUP BY 1, 2",
        (lo, hi)).fetchall()

    senders = {}

    def s(ip):
        return senders.setdefault(ip, {"host": "", "old": {}, "new": {}})

    for hr, ip, host, n in old_rows:
        if ip in IGNORE:
            continue
        e = s(ip)
        e["host"] = e["host"] or host
        e["old"][hr] = e["old"].get(hr, 0) + n
    for hr, ip, host, n in new_rows:
        ip = ip or ""
        if ip in IGNORE:
            continue
        e = s(ip)
        e["host"] = e["host"] or (host or "")
        e["new"][hr] = e["new"].get(hr, 0) + n

    results = []
    for ip, e in sorted(senders.items(), key=lambda kv: kv[1]["host"] or kv[0]):
        first = None
        if ip:
            first = conn.execute("SELECT min(received_at) FROM syslog.messages WHERE source_ip = %s",
                                 (ip,)).fetchone()[0]
        start_hr = first.astimezone(timezone.utc).strftime("%Y-%m-%dT%H") if first else None
        hours = sorted(set(e["old"]) | set(e["new"]))
        counted = [h for h in hours if start_hr and h >= start_hr]
        old = sum(e["old"].get(h, 0) for h in counted)
        new = sum(e["new"].get(h, 0) for h in counted)
        old_all = sum(e["old"].values())
        if first is None:
            verdict = "NOT SENDING TO NEW"
        elif old == 0 and new > 0:
            verdict = "NEW ONLY"
        elif abs(new - old) <= tolerance(old):
            verdict = "MATCH"
        elif new < old:
            verdict = "MISSING ON NEW"
        else:
            verdict = "EXTRA ON NEW"
        bad_hours = [(h, e["old"].get(h, 0), e["new"].get(h, 0)) for h in counted
                     if abs(e["new"].get(h, 0) - e["old"].get(h, 0)) > max(5, round(e["old"].get(h, 0) * 0.01))]
        results.append(dict(ip=ip, host=e["host"], old=old, new=new, old_all=old_all,
                            partial=(start_hr is not None and counted != hours),
                            verdict=verdict, bad_hours=bad_hours))

    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.join(out_dir, f"compare_{day.isoformat()}")
    with open(stem + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["source_ip", "hostname", "old", "new", "difference", "verdict", "partial_day"])
        for r in results:
            w.writerow([r["ip"], r["host"], r["old"], r["new"], r["new"] - r["old"], r["verdict"],
                        "yes" if r["partial"] else ""])

    problems = [r for r in results if r["verdict"] in ("MISSING ON NEW", "NOT SENDING TO NEW")]
    notes = [r for r in results if r["verdict"] in ("EXTRA ON NEW", "NEW ONLY")]
    old_t = sum(r["old"] for r in results)
    new_t = sum(r["new"] for r in results)
    complete = meta.get("newest_received", "")[:10] > day.isoformat()
    overall = ("PARTIAL DAY" if not complete else
               "DIFFERENCES" if problems else "MATCH")
    lines = [
        f"Old versus new, {day.isoformat()} (local day)    verdict: {overall}",
        f"Old server: {old_t:,}   New server: {new_t:,}   Difference: {new_t - old_t:+,}",
        f"Senders: {len(results)}  match {sum(r['verdict'] == 'MATCH' for r in results)}, "
        f"missing on new {sum(r['verdict'] == 'MISSING ON NEW' for r in results)}, "
        f"extra on new {sum(r['verdict'] == 'EXTRA ON NEW' for r in results)}, "
        f"new only {sum(r['verdict'] == 'NEW ONLY' for r in results)}, "
        f"not sending to new {sum(r['verdict'] == 'NOT SENDING TO NEW' for r in results)}",
        "" if complete else "The old server's CSV was made before the day ended; run old_counts.py again tomorrow.",
        "" if (hi - lo) == timedelta(hours=24) else
        "Clocks changed this day. The old server stores local time without the offset, so its hour "
        "around the change is off by one; hour-level differences there are expected, day totals are not affected.",
        "",
        f"{'VERDICT':<20}{'SENDER':<34}{'OLD':>12}{'NEW':>12}{'DIFF':>10}",
    ]
    for r in sorted(results, key=lambda r: (r["verdict"] == "MATCH", r["host"] or r["ip"])):
        name = f"{r['host']} ({r['ip']})" if r["host"] and r["host"] != r["ip"] else r["ip"]
        o = r["old_all"] if r["verdict"] == "NOT SENDING TO NEW" else r["old"]
        lines.append(f"{r['verdict']:<20}{name[:33]:<34}{o:>12,}{r['new']:>12,}{r['new'] - o:>+10,}"
                     + ("  (part of day)" if r["partial"] else ""))
    for r in problems + notes:
        if r["bad_hours"]:
            lines.append("")
            lines.append(f"Hours that differ for {r['host'] or r['ip']} (UTC hour, old, new):")
            for h, o, n in r["bad_hours"][:24]:
                lines.append(f"    {h}:00   {o:>10,} {n:>10,}   {n - o:+,}")
    lines += ["", "MISSING ON NEW is the one to chase: the old server stored messages the new one did not.",
              "EXTRA ON NEW usually means the old server dropped UDP messages; worth a look if large."]
    text = "\n".join(lines) + "\n"
    with open(stem + ".txt", "w", encoding="utf-8") as f:
        f.write(text)

    hist = os.path.join(out_dir, "history.csv")
    rows = []
    if os.path.exists(hist):
        with open(hist, newline="", encoding="utf-8") as f:
            rows = [r for r in csv.reader(f)][1:]
    rows = [r for r in rows if r and r[0] != day.isoformat()]
    rows.append([day.isoformat(), overall, len(results), old_t, new_t, new_t - old_t,
                 len(problems), datetime.now().isoformat(timespec="seconds")])
    rows.sort()
    with open(hist, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["day", "verdict", "senders", "old_total", "new_total", "difference",
                    "senders_with_problems", "compared_at"])
        w.writerows(rows)
    streak = 0
    for r in reversed(rows):
        if r[1] != "MATCH":
            break
        streak += 1
    print(text)
    print(f"Matching days in a row: {streak} of 30 needed for cutover.  Report: {stem}.txt")
    return {"day": day.isoformat(), "verdict": overall, "streak": streak}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    cfg_path = str(Path(__file__).resolve().parents[1] / "collector.toml")
    base = BASE
    for a in list(args):
        if a.startswith("--config="):
            cfg_path = a.split("=", 1)[1]
            args.remove(a)
        elif a.startswith("--base="):
            base = a.split("=", 1)[1]
            args.remove(a)
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
    cfg = load_config(cfg_path)
    in_dir, out_dir = os.path.join(base, "in"), os.path.join(base, "reports")
    if args:
        todo = [os.path.join(in_dir, f"old_counts_{args[0]}.csv")]
    else:
        def stale(p):           # never compared, or the CSV was replaced since
            rep = os.path.join(out_dir, f"compare_{os.path.basename(p)[11:21]}.txt")
            return not os.path.exists(rep) or os.path.getmtime(p) > os.path.getmtime(rep)
        todo = [p for p in sorted(glob.glob(os.path.join(in_dir, "old_counts_*.csv"))) if stale(p)]
    if not todo:
        print(f"Nothing new to compare in {in_dir}")
        return 0
    with psycopg.connect(cfg["database"]["dsn"], autocommit=True) as conn:
        results = [compare(conn, p, out_dir) for p in todo if os.path.exists(p) or print(f"missing: {p}")]
    return 0 if all(r["verdict"] != "DIFFERENCES" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
