import { useEffect, useMemo, useState } from "react";
import { gql } from "../api/client";
import { StateSlot } from "../components/StateSlot";
import { SortTh, useSort } from "../components/Table";
import { Pivot } from "../state/Ui";

interface Row { category: string; name: string; eventId: number; log: string; source: string; rules: string[]; switchedOffRules: string[]; seen: number; seenElsewhere: string | null; status: string; }
interface Coverage {
  listTitle: string; listUrl: string; listPublished: string; days: number; logNamesReadable: boolean; windowsMessages: number;
  rows: Row[]; unwatched: { eventId: number; seen: number; log: string | null; source: string | null }[]; problem: string | null;
}
const STATUS: Record<string, [string, string, string]> = {
  watched_arriving: ["On the watchlist and arriving", "bg-ok", "Working: the hosts send it and a rule looks at it."],
  watched_not_arriving: ["On the watchlist, not arriving", "bg-warn", "A rule is ready, but no host sent this event in the period. Either it did not happen, or the hosts do not audit or forward it."],
  arriving_not_watched: ["Arriving, not on the watchlist", "bg-danger", "The hosts send it and it is stored and searchable, but no rule reports or alerts on it."],
  neither: ["Not arriving, not on the watchlist", "bg-edge", "Not forwarded and not watched."],
};

/** NSA's recommended Windows events set against this server: which are on the watchlist, and which actually arrive. */
export function CoveragePanel() {
  const [days, setDays] = useState(7);
  const [d, setD] = useState<Coverage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [category, setCategory] = useState("");
  useEffect(() => {
    let live = true;
    setD(null);
    setError(null);
    gql<{ eventCoverage: Coverage }>(`query($d:Int!){ eventCoverage(days:$d){ listTitle listUrl listPublished days logNamesReadable windowsMessages problem
      rows { category name eventId log source rules switchedOffRules seen seenElsewhere status } unwatched { eventId seen log source } } }`, { d: days })
      .then((r) => { if (live) setD(r.eventCoverage); }).catch((e: unknown) => { if (live) setError(e instanceof Error ? e.message : "Could not load the comparison"); });
    return () => { live = false; };
  }, [days]);
  const shown = useMemo(() => (d?.rows ?? []).filter((r) => (!status || r.status === status) && (!category || r.category === category)), [d, status, category]);
  const { sorted, sort, toggle } = useSort(shown, (r: Row, k: "category" | "name" | "id" | "log" | "seen" | "status") =>
    k === "category" ? r.category : k === "name" ? r.name : k === "id" ? r.eventId : k === "log" ? r.log : k === "seen" ? r.seen : r.status);
  if (!d) return <StateSlot loading={!error} error={error} />;
  const count = (s: string) => d.rows.filter((r) => r.status === s).length;
  const categories = [...new Set(d.rows.map((r) => r.category))].sort();
  return (
    <div className="flex-1 overflow-auto p-3 text-[12px] space-y-3">
      <div className="text-dim max-w-5xl">
        The {d.rows.length} Windows events in <a className="underline" href={d.listUrl} target="_blank" rel="noreferrer">{d.listTitle}</a> (published {d.listPublished}),
        set against this server: whether a watchlist rule looks at each one, and whether any host sent it in the period. The list is written for
        workstations and servers alike, so events for things you do not run (wireless, a certificate authority, NPS) not arriving is normal.
      </div>
      {d.problem && <div className="text-danger">{d.problem}</div>}
      {d.windowsMessages === 0 ? (
        <div className="card p-3 text-warn">No message with an event ID arrived in the period, so nothing can be said about what the Windows hosts forward.</div>
      ) : !d.logNamesReadable ? (
        <div className="card p-3 border-danger/60">
          <b>Witness cannot read the Windows log name in the messages your forwarder sends.</b> It expects the tab-separated "MSWinEventLog" layout. Rules
          still match on the event number, so nothing is missed, but numbers used by two logs (2004 is a firewall change in one log and a Defender message in another)
          cannot be told apart, and the "arriving" column below goes by number alone.
        </div>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        {Object.entries(STATUS).map(([k, [label, dot, help]]) => (
          <button key={k} title={help} className={`btn h-9 ${status === k ? "border-accent" : ""}`} onClick={() => setStatus(status === k ? "" : k)}>
            <span className={`w-2 h-2 rounded-full ${dot}`} />{label} <b>{count(k)}</b>
          </button>
        ))}
        <select className="input w-56" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
          <option value="">all categories</option>{categories.map((c) => <option key={c}>{c}</option>)}
        </select>
        <span className="flex-1" />
        <span className="text-dim">{d.windowsMessages.toLocaleString()} Windows events received in the last</span>
        <select className="input w-24" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Period">
          <option value={1}>day</option><option value={7}>7 days</option><option value={30}>30 days</option>
        </select>
      </div>
      <div className="card overflow-hidden">
        <table className="w-full border-collapse">
          <thead className="bg-panel2 text-dim">
            <tr className="text-left">
              <SortTh k="status" sort={sort} toggle={toggle} className="w-[40px]">&nbsp;</SortTh>
              <SortTh k="category" sort={sort} toggle={toggle} className="w-[190px]">category</SortTh>
              <SortTh k="name" sort={sort} toggle={toggle}>event</SortTh>
              <SortTh k="id" sort={sort} toggle={toggle} className="w-[70px]">ID</SortTh>
              <SortTh k="log" sort={sort} toggle={toggle} className="w-[260px]">Windows log</SortTh>
              <SortTh k="seen" sort={sort} toggle={toggle} desc className="w-[110px] text-right">arrived</SortTh>
              <th className="px-3 py-1.5 font-normal w-[300px]">watchlist rule</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r, i) => (
              <tr key={`${r.eventId}-${r.log}-${i}`} className="border-t border-edge/60">
                <td className="px-3 py-1"><span className={`inline-block w-2 h-2 rounded-full ${STATUS[r.status]?.[1] ?? "bg-edge"}`} title={STATUS[r.status]?.[0]} /></td>
                <td className="px-3 py-1 text-dim">{r.category}</td>
                <td className="px-3 py-1">{r.name}</td>
                <td className="px-3 py-1 font-mono"><Pivot kind="event" value={String(r.eventId)} /></td>
                <td className="px-3 py-1 font-mono text-dim truncate max-w-0" title={`${r.log} · ${r.source}`}>{r.log}</td>
                <td className="px-3 py-1 text-right font-mono">{r.seen > 0 ? r.seen.toLocaleString() : r.seenElsewhere ? <span className="text-dim font-sans" title={`This number arrives, but from the ${r.seenElsewhere} log: a different event.`}>other log</span> : "—"}</td>
                <td className="px-3 py-1">{r.rules.join("; ")}{r.switchedOffRules.length > 0 && <span className="text-dim">{r.rules.length ? "; " : ""}{r.switchedOffRules.join("; ")} (switched off)</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {sorted.length === 0 && <div className="p-6 text-center text-dim">Nothing in this group.</div>}
      </div>
      {d.unwatched.length > 0 && (
        <div className="card p-3 max-w-4xl">
          <div className="font-semibold mb-1">Also arriving, and on neither list</div>
          <div className="text-dim mb-2">Event IDs your hosts send that no rule looks at and NSA's list does not mention, most frequent first. Stored and searchable; worth a glance for anything you expected to be reported.</div>
          <div className="grid grid-cols-[70px_110px_1fr] gap-x-3 gap-y-0.5 font-mono">
            {d.unwatched.map((u) => (
              <div key={u.eventId} className="contents"><Pivot kind="event" value={String(u.eventId)} /><span className="text-right">{u.seen.toLocaleString()}</span><span className="text-dim truncate">{u.log ?? "log not readable"}{u.source ? ` · ${u.source}` : ""}</span></div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
