import { useEffect, useState } from "react";
import { gql, saveBlob } from "../api/client";
import { MESSAGE_FIELDS, rowTint, SEVERITY_CLASS, SEVERITY_LABELS, type Message } from "../api/types";
import { MessageDetail } from "../components/MessageDetail";
import { StateSlot } from "../components/StateSlot";
import { excerpt, Highlight, rowKeys, SortTh, useSort } from "../components/Table";
import { useAliases } from "../state/Aliases";
import { dt, fromInput, loadFilters, saveFilters } from "../state/prefs";

const RANGES: { id: string; label: string; hours: number | null }[] = [
  { id: "1h", label: "Last hour", hours: 1 },
  { id: "24h", label: "Last 24 hours", hours: 24 },
  { id: "7d", label: "Last 7 days", hours: 168 },
  { id: "30d", label: "Last 30 days", hours: 720 },
  { id: "custom", label: "Between…", hours: null },
];
const PAGE = 200;

export interface Filters { text: string; host: string; ip: string; sev: string; eventId: string; range: string; from: string; to: string; }
const EMPTY: Filters = { text: "", host: "", ip: "", sev: "", eventId: "", range: "24h", from: "", to: "" };

export function Search({ preset }: { preset?: Partial<Filters> | null }) {
  // Filters are remembered in this browser; coming from Senders or an alert starts that search.
  const { nameOf, addressesOf } = useAliases();
  const [f, setF] = useState<Filters>(() => preset ? { ...EMPTY, ...preset } : loadFilters("search", EMPTY));
  const [rows, setRows] = useState<Message[]>([]);
  const [ran, setRan] = useState<Filters | null>(null);
  const [loading, setLoading] = useState(false);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sel, setSel] = useState<Message | null>(null);
  const [total, setTotal] = useState<number | null | undefined>(undefined);     // undefined: counting; null: took too long
  const { sorted, sort, toggle } = useSort(rows, (m: Message, k: "received" | "sender" | "name" | "severity") =>
    k === "received" ? m.receivedAt : k === "sender" ? m.sourceIp : k === "name" ? nameOf(m.sourceIp, m.hostname) : m.severity);
  useEffect(() => saveFilters("search", f), [f]);
  useEffect(() => { if (preset) void run(f, false); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  function vars(q: Filters, after?: Message) {
    const r = RANGES.find((x) => x.id === q.range);
    const since = r?.hours ? new Date(Date.now() - r.hours * 3600000).toISOString() : q.from ? fromInput(q.from) : null;
    const until = r?.hours ? null : q.to ? fromInput(q.to) : null;
    // A sender's name (set on the Senders page) is searched by its address; anything else is the hostname in the messages.
    const named = q.host.trim() && !q.ip.trim() ? addressesOf(q.host) : [];
    return {
      text: q.text.trim() || null, hostname: named.length === 1 ? null : q.host.trim() || null, sourceIp: named.length === 1 ? named[0] : q.ip.trim() || null,
      minSeverity: q.sev === "" ? null : Number(q.sev), eventId: q.eventId.trim() ? Number(q.eventId) : null,
      since, until, first: PAGE,
      beforeId: after ? Number(after.id) : null, beforeReceived: after ? after.receivedAt : null,
    };
  }
  const QUERY = `query($text:String,$hostname:String,$sourceIp:String,$minSeverity:Short,$eventId:Int,$since:DateTime,$until:DateTime,$first:Int!,$beforeId:Long,$beforeReceived:DateTime){
    searchMessages(text:$text, hostname:$hostname, sourceIp:$sourceIp, minSeverity:$minSeverity, eventId:$eventId, since:$since, until:$until,
                   first:$first, beforeId:$beforeId, beforeReceived:$beforeReceived){ ${MESSAGE_FIELDS} } }`;

  const COUNT = `query($text:String,$hostname:String,$sourceIp:String,$minSeverity:Short,$eventId:Int,$since:DateTime,$until:DateTime){
    searchMessagesCount(text:$text, hostname:$hostname, sourceIp:$sourceIp, minSeverity:$minSeverity, eventId:$eventId, since:$since, until:$until) }`;

  async function run(q: Filters, append: boolean) {
    if (q.eventId.trim() && !/^\d+$/.test(q.eventId.trim())) { setError("Event ID must be a number"); return; }
    setLoading(true);
    setError(null);
    try {
      const v = vars(q, append ? rows[rows.length - 1] : undefined);
      if (!append) {
        // The total is counted on the side: the first page shows at once, the count when it is ready.
        setTotal(undefined);
        const { first: _f, beforeId: _b, beforeReceived: _r, ...filters } = v;
        gql<{ searchMessagesCount: number | null }>(COUNT, filters).then((c) => setTotal(c.searchMessagesCount)).catch(() => setTotal(null));
      }
      const d = await gql<{ searchMessages: Message[] }>(QUERY, v);
      setRows(append ? [...rows, ...d.searchMessages] : d.searchMessages);
      setMore(d.searchMessages.length === PAGE);
      setRan(q);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Search failed");
    } finally {
      setLoading(false);
    }
  }

  function exportCsv() {
    const esc = (v: unknown) => { const s = v === null || v === undefined ? "" : String(v); return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const head = "received_at,source_ip,hostname,severity,facility,app_name,event_id,message";
    const lines = sorted.map((m) => [m.receivedAt, m.sourceIp, m.hostname, m.severity, m.facility, m.appName, m.eventId, m.message].map(esc).join(","));
    saveBlob(new Blob(["﻿" + [head, ...lines].join("\r\n")], { type: "text/csv" }), `witness_search_${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`);
  }

  return (
    <div className="h-full flex flex-col">
      <form className="shrink-0 flex flex-wrap items-center gap-2 px-3 py-2 border-b border-edge"
        onSubmit={(e) => { e.preventDefault(); void run(f, false); }}>
        <input className="input w-64" placeholder="Words in the message" value={f.text} onChange={set("text")} aria-label="Text" data-shortcut="filter" />
        <input className="input w-36" placeholder="Name or hostname" value={f.host} onChange={set("host")} aria-label="Name or hostname" title="A sender's name, or the hostname exactly as it appears in the messages" />
        <input className="input w-32" placeholder="Sender address" value={f.ip} onChange={set("ip")} aria-label="Sender address" />
        <input className="input w-24" placeholder="Event ID" value={f.eventId} onChange={set("eventId")} aria-label="Event ID" />
        <select className="input w-40" value={f.sev} onChange={set("sev")} aria-label="Severity">
          <option value="">any severity</option>
          {SEVERITY_LABELS.map((l, i) => <option key={i} value={i}>{l} or worse</option>)}
        </select>
        <select className="input w-36" value={f.range} onChange={set("range")} aria-label="Time range">
          {RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
        </select>
        {f.range === "custom" && (
          <>
            <input type="datetime-local" className="input" value={f.from} onChange={set("from")} aria-label="From" />
            <span className="text-dim text-[12px]">to</span>
            <input type="datetime-local" className="input" value={f.to} onChange={set("to")} aria-label="To" />
          </>
        )}
        <button className="btn btn-primary" type="submit" disabled={loading}>Search</button>
        <button className="btn" type="button" onClick={() => { setF(EMPTY); setRows([]); setRan(null); }}>Clear</button>
        <span className="flex-1" />
        {rows.length > 0 && (
          <span className="text-[12px] text-dim">
            {total === undefined ? `${rows.length.toLocaleString()}${more ? "+" : ""} messages, counting…`
              : total === null ? `${rows.length.toLocaleString()}${more ? "+" : ""} shown (too many to count quickly)`
              : total > rows.length ? `${rows.length.toLocaleString()} of ${total.toLocaleString()} messages` : `${total.toLocaleString()} message${total === 1 ? "" : "s"}`}
          </span>
        )}
        {rows.length > 0 && <button className="btn" type="button" onClick={exportCsv}>Export CSV</button>}
      </form>

      <StateSlot loading={loading && rows.length === 0} error={error} empty={ran !== null && !loading && rows.length === 0}>
        {ran === null ? (
          <div className="p-10 text-center text-dim text-[12px]">
            Words match whole words and word starts (searching <span className="font-mono">jsmi</span> finds <span className="font-mono">jsmith</span>).
            A shorter time range is faster.
          </div>
        ) : rows.length === 0 && !loading ? (ran.host.trim() ? "No messages match. The name or hostname must match exactly; try the sender address instead." : "No messages match.") : (
          <div className="h-full overflow-auto">
            <table className="w-full text-[12px] font-mono border-collapse">
              <thead className="sticky top-0 bg-panel2 text-dim">
                <tr className="text-left">
                  <SortTh k="received" sort={sort} toggle={toggle} desc className="w-[160px]">received</SortTh>
                  <SortTh k="sender" sort={sort} toggle={toggle} className="w-[110px]">sender</SortTh>
                  <SortTh k="name" sort={sort} toggle={toggle} className="w-[130px]">name</SortTh>
                  <SortTh k="severity" sort={sort} toggle={toggle} className="w-[90px]">severity</SortTh>
                  <th className="px-3 py-1.5 font-normal">message</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map((m) => (
                  <tr key={m.id} className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${rowTint(m.severity)}`} onClick={() => setSel(m)} {...rowKeys(() => setSel(m))}>
                    <td className="px-3 py-1 whitespace-nowrap text-dim">{dt(m.receivedAt)}</td>
                    <td className="px-3 py-1">{m.sourceIp ?? ""}</td>
                    <td className="px-3 py-1 truncate max-w-0">{nameOf(m.sourceIp, m.hostname)}</td>
                    <td className="px-3 py-1">{m.severity !== null && <span className={`sev ${SEVERITY_CLASS[m.severity] ?? SEVERITY_CLASS[7]!}`}>{SEVERITY_LABELS[m.severity]}</span>}</td>
                    <td className="px-3 py-1 truncate max-w-0"><Highlight text={excerpt(m.message, ran?.text)} phrase={ran?.text} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {more && (
              <div className="p-3 text-center">
                <button className="btn" disabled={loading} onClick={() => void run(ran!, true)}>{loading ? "Loading…" : "Load older"}</button>
                {sort && <div className="text-dim text-[11px] mt-1">Sorting covers the messages loaded so far.</div>}
              </div>
            )}
          </div>
        )}
      </StateSlot>

      {sel && <MessageDetail m={sel} phrase={ran?.text} onClose={() => setSel(null)}
        onSearchSender={(ip) => { const q = { ...f, ip, host: "" }; setSel(null); setF(q); void run(q, false); }} />}
    </div>
  );
}
