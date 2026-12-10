import { useEffect, useRef, useState } from "react";
import { gql, saveBlob } from "../api/client";
import { MESSAGE_FIELDS, rowTint, SEVERITY_LABELS, type Message, severityBadge, shownSeverity } from "../api/types";
import { Histogram } from "../components/Histogram";
import { summarize } from "../lib/explain";
import { MessageDetail } from "../components/MessageDetail";
import { StateSlot } from "../components/StateSlot";
import { excerpt, Highlight, rowKeys, SortTh, useSort } from "../components/Table";
import { useAliases } from "../state/Aliases";
import { useConsole } from "../state/Console";
import { dt, fromInput, loadFilters, saveFilters, toInput } from "../state/prefs";
import { Pivot, useUi } from "../state/Ui";

const RANGES: { id: string; label: string; hours: number | null }[] = [
  { id: "1h", label: "Last hour", hours: 1 },
  { id: "24h", label: "Last 24 hours", hours: 24 },
  { id: "7d", label: "Last 7 days", hours: 168 },
  { id: "30d", label: "Last 30 days", hours: 720 },
  { id: "custom", label: "Between…", hours: null },
];
const PAGE = 200;

export interface Filters { text: string; host: string; ip: string; sev: string; eventId: string; range: string; from: string; to: string;
  /** Exact messages to show (ids, comma-separated) and what they are: set when coming from an alert. */
  ids?: string; idsLabel?: string; }
const EMPTY: Filters = { text: "", host: "", ip: "", sev: "", eventId: "", range: "24h", from: "", to: "" };

/** A search in a few words, for the recent list and as a suggested name. */
export function describe(q: Partial<Filters>): string {
  const parts = [q.text?.trim() && `"${q.text.trim()}"`, q.host?.trim(), q.ip?.trim(), q.eventId?.trim() && `event ${q.eventId.trim()}`,
    q.sev ? `${SEVERITY_LABELS[Number(q.sev)]}+` : "", RANGES.find((r) => r.id === q.range && r.hours)?.label.toLowerCase() ?? (q.range === "custom" ? "chosen period" : "")];
  return parts.filter(Boolean).join(", ") || "everything";
}

const COLUMNS: [string, string][] = [["sender", "Sender address"], ["name", "Name"], ["severity", "Severity"], ["app", "Application"], ["event", "Event ID"]];
type Hist = { from: string; bucketSeconds: number; counts: number[]; total: number };

export function Search({ preset }: { preset?: Partial<Filters> | null }) {
  // Filters are remembered in this browser; coming from Senders or an alert starts that search.
  const { nameOf, addressesOf } = useAliases();
  const [f, setF] = useState<Filters>(() => preset ? { ...EMPTY, ...preset } : { ...loadFilters("search", EMPTY), ids: "", idsLabel: "" });
  const [rows, setRows] = useState<Message[]>([]);
  const [ran, setRan] = useState<Filters | null>(null);
  const [loading, setLoading] = useState(false);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sel, setSel] = useState<Message | null>(null);
  const [total, setTotal] = useState<number | null | undefined>(undefined);     // undefined: counting; null: took too long
  const [hist, setHist] = useState<Hist | null>(null);
  const [cols, setCols] = useState<Record<string, boolean>>(() => loadFilters("search-columns", { sender: true, name: true, severity: true, app: false, event: false, plain: true }));
  const [recent, setRecent] = useState<Filters[]>(() => loadFilters<{ list: Filters[] }>("search-recent", { list: [] }).list);
  const [menu, setMenu] = useState<"" | "recent" | "columns" | "save">("");
  const [saveName, setSaveName] = useState("");
  const bar = useRef<HTMLDivElement>(null);
  const { saved, saveSearch, deleteSearch } = useConsole();
  const ui = useUi();
  useEffect(() => saveFilters("search-columns", cols), [cols]);
  useEffect(() => {
    if (!menu) return;
    const away = (e: MouseEvent) => { if (!bar.current?.contains(e.target as Node)) setMenu(""); };
    window.addEventListener("mousedown", away);
    return () => window.removeEventListener("mousedown", away);
  }, [menu]);
  /** A Windows event shows as one plain line unless the searched words are only in its full text. */
  const rowText = (m: Message) => {
    const plain = cols.plain !== false ? summarize(m.message, m.eventId) : null;
    const phrase = ran?.text.trim().toLowerCase();
    return plain && (!phrase || plain.toLowerCase().includes(phrase)) ? plain : excerpt(m.message, ran?.text);
  };
  const open = (q: Filters) => { setMenu(""); setF(q); void run(q, false); };
  const { sorted, sort, toggle } = useSort(rows, (m: Message, k: "received" | "sender" | "name" | "severity" | "app" | "event") =>
    k === "received" ? m.receivedAt : k === "sender" ? m.sourceIp : k === "name" ? nameOf(m.sourceIp, m.hostname) : k === "app" ? m.appName : k === "event" ? m.eventId : m.severity);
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
      ids: q.ids ? q.ids.split(",").map(Number).filter((n) => Number.isFinite(n)) : null,
      since, until, first: PAGE,
      beforeId: after ? Number(after.id) : null, beforeReceived: after ? after.receivedAt : null,
    };
  }
  const QUERY = `query($text:String,$hostname:String,$sourceIp:String,$minSeverity:Short,$eventId:Int,$since:DateTime,$until:DateTime,$first:Int!,$beforeId:Long,$beforeReceived:DateTime,$ids:[Long!]){
    searchMessages(text:$text, hostname:$hostname, sourceIp:$sourceIp, minSeverity:$minSeverity, eventId:$eventId, since:$since, until:$until, ids:$ids,
                   first:$first, beforeId:$beforeId, beforeReceived:$beforeReceived){ ${MESSAGE_FIELDS} } }`;

  const HIST = `query($text:String,$hostname:String,$sourceIp:String,$minSeverity:Short,$eventId:Int,$since:DateTime!,$until:DateTime,$ids:[Long!]){
    searchHistogram(text:$text, hostname:$hostname, sourceIp:$sourceIp, minSeverity:$minSeverity, eventId:$eventId, since:$since, until:$until, ids:$ids){ from bucketSeconds counts total } }`;
  const COUNT = `query($text:String,$hostname:String,$sourceIp:String,$minSeverity:Short,$eventId:Int,$since:DateTime,$until:DateTime,$ids:[Long!]){
    searchMessagesCount(text:$text, hostname:$hostname, sourceIp:$sourceIp, minSeverity:$minSeverity, eventId:$eventId, since:$since, until:$until, ids:$ids) }`;

  async function run(q: Filters, append: boolean) {
    if (q.eventId.trim() && !/^\d+$/.test(q.eventId.trim())) { setError("Event ID must be a number"); return; }
    setLoading(true);
    setError(null);
    try {
      const v = vars(q, append ? rows[rows.length - 1] : undefined);
      if (!append) {
        // The total is counted on the side: the first page shows at once, the count when it is ready.
        // With a start time, the matches over time are counted too, and their sum is the total.
        setTotal(undefined);
        setHist(null);
        const { first: _f, beforeId: _b, beforeReceived: _r, ...filters } = v;
        if (filters.since) {
          gql<{ searchHistogram: Hist | null }>(HIST, filters)
            .then((h) => { setHist(h.searchHistogram); setTotal(h.searchHistogram ? h.searchHistogram.total : null); }).catch(() => setTotal(null));
        } else {
          gql<{ searchMessagesCount: number | null }>(COUNT, filters).then((c) => setTotal(c.searchMessagesCount)).catch(() => setTotal(null));
        }
        const list = [q, ...recent.filter((x) => JSON.stringify(x) !== JSON.stringify(q))].slice(0, 8);
        setRecent(list);
        saveFilters("search-recent", { list });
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
        <button className="btn" type="button" onClick={() => { setF(EMPTY); setRows([]); setRan(null); setHist(null); }}>Clear</button>
        {f.ids && (
          <span className="inline-flex items-center gap-2 text-[12px] border border-accent/60 rounded px-2 h-8">
            <span>Only {f.idsLabel || "the chosen messages"}</span>
            <button type="button" className="underline decoration-dotted hover:text-accent" title="Drop the limit and show every message in this period"
              onClick={() => open({ ...f, ids: "", idsLabel: "" })}>show everything in this period</button>
          </span>
        )}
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

      <div ref={bar} className="shrink-0 flex flex-wrap items-center gap-1.5 px-3 py-1.5 border-b border-edge text-[12px] relative">
        <span className="text-dim">Saved</span>
        {saved.length === 0 && <span className="text-dim">none yet: run a search, then "Save this search"</span>}
        {saved.map((s) => (
          <span key={s.name} className="inline-flex items-center rounded border border-edge bg-panel2">
            <button className="px-2 h-6 hover:text-accent" title="Run this search" onClick={() => { try { open({ ...EMPTY, ...(JSON.parse(s.filters) as Partial<Filters>) }); } catch { /* an unreadable saved search */ } }}>{s.name}</button>
            <button className="px-1.5 h-6 text-dim hover:text-danger border-l border-edge" aria-label={`Delete the saved search ${s.name}`} title="Delete"
              onClick={() => void deleteSearch(s.name).then(() => ui.toast(`Deleted "${s.name}".`, () => saveSearch(s.name, JSON.parse(s.filters) as object)))}>×</button>
          </span>
        ))}
        <span className="flex-1" />
        {ran && <button className="tab h-6" onClick={() => { setSaveName(describe(ran).slice(0, 60)); setMenu(menu === "save" ? "" : "save"); }}>Save this search</button>}
        <button className="tab h-6" aria-expanded={menu === "recent"} onClick={() => setMenu(menu === "recent" ? "" : "recent")}>Recent ▾</button>
        <button className="tab h-6" aria-expanded={menu === "columns"} onClick={() => setMenu(menu === "columns" ? "" : "columns")}>Columns ▾</button>
        {menu === "save" && ran && (
          <form className="absolute z-10 right-3 top-full mt-1 card shadow-xl p-3 w-80 space-y-2" onSubmit={(e) => {
            e.preventDefault();
            void saveSearch(saveName, ran).then(() => { setMenu(""); ui.toast(`Saved "${saveName.trim()}".`); }).catch((x: unknown) => setError(x instanceof Error ? x.message : "Could not save"));
          }}>
            <div className="text-dim">Saved for your account, on any computer.</div>
            <input className="input w-full" autoFocus value={saveName} maxLength={60} onChange={(e) => setSaveName(e.target.value)} aria-label="Name for the saved search" />
            <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={() => setMenu("")}>Cancel</button><button className="btn btn-primary" disabled={!saveName.trim()}>Save</button></div>
          </form>
        )}
        {menu === "recent" && (
          <div className="absolute z-10 right-3 top-full mt-1 card shadow-xl py-1 w-96" role="menu">
            {recent.length === 0 ? <div className="px-3 py-2 text-dim">No searches yet in this browser.</div> : recent.map((q, i) => (
              <button key={i} role="menuitem" className="w-full text-left px-3 py-1.5 hover:bg-panel2 truncate" onClick={() => open(q)}>{describe(q)}</button>
            ))}
          </div>
        )}
        {menu === "columns" && (
          <div className="absolute z-10 right-3 top-full mt-1 card shadow-xl p-2 w-56 space-y-1">
            {COLUMNS.map(([k, label]) => (
              <label key={k} className="flex items-center gap-2 px-1"><input type="checkbox" checked={!!cols[k]} onChange={(e) => setCols({ ...cols, [k]: e.target.checked })} /> {label}</label>
            ))}
            <div className="text-dim px-1 pt-1">Received and message always show.</div>
            <label className="flex items-center gap-2 px-1 pt-1 border-t border-edge"><input type="checkbox" checked={cols.plain !== false} onChange={(e) => setCols({ ...cols, plain: e.target.checked })} /> Windows events in plain English</label>
          </div>
        )}
      </div>

      {hist && rows.length > 0 && (
        <Histogram from={hist.from} bucketSeconds={hist.bucketSeconds} counts={hist.counts}
          onZoom={(a, b) => { const q = { ...(ran ?? f), range: "custom", from: toInput(a), to: toInput(b) }; setF(q); void run(q, false); }} />
      )}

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
                  {cols.sender && <SortTh k="sender" sort={sort} toggle={toggle} className="w-[120px]">sender</SortTh>}
                  {cols.name && <SortTh k="name" sort={sort} toggle={toggle} className="w-[130px]">name</SortTh>}
                  {cols.severity && <SortTh k="severity" sort={sort} toggle={toggle} className="w-[110px]">severity</SortTh>}
                  {cols.app && <SortTh k="app" sort={sort} toggle={toggle} className="w-[120px]">application</SortTh>}
                  {cols.event && <SortTh k="event" sort={sort} toggle={toggle} className="w-[80px]">event</SortTh>}
                  <th className="px-3 py-1.5 font-normal">message</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map((m) => (
                  <tr key={m.id} className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${rowTint(shownSeverity(m).sev)}`} onClick={() => setSel(m)} {...rowKeys(() => setSel(m))}>
                    <td className="px-3 py-1 whitespace-nowrap text-dim">{dt(m.receivedAt)}</td>
                    {cols.sender && <td className="px-3 py-1"><Pivot kind="ip" value={m.sourceIp} /></td>}
                    {cols.name && <td className="px-3 py-1 truncate max-w-0">{nameOf(m.sourceIp, m.hostname)}</td>}
                    {cols.severity && <td className="px-3 py-1">{m.severity !== null && <span className={`sev ${severityBadge(m).cls}`} title={severityBadge(m).title}>{severityBadge(m).label}</span>}</td>}
                    {cols.app && <td className="px-3 py-1 truncate max-w-0 text-dim">{m.appName ?? ""}</td>}
                    {cols.event && <td className="px-3 py-1">{m.eventId !== null && <Pivot kind="event" value={String(m.eventId)} />}</td>}
                    <td className="px-3 py-1 truncate max-w-0"><Highlight text={rowText(m)} phrase={ran?.text} /></td>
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
