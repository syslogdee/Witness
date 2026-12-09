import { useEffect, useState } from "react";
import { gql, saveBlob } from "../api/client";
import { MESSAGE_FIELDS, rowTint, SEVERITY_CLASS, SEVERITY_LABELS, type Message } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { dt, fromInput, loadFilters, saveFilters, tm } from "../state/prefs";

const RANGES: { id: string; label: string; hours: number | null }[] = [
  { id: "1h", label: "Last hour", hours: 1 },
  { id: "24h", label: "Last 24 hours", hours: 24 },
  { id: "7d", label: "Last 7 days", hours: 168 },
  { id: "30d", label: "Last 30 days", hours: 720 },
  { id: "custom", label: "Between…", hours: null },
];
const PAGE = 200;

interface Filters { text: string; host: string; ip: string; sev: string; eventId: string; range: string; from: string; to: string; }
const EMPTY: Filters = { text: "", host: "", ip: "", sev: "", eventId: "", range: "24h", from: "", to: "" };

export function Search({ sourceIp }: { sourceIp?: string | null }) {
  // Filters are remembered in this browser; coming from Senders starts a search of that sender.
  const [f, setF] = useState<Filters>(() => sourceIp ? { ...EMPTY, ip: sourceIp } : loadFilters("search", EMPTY));
  const [rows, setRows] = useState<Message[]>([]);
  const [ran, setRan] = useState<Filters | null>(null);
  const [loading, setLoading] = useState(false);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sel, setSel] = useState<Message | null>(null);
  useEffect(() => saveFilters("search", f), [f]);
  useEffect(() => { if (sourceIp) void run(f, false); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  function vars(q: Filters, after?: Message) {
    const r = RANGES.find((x) => x.id === q.range);
    const since = r?.hours ? new Date(Date.now() - r.hours * 3600000).toISOString() : q.from ? fromInput(q.from) : null;
    const until = r?.hours ? null : q.to ? fromInput(q.to) : null;
    return {
      text: q.text.trim() || null, hostname: q.host.trim() || null, sourceIp: q.ip.trim() || null,
      minSeverity: q.sev === "" ? null : Number(q.sev), eventId: q.eventId.trim() ? Number(q.eventId) : null,
      since, until, first: PAGE,
      beforeId: after ? Number(after.id) : null, beforeReceived: after ? after.receivedAt : null,
    };
  }
  const QUERY = `query($text:String,$hostname:String,$sourceIp:String,$minSeverity:Short,$eventId:Int,$since:DateTime,$until:DateTime,$first:Int!,$beforeId:Long,$beforeReceived:DateTime){
    searchMessages(text:$text, hostname:$hostname, sourceIp:$sourceIp, minSeverity:$minSeverity, eventId:$eventId, since:$since, until:$until,
                   first:$first, beforeId:$beforeId, beforeReceived:$beforeReceived){ ${MESSAGE_FIELDS} } }`;

  async function run(q: Filters, append: boolean) {
    if (q.eventId.trim() && !/^\d+$/.test(q.eventId.trim())) { setError("Event ID must be a number"); return; }
    setLoading(true);
    setError(null);
    try {
      const d = await gql<{ searchMessages: Message[] }>(QUERY, vars(q, append ? rows[rows.length - 1] : undefined));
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
    const lines = rows.map((m) => [m.receivedAt, m.sourceIp, m.hostname, m.severity, m.facility, m.appName, m.eventId, m.message].map(esc).join(","));
    saveBlob(new Blob(["﻿" + [head, ...lines].join("\r\n")], { type: "text/csv" }), `witness_search_${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`);
  }

  return (
    <div className="h-full flex flex-col">
      <form className="shrink-0 flex flex-wrap items-center gap-2 px-3 py-2 border-b border-edge"
        onSubmit={(e) => { e.preventDefault(); void run(f, false); }}>
        <input className="input w-64" placeholder="Words in the message" value={f.text} onChange={set("text")} aria-label="Text" data-shortcut="filter" />
        <input className="input w-36" placeholder="Hostname" value={f.host} onChange={set("host")} aria-label="Hostname" />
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
        {rows.length > 0 && <span className="text-[12px] text-dim">{rows.length.toLocaleString()}{more ? "+" : ""} messages</span>}
        {rows.length > 0 && <button className="btn" type="button" onClick={exportCsv}>Export CSV</button>}
      </form>

      <StateSlot loading={loading && rows.length === 0} error={error} empty={ran !== null && !loading && rows.length === 0}>
        {ran === null ? (
          <div className="p-10 text-center text-dim text-[12px]">
            Words match whole words and word starts (searching <span className="font-mono">jsmi</span> finds <span className="font-mono">jsmith</span>).
            A shorter time range is faster.
          </div>
        ) : rows.length === 0 && !loading ? "No messages match." : (
          <div className="h-full overflow-auto">
            <table className="w-full text-[12px] font-mono border-collapse">
              <thead className="sticky top-0 bg-panel2 text-dim">
                <tr className="text-left">
                  <th className="px-3 py-1.5 font-normal w-[160px]">received</th>
                  <th className="px-3 py-1.5 font-normal w-[110px]">sender</th>
                  <th className="px-3 py-1.5 font-normal w-[130px]">hostname</th>
                  <th className="px-3 py-1.5 font-normal w-[90px]">severity</th>
                  <th className="px-3 py-1.5 font-normal">message</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((m) => (
                  <tr key={m.id} className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${rowTint(m.severity)}`} onClick={() => setSel(m)}>
                    <td className="px-3 py-1 whitespace-nowrap text-dim">{dt(m.receivedAt)}</td>
                    <td className="px-3 py-1">{m.sourceIp ?? ""}</td>
                    <td className="px-3 py-1 truncate max-w-0">{m.hostname ?? ""}</td>
                    <td className="px-3 py-1">{m.severity !== null && <span className={`sev ${SEVERITY_CLASS[m.severity] ?? SEVERITY_CLASS[7]!}`}>{SEVERITY_LABELS[m.severity]}</span>}</td>
                    <td className="px-3 py-1 truncate max-w-0">{m.message.split("\n")[0]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {more && (
              <div className="p-3 text-center">
                <button className="btn" disabled={loading} onClick={() => void run(ran!, true)}>{loading ? "Loading…" : "Load older"}</button>
              </div>
            )}
          </div>
        )}
      </StateSlot>

      {sel && <Detail m={sel} onClose={() => setSel(null)} />}
    </div>
  );
}

function Detail({ m, onClose }: { m: Message; onClose: () => void }) {
  const [ctx, setCtx] = useState<Message[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  async function context() {
    if (!m.sourceIp) return;
    try {
      const d = await gql<{ messagesAround: Message[] }>(
        `query($i:Long!,$t:DateTime!,$s:String!){ messagesAround(id:$i, receivedAt:$t, sourceIp:$s, each:20){ ${MESSAGE_FIELDS} } }`,
        { i: Number(m.id), t: m.receivedAt, s: m.sourceIp });
      setCtx(d.messagesAround);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not load the surrounding messages");
    }
  }
  return (
    <div className="fixed inset-0 z-20 flex justify-end bg-black/30" onClick={onClose}>
      <div className="w-[720px] max-w-full h-full bg-panel border-l border-edge overflow-auto" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
          <span className="font-semibold">{m.hostname ?? m.sourceIp} · {dt(m.receivedAt)}</span>
          <button className="tab" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="p-4 space-y-3 text-[12px]">
          <div className="grid grid-cols-[90px_1fr] gap-y-1">
            <span className="text-dim">Sender</span><span className="font-mono">{m.sourceIp ?? "—"}</span>
            <span className="text-dim">Hostname</span><span className="font-mono">{m.hostname ?? "—"}</span>
            <span className="text-dim">Severity</span><span>{m.severity !== null ? SEVERITY_LABELS[m.severity] : "—"}</span>
            <span className="text-dim">Application</span><span className="font-mono">{m.appName ?? "—"}</span>
            <span className="text-dim">Event ID</span><span className="font-mono">{m.eventId ?? "—"}</span>
            <span className="text-dim">Received</span><span className="font-mono">{dt(m.receivedAt)}</span>
          </div>
          <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2 font-mono">{m.message}</pre>
          {m.sourceIp && ctx === null && <button className="btn" onClick={() => void context()}>Show what this sender sent around it</button>}
          {err && <div className="text-danger">{err}</div>}
          {ctx && (
            <div>
              <div className="text-dim mb-1">20 messages before and after, from {m.sourceIp}</div>
              <div className="border border-edge rounded font-mono text-[11px]">
                {ctx.map((c) => (
                  <div key={c.id} className={`px-2 py-0.5 border-b border-edge/50 flex gap-2 ${c.id === m.id ? "bg-accent/20" : ""}`}>
                    <span className="text-dim shrink-0">{tm(c.receivedAt)}</span>
                    <span className="break-all">{c.message}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
