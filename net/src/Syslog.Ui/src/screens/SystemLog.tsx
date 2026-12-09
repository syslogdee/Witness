import { useEffect, useState } from "react";
import { gql } from "../api/client";
import { StateSlot } from "../components/StateSlot";
import { Panel, rowKeys, SortTh, useSort } from "../components/Table";
import { dt, loadFilters, saveFilters } from "../state/prefs";

interface SystemEvent {
  occurredAt: string;
  severity: number;
  source: string;
  category: string;
  action: string;
  actor: string;
  subject: string | null;
  detail: string;
}

const SEV: Record<number, string> = {
  0: "bg-red-600 text-white", 1: "bg-red-500 text-white", 2: "bg-orange-600 text-white",
  3: "bg-orange-500 text-white", 4: "bg-amber-500 text-black", 5: "bg-sky-600 text-white",
  6: "bg-slate-600 text-white", 7: "bg-slate-700 text-slate-200",
};
const SEV_LABEL: Record<number, string> = {
  0: "Emergency", 1: "Alert", 2: "Critical", 3: "Error",
  4: "Warning", 5: "Notice", 6: "Info", 7: "Debug",
};

const CATEGORIES = ["", "auth", "user", "rule", "alert", "report", "hosts", "service", "config"];
type Col = "time" | "severity" | "category" | "action" | "actor" | "subject";

export function SystemLog() {
  const saved = loadFilters("systemlog", { category: "", hideSignIns: true });
  const [events, setEvents] = useState<SystemEvent[]>([]);
  const [category, setCategory] = useState(saved.category);
  const [hideSignIns, setHideSignIns] = useState(saved.hideSignIns);
  const [text, setText] = useState("");
  const [asked, setAsked] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<SystemEvent | null>(null);
  const { sorted, sort, toggle } = useSort(events, (e: SystemEvent, k: Col) =>
    k === "time" ? e.occurredAt : k === "severity" ? e.severity : k === "category" ? e.category : k === "action" ? e.action : k === "actor" ? e.actor : e.subject);

  useEffect(() => saveFilters("systemlog", { category, hideSignIns }), [category, hideSignIns]);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const data = await gql<{ systemEvents: SystemEvent[] }>(
        `query($n:Int!,$c:String,$h:Boolean!,$t:String){ systemEvents(limit:$n, category:$c, hideSignIns:$h, text:$t){ occurredAt severity source category action actor subject detail } }`,
        { n: 500, c: category || null, h: hideSignIns, t: text.trim() || null },
      );
      setEvents(data.systemEvents);
      setAsked(text.trim());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load system log");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [category, hideSignIns]);

  return (
    <div className="h-full flex flex-col">
      <form className="shrink-0 flex flex-wrap items-center gap-2 px-3 py-2 border-b border-edge" onSubmit={(e) => { e.preventDefault(); void load(); }}>
        <input className="input w-64" placeholder="Who, what or which item" value={text} onChange={(e) => setText(e.target.value)}
          aria-label="Filter the system log" data-shortcut="filter" />
        <select className="input w-40" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
          {CATEGORIES.map((c) => <option key={c} value={c}>{c || "all categories"}</option>)}
        </select>
        <label className="flex items-center gap-1.5 text-[12px] text-dim">
          <input type="checkbox" checked={hideSignIns} onChange={(e) => setHideSignIns(e.target.checked)} /> Hide successful sign-ins
        </label>
        <button className="btn btn-primary" type="submit">Filter</button>
        <span className="flex-1" />
        <span className="text-[12px] text-dim">What people did in Witness: sign-ins, rules, users, alerts, sign-offs. {events.length}{events.length === 500 ? "+" : ""} shown</span>
      </form>

      <StateSlot loading={loading} error={error} empty={!loading && events.length === 0} onRetry={() => void load()}>
        {!loading && events.length === 0 ? (asked || category || hideSignIns ? "Nothing matches the filter." : "No administrative events yet.") : null}
        <div className="h-full overflow-auto">
          <table className="w-full text-[12px] font-mono border-collapse">
            <thead className="sticky top-0 bg-panel2 text-dim">
              <tr className="text-left">
                <SortTh k="time" sort={sort} toggle={toggle} desc className="w-[170px]">time</SortTh>
                <SortTh k="severity" sort={sort} toggle={toggle} className="w-[100px]">severity</SortTh>
                <SortTh k="category" sort={sort} toggle={toggle} className="w-[100px]">category</SortTh>
                <SortTh k="action" sort={sort} toggle={toggle} className="w-[190px]">action</SortTh>
                <SortTh k="actor" sort={sort} toggle={toggle} className="w-[140px]">actor</SortTh>
                <SortTh k="subject" sort={sort} toggle={toggle}>subject</SortTh>
              </tr>
            </thead>
            <tbody>
              {sorted.map((e, i) => (
                <tr key={i} className="border-t border-edge/60 hover:bg-panel2 cursor-pointer" onClick={() => setSelected(e)} {...rowKeys(() => setSelected(e))}>
                  <td className="px-3 py-1 whitespace-nowrap text-dim">{dt(e.occurredAt)}</td>
                  <td className="px-3 py-1"><span className={`sev ${SEV[e.severity] ?? SEV[6]!}`}>{SEV_LABEL[e.severity] ?? e.severity}</span></td>
                  <td className="px-3 py-1">{e.category}</td>
                  <td className="px-3 py-1 truncate max-w-0">{e.action}</td>
                  <td className="px-3 py-1 truncate max-w-0">{e.actor}</td>
                  <td className="px-3 py-1 truncate max-w-0">{e.subject ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {selected && (
        <Panel title={`${selected.category} · ${selected.action}`} onClose={() => setSelected(null)} width={520}>
          <div className="p-4 space-y-3 text-[12px]">
            <Row k="Time" v={dt(selected.occurredAt)} />
            <Row k="Actor" v={selected.actor} />
            <Row k="Source" v={selected.source} />
            <Row k="Subject" v={selected.subject ?? "—"} />
            <div>
              <div className="text-dim mb-1">Detail</div>
              <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2">{pretty(selected.detail)}</pre>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return <div className="flex gap-3"><div className="w-20 text-dim shrink-0">{k}</div><div className="break-all">{v}</div></div>;
}

function pretty(s: string): string {
  try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return s; }
}
