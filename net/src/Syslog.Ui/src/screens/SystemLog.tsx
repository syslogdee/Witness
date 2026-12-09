import { useEffect, useState } from "react";
import { gql } from "../api/client";
import { StateSlot } from "../components/StateSlot";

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
  6: "bg-slate-600 text-white", 7: "bg-slate-700 text-dim",
};
const SEV_LABEL: Record<number, string> = {
  0: "Emergency", 1: "Alert", 2: "Critical", 3: "Error",
  4: "Warning", 5: "Notice", 6: "Info", 7: "Debug",
};

const CATEGORIES = ["", "rule", "user", "auth", "service", "config"];

export function SystemLog() {
  const [events, setEvents] = useState<SystemEvent[]>([]);
  const [category, setCategory] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<SystemEvent | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const data = await gql<{ systemEvents: SystemEvent[] }>(
        `query($n:Int!,$c:String){ systemEvents(limit:$n, category:$c){ occurredAt severity source category action actor subject detail } }`,
        { n: 500, c: category || null },
      );
      setEvents(data.systemEvents);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load system log");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [category]);

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
        <span className="text-[12px] text-dim">Administrative events — separate from ingested syslog.</span>
        <span className="flex-1" />
        <select className="input w-40" value={category} onChange={(e) => setCategory(e.target.value)}>
          {CATEGORIES.map((c) => <option key={c} value={c}>{c || "all categories"}</option>)}
        </select>
        <button className="btn" onClick={() => void load()}>Refresh</button>
        <span className="text-[12px] text-dim">{events.length}</span>
      </div>

      <StateSlot loading={loading} error={error} empty={!loading && events.length === 0} onRetry={() => void load()}>
        {!loading && events.length === 0 ? "No administrative events yet." : null}
        <div className="h-full overflow-auto">
          <table className="w-full text-[12px] font-mono border-collapse">
            <thead className="sticky top-0 bg-panel2 text-dim">
              <tr className="text-left">
                <th className="px-3 py-1.5 font-normal w-[150px]">time</th>
                <th className="px-3 py-1.5 font-normal w-[100px]">severity</th>
                <th className="px-3 py-1.5 font-normal w-[90px]">category</th>
                <th className="px-3 py-1.5 font-normal w-[90px]">action</th>
                <th className="px-3 py-1.5 font-normal w-[120px]">actor</th>
                <th className="px-3 py-1.5 font-normal">subject</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e, i) => (
                <tr key={i} className="border-t border-edge/60 hover:bg-panel2 cursor-pointer" onClick={() => setSelected(e)}>
                  <td className="px-3 py-1 whitespace-nowrap text-dim">{new Date(e.occurredAt).toLocaleString()}</td>
                  <td className="px-3 py-1"><span className={`sev ${SEV[e.severity] ?? SEV[6]!}`}>{SEV_LABEL[e.severity] ?? e.severity}</span></td>
                  <td className="px-3 py-1">{e.category}</td>
                  <td className="px-3 py-1">{e.action}</td>
                  <td className="px-3 py-1">{e.actor}</td>
                  <td className="px-3 py-1 truncate max-w-0">{e.subject ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {selected && (
        <div className="fixed inset-0 z-20 flex justify-end" onClick={() => setSelected(null)}>
          <div className="w-[520px] h-full bg-panel border-l border-edge overflow-auto" onClick={(ev) => ev.stopPropagation()}>
            <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
              <span className="font-semibold">{selected.category} · {selected.action}</span>
              <button className="tab" onClick={() => setSelected(null)}>✕</button>
            </div>
            <div className="p-4 space-y-3 text-[12px]">
              <Row k="Time" v={new Date(selected.occurredAt).toISOString()} />
              <Row k="Actor" v={selected.actor} />
              <Row k="Source" v={selected.source} />
              <Row k="Subject" v={selected.subject ?? "—"} />
              <div>
                <div className="text-dim mb-1">Detail</div>
                <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2">{pretty(selected.detail)}</pre>
              </div>
            </div>
          </div>
        </div>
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
