import { useEffect, useState } from "react";
import { canAct, gql } from "../api/client";
import { ago, ALERT_FIELDS, type Alert } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { useAlerts } from "../state/AlertWatch";
import { dt } from "../state/prefs";

export const ALERT_SEV: Record<string, string> = {
  high: "bg-red-600 text-white", medium: "bg-amber-500 text-black", low: "bg-slate-600 text-white",
};

export function Alerts({ onShowMessages }: { onShowMessages: (a: Alert) => void }) {
  const watch = useAlerts();
  const [sev, setSev] = useState("");
  const [text, setText] = useState("");
  const [openOnly, setOpenOnly] = useState(true);
  const [rows, setRows] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<Alert | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const d = await gql<{ alerts: Alert[] }>(`query($o:Boolean!){ alerts(openOnly:$o, first:300){ ${ALERT_FIELDS} } }`, { o: openOnly });
      setRows(d.alerts);
      setPicked(new Set());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load alerts");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [openOnly]);
  // When the watcher sees a new alert, refresh this list too.
  const openIds = watch.open.map((a) => a.id).join(",");
  useEffect(() => { if (openOnly) void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [openIds]);

  async function acknowledge(ids: number[]) {
    if (ids.length === 0) return;
    setBusy(true);
    try {
      await gql(`mutation($i:[Long!]!,$n:String){ acknowledgeAlerts(ids:$i, note:$n) }`, { i: ids, n: note.trim() || null });
      setNote("");
      setSelected(null);
      watch.refresh();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Acknowledge failed");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!selected) return;
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") setSelected(null); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [selected]);

  const t = text.trim().toLowerCase();
  const shown = rows.filter((a) => (!sev || a.severity === sev) &&
    (!t || `${a.title} ${a.host ?? ""} ${a.account ?? ""} ${a.source ?? ""} ${a.ruleId}`.toLowerCase().includes(t)));
  const openRows = shown.filter((a) => !a.acknowledgedAt);
  const allPicked = openRows.length > 0 && openRows.every((a) => picked.has(a.id));

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
        <div className="tabs">
          <button className={`tab ${openOnly ? "tab-active" : ""}`} onClick={() => setOpenOnly(true)}>Open</button>
          <button className={`tab ${!openOnly ? "tab-active" : ""}`} onClick={() => setOpenOnly(false)}>All</button>
        </div>
        <input className="input w-56" placeholder="Alert, host, account or address" value={text} onChange={(e) => setText(e.target.value)}
          aria-label="Filter alerts" data-shortcut="filter" />
        <select className="input w-32" value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Severity">
          <option value="">all severities</option><option>high</option><option>medium</option><option>low</option>
        </select>
        <NotifyButton />
        <span className="flex-1" />
        {shown.length !== rows.length && <span className="text-[12px] text-dim">{shown.length} of {rows.length}</span>}
        {canAct() && picked.size > 0 && (
          <>
            <input className="input w-72" placeholder="Note (what was checked, who was told)" value={note} onChange={(e) => setNote(e.target.value)} />
            <button className="btn btn-primary" disabled={busy} onClick={() => void acknowledge([...picked])}>
              Acknowledge {picked.size}
            </button>
          </>
        )}
        <button className="btn" onClick={() => void load()}>Refresh</button>
      </div>

      <StateSlot loading={loading} error={error} empty={!loading && shown.length === 0} onRetry={() => void load()}>
        {!loading && shown.length === 0 ? (rows.length ? "No alert matches the filter." : openOnly ? "No open alerts." : "No alerts yet.") : null}
        <div className="h-full overflow-auto">
          <table className="w-full text-[12px] border-collapse">
            <thead className="sticky top-0 bg-panel2 text-dim">
              <tr className="text-left">
                <th className="px-3 py-1.5 w-8">
                  {canAct() && openRows.length > 0 && (
                    <input type="checkbox" aria-label="Select all open" checked={allPicked}
                      onChange={() => setPicked(allPicked ? new Set() : new Set(openRows.map((a) => a.id)))} />
                  )}
                </th>
                <th className="px-3 py-1.5 font-normal w-[150px]">raised</th>
                <th className="px-3 py-1.5 font-normal w-[80px]">severity</th>
                <th className="px-3 py-1.5 font-normal">alert</th>
                <th className="px-3 py-1.5 font-normal w-[140px]">host</th>
                <th className="px-3 py-1.5 font-normal w-[140px]">account</th>
                <th className="px-3 py-1.5 font-normal w-[60px] text-right">events</th>
                <th className="px-3 py-1.5 font-normal w-[170px]">acknowledged</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((a) => (
                <tr key={a.id} className="border-t border-edge/60 hover:bg-panel2 cursor-pointer" onClick={() => setSelected(a)}>
                  <td className="px-3 py-1" onClick={(e) => e.stopPropagation()}>
                    {canAct() && !a.acknowledgedAt && (
                      <input type="checkbox" aria-label={`Select alert ${a.id}`} checked={picked.has(a.id)}
                        onChange={() => { const s = new Set(picked); if (s.has(a.id)) s.delete(a.id); else s.add(a.id); setPicked(s); }} />
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap text-dim font-mono">{dt(a.raisedAt)}</td>
                  <td className="px-3 py-1"><span className={`sev ${ALERT_SEV[a.severity] ?? ALERT_SEV.low!}`}>{a.severity}</span></td>
                  <td className="px-3 py-1">{a.title}</td>
                  <td className="px-3 py-1 font-mono">{a.host ?? ""}</td>
                  <td className="px-3 py-1 font-mono">{a.account ?? ""}</td>
                  <td className="px-3 py-1 text-right font-mono">{a.count}</td>
                  <td className="px-3 py-1 text-dim">{a.acknowledgedAt ? `${a.acknowledgedBy} · ${ago(a.acknowledgedAt)}` : <span className="text-warn">open</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {selected && (
        <div className="fixed inset-0 z-20 flex justify-end bg-black/30" onClick={() => setSelected(null)}>
          <div className="w-[560px] max-w-full h-full bg-panel border-l border-edge overflow-auto" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
              <span className="font-semibold truncate">{selected.title}</span>
              <button className="tab" onClick={() => setSelected(null)} aria-label="Close">✕</button>
            </div>
            <div className="p-4 space-y-3 text-[12px]">
              <button className="btn btn-primary" onClick={() => onShowMessages(selected)}>Show the messages in Search</button>
              <KV k="Severity" v={selected.severity} />
              <KV k="Host" v={selected.host ?? "—"} />
              <KV k="Account" v={selected.account ?? "—"} />
              <KV k="Source" v={selected.source ?? "—"} />
              <KV k="Events" v={`${selected.count}, ${dt(selected.firstAt)} to ${dt(selected.lastAt)}`} />
              <KV k="NIST" v={selected.nist} />
              <KV k="Rule" v={selected.ruleId} />
              <div>
                <div className="text-dim mb-1">What happened</div>
                <div className="whitespace-pre-wrap">{selected.detail}</div>
              </div>
              {selected.example && (
                <div>
                  <div className="text-dim mb-1">Example message</div>
                  <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2 font-mono">{selected.example}</pre>
                </div>
              )}
              {selected.acknowledgedAt ? (
                <div className="rounded border border-ok/40 bg-ok/10 p-2">
                  Acknowledged by {selected.acknowledgedBy} on {dt(selected.acknowledgedAt)}
                  {selected.ackNote ? <div className="mt-1 text-dim">{selected.ackNote}</div> : null}
                </div>
              ) : canAct() ? (
                <div className="space-y-2">
                  <textarea className="input w-full h-20 py-1" placeholder="Note (what was checked, who was told)" value={note} onChange={(e) => setNote(e.target.value)} />
                  <button className="btn btn-primary" disabled={busy} onClick={() => void acknowledge([selected.id])}>Acknowledge</button>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function NotifyButton() {
  const { permission, ask } = useAlerts();
  if (permission === "unsupported") {
    return <span className="text-[11px] text-dim">Desktop notifications need the https console address.</span>;
  }
  if (permission === "granted") return <span className="text-[11px] text-ok">Desktop notifications on</span>;
  if (permission === "denied") return <span className="text-[11px] text-dim">Desktop notifications are blocked in this browser's site settings.</span>;
  return <button className="btn" onClick={ask}>Turn on desktop notifications</button>;
}

export function KV({ k, v }: { k: string; v: string }) {
  return <div className="flex gap-3"><div className="w-20 text-dim shrink-0">{k}</div><div className="break-all">{v}</div></div>;
}
