import { useEffect, useState, type ReactNode } from "react";
import { canAct, gql } from "../api/client";
import { ago, ALERT_FIELDS, type Alert } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { Panel, rowKeys, sevRank, SortTh, useSort } from "../components/Table";
import { useAlerts } from "../state/AlertWatch";
import { Pivot, useUi } from "../state/Ui";
import { Nist } from "../components/Tip";
import { dt, tm } from "../state/prefs";

export const ALERT_SEV: Record<string, string> = {
  high: "bg-red-600 text-white", medium: "bg-amber-500 text-black", low: "bg-slate-600 text-white",
};

export function Alerts({ onShowMessages }: { onShowMessages: (a: Alert) => void }) {
  const watch = useAlerts();
  const ui = useUi();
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
      ui.toast(ids.length === 1 ? "Alert acknowledged." : `${ids.length} alerts acknowledged.`, async () => {
        try {
          await gql(`mutation($i:[Long!]!){ unacknowledgeAlerts(ids:$i) }`, { i: ids });
          watch.refresh();
          await load();
        } catch (e) {
          setError(e instanceof Error ? e.message : "Undo failed");
        }
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Acknowledge failed");
    } finally {
      setBusy(false);
    }
  }


  const t = text.trim().toLowerCase();
  const shown = rows.filter((a) => (!sev || a.severity === sev) &&
    (!t || `${a.title} ${a.host ?? ""} ${a.account ?? ""} ${a.source ?? ""} ${a.ruleId}`.toLowerCase().includes(t)));
  const { sorted, sort, toggle } = useSort(shown, (a: Alert, k: "raised" | "severity" | "alert" | "host" | "account" | "events" | "ack") =>
    k === "raised" ? a.raisedAt : k === "severity" ? sevRank(a.severity) : k === "alert" ? a.title : k === "host" ? a.host : k === "account" ? a.account
      : k === "events" ? a.count : a.acknowledgedAt);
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
                <SortTh k="raised" sort={sort} toggle={toggle} desc className="w-[150px]">raised</SortTh>
                <SortTh k="severity" sort={sort} toggle={toggle} className="w-[90px]">severity</SortTh>
                <SortTh k="alert" sort={sort} toggle={toggle}>alert</SortTh>
                <SortTh k="host" sort={sort} toggle={toggle} className="w-[140px]">host</SortTh>
                <SortTh k="account" sort={sort} toggle={toggle} className="w-[140px]">account</SortTh>
                <SortTh k="events" sort={sort} toggle={toggle} desc className="w-[80px] text-right">events</SortTh>
                <SortTh k="ack" sort={sort} toggle={toggle} desc className="w-[170px]">acknowledged</SortTh>
              </tr>
            </thead>
            <tbody>
              {sorted.map((a) => (
                <tr key={a.id} className="border-t border-edge/60 hover:bg-panel2 cursor-pointer" onClick={() => setSelected(a)} {...rowKeys(() => setSelected(a))}>
                  <td className="px-3 py-1" onClick={(e) => e.stopPropagation()}>
                    {canAct() && !a.acknowledgedAt && (
                      <input type="checkbox" aria-label={`Select alert ${a.id}`} checked={picked.has(a.id)}
                        onChange={() => { const s = new Set(picked); if (s.has(a.id)) s.delete(a.id); else s.add(a.id); setPicked(s); }} />
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap text-dim font-mono">{dt(a.raisedAt)}</td>
                  <td className="px-3 py-1"><span className={`sev ${ALERT_SEV[a.severity] ?? ALERT_SEV.low!}`}>{a.severity}</span></td>
                  <td className="px-3 py-1">{a.title}</td>
                  <td className="px-3 py-1 font-mono"><Pivot kind="host" value={a.host} /></td>
                  <td className="px-3 py-1 font-mono"><Pivot kind="account" value={a.account} /></td>
                  <td className="px-3 py-1 text-right font-mono">{a.count}</td>
                  <td className="px-3 py-1 text-dim">{a.acknowledgedAt ? `${a.acknowledgedBy} · ${ago(a.acknowledgedAt)}` : <span className="text-warn">open</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {selected && (
        <Panel title={selected.title} onClose={() => setSelected(null)}>
            <div className="p-4 space-y-3 text-[12px]">
              <button className="btn btn-primary" onClick={() => onShowMessages(selected)}>Show the messages in Search</button>
              <KV k="Severity" v={selected.severity} />
              <KV k="Host" v={selected.host ? <Pivot kind="host" value={selected.host} /> : "—"} />
              <KV k="Account" v={selected.account ? <Pivot kind="account" value={selected.account} /> : "—"} />
              <KV k="Source" v={selected.source ? <Pivot kind="ip" value={selected.source} /> : "—"} />
              <KV k="Events" v={`${selected.count}, ${dt(selected.firstAt)} to ${dt(selected.lastAt)}`} />
              <KV k="NIST" v={<Nist codes={[selected.nist]} />} />
              <KV k="Rule" v={selected.ruleId} />
              <div>
                <div className="text-dim mb-1">What happened</div>
                <div className="whitespace-pre-wrap">{selected.detail}</div>
              </div>
              <Timeline alert={selected} />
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
        </Panel>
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

interface AlertEvent { id: number; at: string; ruleId: string; title: string; part: string; host: string; user: string | null; sourceIp: string | null; eventId: number | null; excerpt: string; }

/** The alert's messages in order, as a timeline: what led up to it and what completed it. */
function Timeline({ alert }: { alert: Alert }) {
  const [d, setD] = useState<{ events: AlertEvent[]; capped: boolean; problem: string | null } | null>(null);
  const [all, setAll] = useState(false);
  useEffect(() => {
    let live = true;
    setD(null);
    setAll(false);
    gql<{ alertEvents: { events: AlertEvent[]; capped: boolean; problem: string | null } }>(
      `query($i:Long!){ alertEvents(id:$i){ capped problem events { id at ruleId title part host user sourceIp eventId excerpt } } }`, { i: alert.id })
      .then((r) => { if (live) setD(r.alertEvents); })
      .catch((e: unknown) => { if (live) setD({ events: [], capped: false, problem: e instanceof Error ? e.message : "Could not load the timeline" }); });
    return () => { live = false; };
  }, [alert.id]);
  const example = alert.example && (
    <div>
      <div className="text-dim mb-1">Example message</div>
      <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2 font-mono">{alert.example}</pre>
    </div>
  );
  if (!d) return <div className="text-dim">Loading the timeline…</div>;
  if (d.problem || d.events.length === 0) {
    return <>{d.problem ? <div className="text-dim">{d.problem}</div> : <div className="text-dim">The alert's messages were not found again in storage (the watchlist may have changed since).</div>}{example}</>;
  }
  const shown = all || d.events.length <= 12 ? d.events : [...d.events.slice(0, 6), ...d.events.slice(-5)];
  const gap = (a: string, b: string) => {
    const s = (new Date(b).getTime() - new Date(a).getTime()) / 1000;
    return s < 1 ? "" : s < 90 ? `${Math.round(s)} s later` : s < 5400 ? `${Math.round(s / 60)} min later` : `${(s / 3600).toFixed(1)} h later`;
  };
  return (
    <div>
      <div className="text-dim mb-2">Timeline: {d.events.length}{d.capped ? "+" : ""} messages</div>
      <ol className="relative ml-2 border-l border-edge">
        {shown.map((e, i) => {
          const skipped = !all && d.events.length > 12 && i === 6;
          return (
            <li key={`${e.id}-${e.at}`} className="pl-4 pb-3 relative">
              {skipped && <button className="tab -ml-3 mb-2" onClick={() => setAll(true)}>… show the {d.events.length - 11} in between</button>}
              <span className={`absolute -left-[5px] top-1 w-[9px] h-[9px] rounded-full ${e.part === "then" ? "bg-danger" : e.part === "first" ? "bg-warn" : "bg-accent"}`} />
              <div className="flex flex-wrap gap-x-2 items-baseline">
                <span className="font-mono">{tm(e.at)}</span>
                {i > 0 && !skipped && <span className="text-dim text-[11px]">{gap(shown[i - 1]!.at, e.at)}</span>}
                <span className="font-semibold">{e.title}</span>
              </div>
              <div className="text-dim">
                {e.host}{e.user ? <> · account <Pivot kind="account" value={e.user} className="text-ink" /></> : null}
                {e.sourceIp ? <> · from <Pivot kind="ip" value={e.sourceIp} className="text-ink" /></> : null}
                {e.eventId ? <> · event <Pivot kind="event" value={String(e.eventId)} className="text-ink" /></> : null}
              </div>
              <div className="font-mono text-[11px] break-all text-dim">{e.excerpt.length > 220 ? e.excerpt.slice(0, 220) + "…" : e.excerpt}</div>
            </li>
          );
        })}
      </ol>
      {d.events.some((e) => e.part !== "rule") && (
        <div className="text-dim text-[11px]"><span className="inline-block w-2 h-2 rounded-full bg-warn mr-1" />led up to it <span className="inline-block w-2 h-2 rounded-full bg-danger ml-3 mr-1" />completed the pattern</div>
      )}
    </div>
  );
}

export function KV({ k, v }: { k: string; v: ReactNode }) {
  return <div className="flex gap-3"><div className="w-20 text-dim shrink-0">{k}</div><div className="break-all">{v}</div></div>;
}
