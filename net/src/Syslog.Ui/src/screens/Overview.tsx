import { useEffect, useState, type ReactNode } from "react";
import { gql } from "../api/client";
import { ago, ALERT_FIELDS, type Overview as OverviewData, type Run } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import type { Screen } from "../App";
import { ALERT_SEV } from "./Alerts";
import { tm } from "../state/prefs";

const Q = `{ overview {
  machine at messagesLast5Min messagesLastHour messagesLast24h silentSenders openAlerts openHighAlerts unsignedWeekly
  health { checkedAt healthy problems known }
  senders { address hostname lastSeen lastHour last24h }
  recentAlerts { ${ALERT_FIELDS} }
  lastBackup { kind name startedAt finishedAt status error }
  lastRestoreTest { kind name startedAt finishedAt status error }
  lastDaily { job periodStart status finishedAt }
  lastWeekly { job periodStart status finishedAt }
  cutover { matchingDays needed lastDay lastVerdict }
} }`;

type Tone = "ok" | "warn" | "bad" | "none";
const TONE: Record<Tone, string> = { ok: "bg-ok", warn: "bg-warn", bad: "bg-danger", none: "bg-edge" };

export function Overview({ onNavigate }: { onNavigate: (s: Screen) => void }) {
  const [d, setD] = useState<OverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);

  async function load() {
    try {
      const r = await gql<{ overview: OverviewData }>(Q);
      setD(r.overview);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load the overview");
    }
  }
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 60000);
    return () => clearInterval(t);
  }, []);

  if (!d) return <StateSlot loading={!error} error={error} onRetry={() => void load()} />;

  const backupAge = d.lastBackup ? (Date.now() - new Date(d.lastBackup.startedAt).getTime()) / 86400000 : null;
  const restoreAge = d.lastRestoreTest ? (Date.now() - new Date(d.lastRestoreTest.startedAt).getTime()) / 86400000 : null;
  const runTone = (r: Run | null, age: number | null, okDays: number): Tone =>
    !r ? "warn" : r.status === "failed" ? "bad" : r.status !== "done" ? "warn" : age !== null && age > okDays ? "warn" : "ok";
  const senders = [...d.senders].sort((a, b) => (a.lastHour === 0 ? 0 : 1) - (b.lastHour === 0 ? 0 : 1) || b.last24h - a.last24h);
  const shown = showAll ? senders : senders.slice(0, 15);
  const cut = d.cutover;

  return (
    <div className="h-full overflow-auto p-4">
      <div className="flex items-baseline gap-3 mb-4">
        <h1 className="text-[16px] font-semibold">{d.machine}</h1>
        <span className="text-dim text-[12px]">updated {tm(d.at)} · refreshes every minute</span>
        <span className="flex-1" />
        <button className="btn" onClick={() => void load()}>Refresh</button>
      </div>

      <div className="grid gap-3 grid-cols-[repeat(auto-fill,minmax(260px,1fr))]">
        <Card title="Health" tone={!d.health.known ? "none" : d.health.healthy ? "ok" : "bad"}>
          {!d.health.known ? <Dim>No health check yet (the health check writes health.json).</Dim>
            : d.health.healthy ? <Big>All checks passed</Big>
            : <ul className="space-y-1">{d.health.problems.map((p, i) => <li key={i} className="text-danger">{p}</li>)}</ul>}
          {d.health.checkedAt && <Dim>checked {ago(d.health.checkedAt)}</Dim>}
        </Card>

        <Card title="Messages" tone={d.messagesLast5Min > 0 ? "ok" : "bad"}>
          <Big>{d.messagesLast5Min.toLocaleString()} <span className="text-[12px] text-dim font-normal">in the last 5 min</span></Big>
          <Dim>{d.messagesLastHour.toLocaleString()} in the last hour · {d.messagesLast24h.toLocaleString()} in 24 h</Dim>
          {d.messagesLast5Min === 0 && <div className="text-danger mt-1">Nothing received for 5 minutes.</div>}
        </Card>

        <Card title="Senders" tone={d.silentSenders > 0 ? "warn" : "ok"}>
          <Big>{d.senders.length} <span className="text-[12px] text-dim font-normal">sent in the last 24 h</span></Big>
          {d.silentSenders > 0 ? <div className="text-warn">{d.silentSenders} silent for the last hour</div> : <Dim>all sent in the last hour</Dim>}
        </Card>

        <Card title="Alerts" tone={d.openHighAlerts > 0 ? "bad" : d.openAlerts > 0 ? "warn" : "ok"} onClick={() => onNavigate("alerts")}>
          <Big>{d.openAlerts} <span className="text-[12px] text-dim font-normal">open{d.openHighAlerts ? `, ${d.openHighAlerts} high` : ""}</span></Big>
          <ul className="mt-1 space-y-1">
            {d.recentAlerts.map((a) => (
              <li key={a.id} className="flex items-center gap-2 min-w-0">
                <span className={`sev ${ALERT_SEV[a.severity] ?? ALERT_SEV.low!}`}>{a.severity}</span>
                <span className="truncate">{a.title}</span>
                <span className="text-dim shrink-0 ml-auto">{ago(a.raisedAt)}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card title="Backups" tone={runTone(d.lastBackup, backupAge, 8) === "ok" && runTone(d.lastRestoreTest, restoreAge, 35) === "ok" ? "ok"
            : runTone(d.lastBackup, backupAge, 8) === "bad" || runTone(d.lastRestoreTest, restoreAge, 35) === "bad" ? "bad" : "warn"}>
          <RunLine label="Base backup" r={d.lastBackup} />
          <RunLine label="Restore test" r={d.lastRestoreTest} />
        </Card>

        <Card title="Reports" tone={d.unsignedWeekly > 0 ? "warn" : "ok"} onClick={() => onNavigate("reports")}>
          <div>Daily: {d.lastDaily ? `${d.lastDaily.periodStart} (${d.lastDaily.status})` : "none yet"}</div>
          <div>Weekly: {d.lastWeekly ? `week of ${d.lastWeekly.periodStart} (${d.lastWeekly.status})` : "none yet"}</div>
          {d.unsignedWeekly > 0 ? <div className="text-warn mt-1">{d.unsignedWeekly} weekly packet{d.unsignedWeekly > 1 ? "s" : ""} waiting for sign-off</div>
            : <Dim>all weekly packets signed off</Dim>}
        </Card>

        <Card title="Cutover" tone={!cut ? "none" : cut.lastVerdict === "MATCH" ? "ok" : "warn"}>
          {!cut ? <Dim>No comparison history yet.</Dim> : (
            <>
              <Big>{cut.matchingDays} / {cut.needed} <span className="text-[12px] text-dim font-normal">matching days in a row</span></Big>
              <div className="h-2 rounded bg-panel2 mt-2 overflow-hidden">
                <div className="h-full bg-ok" style={{ width: `${Math.min(100, (cut.matchingDays / cut.needed) * 100)}%` }} />
              </div>
              <Dim>last compared {cut.lastDay ?? "—"}: {cut.lastVerdict ?? "—"}</Dim>
            </>
          )}
        </Card>
      </div>

      <div className="card mt-4">
        <div className="flex items-center px-3 h-10 border-b border-edge">
          <span className="font-semibold">Senders, last 24 hours</span>
          <span className="text-dim text-[12px] ml-2">silent ones first</span>
          <span className="flex-1" />
          {senders.length > 15 && <button className="tab" onClick={() => setShowAll(!showAll)}>{showAll ? "Show fewer" : `Show all ${senders.length}`}</button>}
        </div>
        <table className="w-full text-[12px] border-collapse">
          <thead className="text-dim">
            <tr className="text-left">
              <th className="px-3 py-1.5 font-normal">address</th>
              <th className="px-3 py-1.5 font-normal">hostname</th>
              <th className="px-3 py-1.5 font-normal">last message</th>
              <th className="px-3 py-1.5 font-normal text-right">last hour</th>
              <th className="px-3 py-1.5 font-normal text-right">24 h</th>
            </tr>
          </thead>
          <tbody className="font-mono">
            {shown.map((s) => (
              <tr key={s.address} className="border-t border-edge/60">
                <td className="px-3 py-1">{s.lastHour === 0 && <span className="inline-block w-2 h-2 rounded-full bg-warn mr-2" title="silent for the last hour" />}{s.address}</td>
                <td className="px-3 py-1">{s.hostname ?? ""}</td>
                <td className={`px-3 py-1 ${s.lastHour === 0 ? "text-warn" : "text-dim"}`}>{ago(s.lastSeen)}</td>
                <td className="px-3 py-1 text-right">{s.lastHour.toLocaleString()}</td>
                <td className="px-3 py-1 text-right">{s.last24h.toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Card({ title, tone, onClick, children }: { title: string; tone: Tone; onClick?: () => void; children: ReactNode }) {
  return (
    <div className={`card p-3 text-[12px] ${onClick ? "cursor-pointer hover:border-dim" : ""}`} onClick={onClick}>
      <div className="flex items-center gap-2 mb-2 text-dim uppercase tracking-wide text-[11px]">
        <span className={`w-2 h-2 rounded-full ${TONE[tone]}`} />{title}
      </div>
      {children}
    </div>
  );
}
const Big = ({ children }: { children: ReactNode }) => <div className="text-[20px] font-semibold leading-tight">{children}</div>;
const Dim = ({ children }: { children: ReactNode }) => <div className="text-dim mt-1">{children}</div>;
function RunLine({ label, r }: { label: string; r: Run | null }) {
  return (
    <div className="flex gap-2">
      <span className="w-24 text-dim">{label}</span>
      {!r ? <span className="text-warn">never</span>
        : <span className={r.status === "failed" ? "text-danger" : ""}>{r.status} · {ago(r.startedAt)}{r.error ? ` · ${r.error}` : ""}</span>}
    </div>
  );
}
