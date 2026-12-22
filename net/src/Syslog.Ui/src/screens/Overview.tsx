import { useEffect, useRef, useState, type ReactNode } from "react";
import { gql } from "../api/client";
import { ago, ALERT_FIELDS, SENDER_FIELDS, senderNote, type Overview as OverviewData, type Run } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { Panel } from "../components/Table";
import { advise } from "../lib/health";
import type { Screen } from "../App";
import { ALERT_SEV } from "./Alerts";
import { dt, tm } from "../state/prefs";

const Q = `{ overview {
  auditDay nextWeeklyAt
  machine at messagesLast5Min messagesLastHour messagesLast24h sendersActive overdueSenders stoppedSenders openAlerts openHighAlerts unsignedWeekly
  hourly hourlyFrom
  overdue { ${SENDER_FIELDS} }
  health { checkedAt healthy problems known }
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
  const [since, setSince] = useState<Since | null>(null);
  const [healthOpen, setHealthOpen] = useState(false);
  const inFlight = useRef(false);
  const [refreshing, setRefreshing] = useState(false);

  async function load() {
    if (inFlight.current) return;
    inFlight.current = true;
    setRefreshing(true);
    try {
      const r = await gql<{ overview: OverviewData }>(Q);
      setD(r.overview);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load the overview");
    } finally {
      inFlight.current = false;
      setRefreshing(false);
    }
  }
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 60000);
    // What changed since the last visit. A first visit, or one with nothing new, just moves the marker to now.
    gql<{ sinceLastVisit: Since | null }>(`{ sinceLastVisit { since newAlerts newHighAlerts items { kind text detail } } }`).then((r) => {
      const x = r.sinceLastVisit;
      if (x && x.items.length > 0) setSince(x);
      else void gql(`mutation { markSeen }`).catch(() => {});
    }).catch(() => {});
    return () => clearInterval(t);
  }, []);

  if (!d) return <StateSlot loading={!error} error={error} onRetry={() => void load()} />;

  const backupAge = d.lastBackup ? (Date.now() - new Date(d.lastBackup.startedAt).getTime()) / 86400000 : null;
  const restoreAge = d.lastRestoreTest ? (Date.now() - new Date(d.lastRestoreTest.startedAt).getTime()) / 86400000 : null;
  const runTone = (r: Run | null, age: number | null, okDays: number): Tone =>
    !r ? "warn" : r.status === "failed" ? "bad" : r.status !== "done" ? "warn" : age !== null && age > okDays ? "warn" : "ok";
  const hourLabels = d.hourly.map((_, i) => tm(new Date(new Date(d.hourlyFrom).getTime() + i * 3600000).toISOString()).slice(0, 5));
  const cut = d.cutover;

  return (
    <div className="h-full overflow-auto p-4">
      <div className="flex items-baseline gap-3 mb-4">
        <h1 className="text-[16px] font-semibold">{d.machine}</h1>
        <span className="text-dim text-[12px]">updated {tm(d.at)} · refreshes every minute</span>
        <span className="flex-1" />
        <button className="btn" onClick={() => onNavigate("wall")} title="A full-screen view for a monitor on the wall">Wall display</button>
        <button className="btn" disabled={refreshing} onClick={() => void load()}>{refreshing ? "Refreshing…" : "Refresh"}</button>
      </div>
      {error && <div role="alert" className="card mb-4 p-3 text-warn">Refresh failed: {error}. Showing the last successful snapshot from {dt(d.at)}.</div>}

      {since && (
        <div className="card mb-4 p-3 border-accent/50">
          <div className="flex items-baseline gap-2 mb-2">
            <span className="font-semibold">Since you last looked</span>
            <span className="text-dim text-[12px]">{dt(since.since)} ({ago(since.since)})</span>
            <span className="flex-1" />
            <button className="btn btn-primary h-7" onClick={() => { setSince(null); void gql(`mutation { markSeen }`).catch(() => {}); }}>Got it</button>
          </div>
          <ul className="grid gap-x-6 gap-y-1 md:grid-cols-2 text-[12px]">
            {since.items.map((it, i) => (
              <li key={i}>
                <button className="text-left w-full flex gap-2 hover:text-accent" onClick={() => onNavigate(SINCE_PAGE[it.kind] ?? "overview")}>
                  <span className={`mt-[5px] w-2 h-2 rounded-full shrink-0 ${SINCE_TONE[it.kind] ?? "bg-accent"}`} />
                  <span><span className="font-semibold">{it.text}</span>{it.detail ? <span className="text-dim"> · {it.detail}</span> : null}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid gap-3 grid-cols-[repeat(auto-fill,minmax(260px,1fr))]">
        <Card title="Health" tone={!d.health.known ? "none" : d.health.healthy ? "ok" : "bad"} onClick={d.health.problems.length ? () => setHealthOpen(true) : undefined}>
          {!d.health.known ? <Dim>No health check yet (the health check writes health.json).</Dim>
            : d.health.healthy ? <Big>All checks passed</Big>
            : <ul className="space-y-1">{d.health.problems.map((p, i) => <li key={i} className="text-danger">{p}</li>)}</ul>}
          {d.health.checkedAt && <Dim>checked {ago(d.health.checkedAt)}{d.health.problems.length ? " · click for what to do" : ""}</Dim>}
        </Card>

        <Card title="Messages" tone={d.messagesLast5Min > 0 ? "ok" : "bad"}>
          <Big>{d.messagesLast5Min.toLocaleString()} <span className="text-[12px] text-dim font-normal">in the last 5 min</span></Big>
          <Dim>{d.messagesLastHour.toLocaleString()} in the last hour · {d.messagesLast24h.toLocaleString()} in 24 h</Dim>
          {d.messagesLast5Min === 0 && <div className="text-danger mt-1">Nothing received for 5 minutes.</div>}
        </Card>

        <Card title="Senders" tone={d.overdueSenders > 0 ? "warn" : "ok"} onClick={() => onNavigate("senders")}>
          <Big>{d.sendersActive} <span className="text-[12px] text-dim font-normal">sent in the last 24 h</span></Big>
          {d.overdueSenders > 0
            ? <div className="text-warn">{d.overdueSenders} overdue (silent longer than usual for them)</div>
            : <Dim>none overdue</Dim>}
          {d.stoppedSenders > 0 && <Dim>{d.stoppedSenders} stopped more than 7 days ago</Dim>}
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
          <Dim>Audit day {d.auditDay}: next packet {dt(d.nextWeeklyAt).slice(0, 16)}</Dim>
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

      <div className="grid gap-3 mt-4 lg:grid-cols-[2fr_1fr]">
        <div className="card p-3">
          <div className="flex items-baseline gap-2 mb-2">
            <span className="font-semibold">Messages per hour</span>
            <span className="text-dim text-[12px]">last 48 hours, all senders</span>
          </div>
          <Chart values={d.hourly} labels={hourLabels} />
          <div className="flex justify-between text-dim text-[11px] mt-1"><span>48 h ago</span><span>24 h ago</span><span>now</span></div>
        </div>
        <div className="card">
          <div className="flex items-center px-3 h-10 border-b border-edge">
            <span className="font-semibold">Overdue senders</span>
            <span className="flex-1" />
            <button className="tab" onClick={() => onNavigate("senders")}>All senders</button>
          </div>
          {d.overdue.length === 0 ? <div className="p-4 text-dim text-[12px]">Every sender is sending as usual.</div> : (
            <div className="text-[12px]">
              {d.overdue.map((s) => (
                <div key={s.address} className="px-3 py-1.5 border-b border-edge/60">
                  <div className="flex gap-2"><span className="font-semibold truncate">{s.name}</span><span className="font-mono text-dim">{s.address}</span></div>
                  <div className="text-warn">{senderNote(s)}</div>
                </div>
              ))}
              {d.overdueSenders > d.overdue.length && <div className="px-3 py-1.5 text-dim">and {d.overdueSenders - d.overdue.length} more</div>}
            </div>
          )}
        </div>
      </div>
      {healthOpen && (
        <Panel title="Health: what to do" onClose={() => setHealthOpen(false)} width={620}>
          <div className="p-4 space-y-4 text-[12px]">
            <div className="text-dim">Commands are run on the server, in PowerShell as administrator, in <span className="font-mono">C:\SyslogV2</span>.</div>
            {d.health.problems.map((p, i) => {
              const a = advise(p);
              return (
                <div key={i} className="card p-3 space-y-2">
                  <div className="text-danger font-semibold">{p}</div>
                  <ol className="list-decimal ml-4 space-y-1">{a.steps.map((s) => <li key={s}>{s}</li>)}</ol>
                  {a.commands.map((c) => <Command key={c} text={c} />)}
                </div>
              );
            })}
          </div>
        </Panel>
      )}
    </div>
  );
}

function Command({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-center gap-2">
      <code className="flex-1 font-mono bg-bg border border-edge rounded px-2 py-1 break-all">{text}</code>
      <button className="btn h-7" onClick={() => void navigator.clipboard?.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }).catch(() => {})}>{copied ? "Copied" : "Copy"}</button>
    </div>
  );
}

interface Since { since: string; newAlerts: number; newHighAlerts: number; items: { kind: string; text: string; detail: string | null }[]; }
const SINCE_PAGE: Record<string, Screen> = { alert: "alerts", alert_high: "alerts", sender: "senders", report: "reports", report_failed: "reports", backup_failed: "overview", signin_failed: "system" };
const SINCE_TONE: Record<string, string> = { alert_high: "bg-danger", alert: "bg-warn", sender: "bg-warn", report: "bg-ok", report_failed: "bg-danger", backup_failed: "bg-danger", signin_failed: "bg-warn" };

/** The 48-hour chart: full width, a faint line at the busiest hour, exact counts on hover. */
function Chart({ values, labels }: { values: number[]; labels: string[] }) {
  const max = Math.max(...values, 0);
  return (
    <div>
      <div className="text-dim text-[11px] mb-1">busiest hour {max.toLocaleString()}</div>
      <div className="flex items-end gap-[2px] h-24 border-b border-edge" role="img" aria-label={`Messages per hour, busiest ${max}`}>
        {values.map((v, i) => (
          <div key={i} className="flex-1 min-w-0 h-full flex items-end" title={`${labels[i]}  ${v.toLocaleString()} messages`}>
            <div className={`w-full rounded-t-sm ${v === 0 ? "bg-edge" : "bg-accent"}`} style={{ height: v === 0 ? "1px" : `${Math.max(3, (v / max) * 100)}%` }} />
          </div>
        ))}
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
