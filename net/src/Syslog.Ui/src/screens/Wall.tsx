import { useEffect, useState } from "react";
import { gql, refreshSession, sessionExpires } from "../api/client";
import { ago, ALERT_FIELDS, SENDER_FIELDS, senderNote, type Overview as OverviewData } from "../api/types";
import { tm } from "../state/prefs";
import { ALERT_SEV } from "./Alerts";

const Q = `{ overview {
  machine at messagesLast5Min messagesLastHour messagesLast24h sendersActive overdueSenders stoppedSenders openAlerts openHighAlerts unsignedWeekly hourly hourlyFrom
  health { checkedAt healthy problems known }
  overdue { ${SENDER_FIELDS} }
  recentAlerts { ${ALERT_FIELDS} }
  lastBackup { startedAt status } lastRestoreTest { startedAt status }
  cutover { matchingDays needed lastVerdict }
} }`;

/**
 * The wall display: the Overview in large type for a monitor across the room, with nothing to
 * click. It refreshes every 30 seconds and keeps its own session going for as long as the server
 * allows (Api:SessionHours); after that the sign-in page shows and someone signs in again.
 */
export function Wall({ onExit }: { onExit: () => void }) {
  const [d, setD] = useState<OverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(new Date());
  const [bar, setBar] = useState(true);

  useEffect(() => {
    const load = () => gql<{ overview: OverviewData }>(Q).then((r) => { setD(r.overview); setError(null); }).catch((e: unknown) => setError(e instanceof Error ? e.message : "No connection to the server"));
    void load();
    const refresh = setInterval(() => void load(), 30000);
    const clock = setInterval(() => setNow(new Date()), 1000);
    const session = setInterval(() => { if (sessionExpires() - Date.now() < 15 * 60000) void refreshSession(); }, 5 * 60000);
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.fullscreenElement) onExit(); };
    let hide = setTimeout(() => setBar(false), 4000);
    const move = () => { setBar(true); clearTimeout(hide); hide = setTimeout(() => setBar(false), 4000); };
    window.addEventListener("keydown", esc);
    window.addEventListener("mousemove", move);
    return () => { clearInterval(refresh); clearInterval(clock); clearInterval(session); clearTimeout(hide); window.removeEventListener("keydown", esc); window.removeEventListener("mousemove", move); };
  }, [onExit]);

  if (!d) return <div className="h-full grid place-items-center text-dim text-[20px]">{error ?? "Loading…"}</div>;
  const healthBad = d.health.known && !d.health.healthy;
  const max = Math.max(1, ...d.hourly);
  const tone = (bad: boolean, warn = false) => (bad ? "border-danger bg-danger/10" : warn ? "border-warn bg-warn/10" : "border-ok/50 bg-ok/5");
  return (
    <div className={`h-full flex flex-col p-6 gap-5 bg-bg ${bar ? "" : "cursor-none"}`}>
      <div className="flex items-baseline gap-4">
        <span className="inline-block w-6 h-6 rounded bg-accent translate-y-1" />
        <span className="text-[30px] font-semibold tracking-tight">Witness · {d.machine}</span>
        <span className="flex-1" />
        {error && <span className="text-danger text-[18px]">Not updating: {error}</span>}
        <span className="text-[30px] font-mono">{tm(now.toISOString())}</span>
      </div>

      <div className="grid grid-cols-4 gap-5">
        <Tile label="Health" cls={tone(healthBad, !d.health.known)}>
          <div className="text-[40px] font-semibold leading-none">{!d.health.known ? "Unknown" : d.health.healthy ? "Healthy" : `${d.health.problems.length} problem${d.health.problems.length === 1 ? "" : "s"}`}</div>
          {d.health.problems.slice(0, 2).map((p, i) => <div key={i} className="text-[15px] text-danger mt-2 line-clamp-2">{p}</div>)}
        </Tile>
        <Tile label="Messages, last 5 minutes" cls={tone(d.messagesLast5Min === 0)}>
          <div className="text-[56px] font-semibold leading-none">{d.messagesLast5Min.toLocaleString()}</div>
          <div className="text-[16px] text-dim mt-2">{d.messagesLastHour.toLocaleString()} in the last hour</div>
        </Tile>
        <Tile label="Open alerts" cls={tone(d.openHighAlerts > 0, d.openAlerts > 0)}>
          <div className="text-[56px] font-semibold leading-none">{d.openAlerts}</div>
          <div className="text-[16px] text-dim mt-2">{d.openHighAlerts} high</div>
        </Tile>
        <Tile label="Senders" cls={tone(false, d.overdueSenders > 0)}>
          <div className="text-[56px] font-semibold leading-none">{d.sendersActive}</div>
          <div className={`text-[16px] mt-2 ${d.overdueSenders ? "text-warn" : "text-dim"}`}>{d.overdueSenders ? `${d.overdueSenders} overdue` : "all sending as usual"}</div>
        </Tile>
      </div>

      <div className="grid grid-cols-[2fr_1fr] gap-5 flex-1 min-h-0">
        <div className="rounded-xl border border-edge bg-panel p-5 flex flex-col min-h-0">
          <div className="text-[16px] text-dim uppercase tracking-wide mb-3">Messages per hour, last 48 hours</div>
          <div className="flex-1 flex items-end gap-[3px] border-b border-edge min-h-[80px]">
            {d.hourly.map((v, i) => (
              <div key={i} className="flex-1 h-full flex items-end"><div className={`w-full rounded-t ${v === 0 ? "bg-edge" : "bg-accent"}`} style={{ height: v === 0 ? "2px" : `${Math.max(3, (v / max) * 100)}%` }} /></div>
            ))}
          </div>
          <div className="flex justify-between text-dim text-[14px] mt-2"><span>48 h ago</span><span>busiest hour {max.toLocaleString()}</span><span>now</span></div>
          <div className="grid grid-cols-3 gap-4 mt-4 text-[16px]">
            <div><span className="text-dim">Backup </span>{d.lastBackup ? `${d.lastBackup.status}, ${ago(d.lastBackup.startedAt)}` : "never"}</div>
            <div><span className="text-dim">Restore test </span>{d.lastRestoreTest ? `${d.lastRestoreTest.status}, ${ago(d.lastRestoreTest.startedAt)}` : "never"}</div>
            <div><span className="text-dim">Weekly packets to sign </span><span className={d.unsignedWeekly ? "text-warn" : ""}>{d.unsignedWeekly}</span></div>
          </div>
        </div>
        <div className="rounded-xl border border-edge bg-panel p-5 overflow-hidden">
          <div className="text-[16px] text-dim uppercase tracking-wide mb-3">{d.openAlerts ? "Newest open alerts" : d.overdue.length ? "Overdue senders" : "Alerts"}</div>
          {d.openAlerts === 0 && d.overdue.length === 0 && <div className="text-[22px] text-ok">Nothing needs attention.</div>}
          {d.recentAlerts.map((a) => (
            <div key={a.id} className="mb-3">
              <div className="flex items-center gap-2 text-[18px]"><span className={`sev text-[12px] ${ALERT_SEV[a.severity] ?? ALERT_SEV.low!}`}>{a.severity}</span><span className="truncate">{a.title}</span></div>
              <div className="text-dim text-[14px]">{[a.host, a.account].filter(Boolean).join(" · ")} · {ago(a.raisedAt)}</div>
            </div>
          ))}
          {d.openAlerts === 0 && d.overdue.map((s) => (
            <div key={s.address} className="mb-3"><div className="text-[18px]">{s.name}</div><div className="text-warn text-[14px]">{senderNote(s)}</div></div>
          ))}
        </div>
      </div>

      <div className={`fixed bottom-4 right-4 flex gap-2 transition-opacity ${bar ? "opacity-100" : "opacity-0 pointer-events-none"}`}>
        <button className="btn" onClick={() => void (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()).catch(() => {})}>Full screen</button>
        <button className="btn" onClick={onExit}>Leave the wall display (Esc)</button>
      </div>
    </div>
  );
}

function Tile({ label, cls, children }: { label: string; cls: string; children: React.ReactNode }) {
  return (
    <div className={`rounded-xl border-2 p-5 ${cls}`}>
      <div className="text-[15px] text-dim uppercase tracking-wide mb-3">{label}</div>
      {children}
    </div>
  );
}
