import { useEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { getRole, gql, onSessionChange, refreshSession, sessionExpires, sessionUser } from "../api/client";
import { dt, setPrefs, usePrefs, type Density, type Theme, type Zone } from "../state/prefs";
import { SHORTCUTS } from "../components/Shortcuts";
import { useUi } from "../state/Ui";

interface ServiceInfo { version: string; machine: string; utcNow: string; }
interface ServerSettings { version: string; machine: string; settingsFile: string; json: string; certificateExpires: string | null; certificateSubject: string | null; }

export function Settings() {
  const prefs = usePrefs();
  const expires = useSyncExternalStore(onSessionChange, sessionExpires);
  const [info, setInfo] = useState<ServiceInfo | null>(null);
  const [server, setServer] = useState<ServerSettings | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [refreshMsg, setRefreshMsg] = useState<string | null>(null);
  const admin = getRole() === "Admin";

  useEffect(() => {
    gql<{ service: ServiceInfo }>(`{ service { version machine utcNow } }`).then((d) => setInfo(d.service)).catch(() => setInfo(null));
    if (admin) {
      gql<{ settings: ServerSettings }>(`{ settings { version machine settingsFile json certificateExpires certificateSubject } }`)
        .then((d) => setServer(d.settings)).catch((e: unknown) => setErr(e instanceof Error ? e.message : "Failed to load settings"));
    }
  }, [admin]);

  const certDays = server?.certificateExpires ? Math.floor((new Date(server.certificateExpires).getTime() - Date.now()) / 86400000) : null;
  let sections: [string, unknown][] = [];
  try {
    sections = server ? Object.entries(JSON.parse(server.json) as Record<string, unknown>).filter(([, v]) => v !== null && typeof v === "object" && !Array.isArray(v)) : [];
  } catch { sections = []; }

  return (
    <div className="h-full overflow-auto p-4 text-[12px]">
      <div className="grid gap-3 lg:grid-cols-3 max-w-6xl">
        <Card title="This browser">
          <Pick label="Theme" value={prefs.theme} options={[["dark", "Dark"], ["light", "Light"], ["system", "Same as the computer"]]}
            onChange={(v) => setPrefs({ theme: v as Theme })} />
          <Pick label="Times" value={prefs.zone} options={[["local", "This computer's time zone"], ["utc", "UTC"]]}
            onChange={(v) => setPrefs({ zone: v as Zone })} />
          <Pick label="Rows" value={prefs.density} options={[["compact", "Compact (more on screen)"], ["roomy", "Roomy (easier to read)"]]}
            onChange={(v) => setPrefs({ density: v as Density })} />
          <p className="text-dim">Saved in this browser only. Filters on Search, Senders and Watchlist are remembered the same way.</p>
        </Card>
        <Card title="Session">
          <Row k="Signed in as" v={`${sessionUser() ?? "—"} (${getRole() ?? "—"})`} />
          <Row k="Session ends" v={expires ? dt(new Date(expires).toISOString()) : "—"} />
          <div className="flex items-center gap-2">
            <button className="btn" onClick={() => void refreshSession().then((ok) => setRefreshMsg(ok ? "Extended." : "Could not extend: sign in again when it ends."))}>Stay signed in</button>
            {refreshMsg && <span className="text-dim">{refreshMsg}</span>}
          </div>
          <p className="text-dim">A session lasts an hour and can be extended for up to 12 hours after signing in (Api:TokenMinutes, Api:SessionHours).</p>
        </Card>
        <PasswordCard />
        {admin && <ScheduleCard />}
        <Card title="Keyboard shortcuts">
          {SHORTCUTS.map(([k, v]) => <Row key={k} k={v} v={<kbd className="font-mono px-1.5 py-0.5 rounded border border-edge bg-bg">{k}</kbd>} />)}
        </Card>
        <Card title="Service">
          <Row k="Version" v={info?.version ?? "—"} />
          <Row k="Machine" v={info?.machine ?? "—"} />
          <Row k="Server time" v={info ? dt(info.utcNow) : "—"} />
          {server && <Row k="Settings file" v={<span className="font-mono break-all">{server.settingsFile}</span>} />}
          {server?.certificateExpires && (
            <Row k="Console certificate" v={<span className={certDays !== null && certDays < 30 ? "text-warn" : ""}>
              until {dt(server.certificateExpires).slice(0, 10)}{certDays !== null && certDays < 30 ? ` (${certDays} days left)` : ""}</span>} />
          )}
        </Card>
      </div>

      {admin && (
        <div className="max-w-6xl mt-4">
          <div className="flex items-baseline gap-2 mb-2">
            <h2 className="font-semibold text-[13px]">Settings in effect</h2>
            <span className="text-dim">Apart from "Reports and e-mail" above, these are read-only: change them in appsettings.json on the server, then restart the Witness service. Passwords and secrets show only whether they are set.</span>
          </div>
          {err && <div className="text-danger">{err}</div>}
          <div className="grid gap-3 lg:grid-cols-2">
            {sections.map(([name, value]) => (
              <details key={name} className="card p-3" open={["Udp", "Tcp", "Email", "Alerts", "Backup"].includes(name)}>
                <summary className="cursor-pointer font-semibold select-none">{name}</summary>
                <div className="mt-2 space-y-0.5">
                  {flatten(value).map(([k, v]) => <Row key={k} k={k} v={<span className="font-mono break-all">{v}</span>} />)}
                </div>
              </details>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

interface Schedule { auditDay: string; weeklyAt: string; dailyAt: string; emailDaily: boolean; emailWeekly: boolean; recipients: string[]; emailEnabled: boolean; nextWeeklyAt: string; file: string; }
const SCHEDULE = "auditDay weeklyAt dailyAt emailDaily emailWeekly recipients emailEnabled nextWeeklyAt file";
const WEEK = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

/** When reports are made and who is e-mailed. Administrators only; takes effect at once. */
function ScheduleCard() {
  const ui = useUi();
  const [s, setS] = useState<Schedule | null>(null);
  const [f, setF] = useState({ auditDay: "Monday", weeklyAt: "06:30", dailyAt: "06:00", emailDaily: true, emailWeekly: true, recipients: "" });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const show = (x: Schedule) => { setS(x); setF({ auditDay: x.auditDay, weeklyAt: x.weeklyAt, dailyAt: x.dailyAt, emailDaily: x.emailDaily, emailWeekly: x.emailWeekly, recipients: x.recipients.join("\n") }); };
  useEffect(() => {
    gql<{ schedule: Schedule }>(`{ schedule { ${SCHEDULE} } }`).then((d) => show(d.schedule)).catch((e: unknown) => setMsg({ ok: false, text: e instanceof Error ? e.message : "Could not load the schedule" }));
  }, []);
  if (!s) return <Card title="Reports and e-mail">{msg ? <span className="text-danger">{msg.text}</span> : <span className="text-dim">Loading…</span>}</Card>;
  const to = f.recipients.split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean);
  const dirty = f.auditDay !== s.auditDay || f.weeklyAt !== s.weeklyAt || f.dailyAt !== s.dailyAt || f.emailDaily !== s.emailDaily || f.emailWeekly !== s.emailWeekly || to.join("\n") !== s.recipients.join("\n");
  async function save() {
    setBusy(true);
    try {
      const d = await gql<{ setSchedule: Schedule }>(`mutation($d:String,$w:String,$a:String,$ed:Boolean,$ew:Boolean,$r:[String!]){
        setSchedule(auditDay:$d, weeklyAt:$w, dailyAt:$a, emailDaily:$ed, emailWeekly:$ew, recipients:$r){ ${SCHEDULE} } }`,
        { d: f.auditDay, w: f.weeklyAt, a: f.dailyAt, ed: f.emailDaily, ew: f.emailWeekly, r: to });
      const dayChanged = d.setSchedule.auditDay !== s!.auditDay;
      show(d.setSchedule);
      setMsg({ ok: true, text: dayChanged ? "Saved. A packet that bridges to the new audit day is made within a few minutes, so no day is missed." : "Saved. In effect now." });
      ui.toast("Reports and e-mail settings saved.");
    } catch (e) {
      setMsg({ ok: false, text: e instanceof Error ? e.message : "Could not save" });
    } finally {
      setBusy(false);
    }
  }
  const before = WEEK[(WEEK.indexOf(f.auditDay) + 6) % 7];
  return (
    <div className="card p-3 space-y-2 lg:col-span-2">
      <div className="font-semibold text-[13px]">Reports and e-mail</div>
      <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <div className="grid gap-x-6 gap-y-2 sm:grid-cols-2">
          <label className="flex items-center justify-between gap-4">
            <span className="text-dim">Weekly audit day</span>
            <select className="input w-40" value={f.auditDay} onChange={(e) => setF({ ...f, auditDay: e.target.value })}>{WEEK.map((d) => <option key={d}>{d}</option>)}</select>
          </label>
          <label className="flex items-center justify-between gap-4">
            <span className="text-dim">Weekly packet made at</span>
            <input className="input w-40" type="time" required value={f.weeklyAt} onChange={(e) => setF({ ...f, weeklyAt: e.target.value })} />
          </label>
          <label className="flex items-center justify-between gap-4">
            <span className="text-dim">Daily report made at</span>
            <input className="input w-40" type="time" required value={f.dailyAt} onChange={(e) => setF({ ...f, dailyAt: e.target.value })} />
          </label>
          <div className="flex items-center justify-between gap-4">
            <span className="text-dim">E-mail them</span>
            <span className="flex items-center gap-3">
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={f.emailDaily} onChange={(e) => setF({ ...f, emailDaily: e.target.checked })} /> daily</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={f.emailWeekly} onChange={(e) => setF({ ...f, emailWeekly: e.target.checked })} /> weekly</label>
            </span>
          </div>
        </div>
        <label className="block">
          <div className="text-dim mb-1">Recipients of reports and alert e-mails, one per line</div>
          <textarea className="input w-full h-20 font-mono" value={f.recipients} onChange={(e) => setF({ ...f, recipients: e.target.value })} placeholder="name@example.com" />
        </label>
        <p className="text-dim">
          The weekly packet covers {f.auditDay} to {before} and is ready on {f.auditDay} morning. Next one: {dt(s.nextWeeklyAt)}.
          {!s.emailEnabled && " E-mail is switched off on the server (Email:Enabled in appsettings.json), so nothing is sent until that is turned on."}
        </p>
        <div className="flex items-center gap-2">
          <button className="btn btn-primary" type="submit" disabled={busy || !dirty}>Save</button>
          {msg ? <span className={msg.ok ? "text-ok" : "text-danger"}>{msg.text}</span>
            : <span className="text-dim">Takes effect at once, no restart. Recorded in the system log.</span>}
        </div>
      </form>
    </div>
  );
}

function PasswordCard() {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  async function save() {
    if (next.length < 12) { setMsg({ ok: false, text: "The new password must be at least 12 characters." }); return; }
    if (next !== again) { setMsg({ ok: false, text: "The two new passwords are not the same." }); return; }
    setBusy(true);
    try {
      await gql(`mutation($c:String!,$n:String!){ changeMyPassword(currentPassword:$c, newPassword:$n) }`, { c: cur, n: next });
      setCur(""); setNext(""); setAgain("");
      setMsg({ ok: true, text: "Password changed." });
    } catch (e) {
      setMsg({ ok: false, text: e instanceof Error ? e.message : "Could not change the password" });
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card title="Change my password">
      <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <input className="input w-full" type="password" autoComplete="current-password" placeholder="Current password" aria-label="Current password" value={cur} onChange={(e) => setCur(e.target.value)} />
        <input className="input w-full" type="password" autoComplete="new-password" placeholder="New password (12 characters or more)" aria-label="New password" value={next} onChange={(e) => setNext(e.target.value)} />
        <input className="input w-full" type="password" autoComplete="new-password" placeholder="New password again" aria-label="New password again" value={again} onChange={(e) => setAgain(e.target.value)} />
        <div className="flex items-center gap-2">
          <button className="btn" type="submit" disabled={busy || !cur || !next}>Change password</button>
          {msg && <span className={msg.ok ? "text-ok" : "text-danger"}>{msg.text}</span>}
        </div>
      </form>
    </Card>
  );
}

function flatten(v: unknown, prefix = ""): [string, string][] {
  if (v === null || v === undefined) return [[prefix, "—"]];
  if (Array.isArray(v)) return [[prefix, v.length === 0 ? "(none)" : v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ")]];
  if (typeof v === "object") return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => flatten(x, prefix ? `${prefix}.${k}` : k));
  if (v === "") return [[prefix, "(empty)"]];
  return [[prefix, String(v)]];
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="card p-3 space-y-2">
      <div className="font-semibold text-[13px]">{title}</div>
      {children}
    </div>
  );
}
function Row({ k, v }: { k: string; v: ReactNode }) {
  return (
    <div className="flex justify-between gap-4">
      <span className="text-dim shrink-0">{k}</span>
      <span className="text-right min-w-0">{v}</span>
    </div>
  );
}
function Pick({ label, value, options, onChange }: { label: string; value: string; options: [string, string][]; onChange: (v: string) => void }) {
  return (
    <label className="flex items-center justify-between gap-4">
      <span className="text-dim">{label}</span>
      <select className="input w-56" value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
    </label>
  );
}
