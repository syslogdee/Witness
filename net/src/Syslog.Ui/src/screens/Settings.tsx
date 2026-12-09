import { useEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { getRole, gql, onSessionChange, refreshSession, sessionExpires, sessionUser } from "../api/client";
import { dt, setPrefs, usePrefs, type Density, type Theme, type Zone } from "../state/prefs";
import { SHORTCUTS } from "../components/Shortcuts";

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
            <span className="text-dim">Read-only: change them in appsettings.json on the server, then restart the Witness service. Passwords and secrets show only whether they are set.</span>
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
