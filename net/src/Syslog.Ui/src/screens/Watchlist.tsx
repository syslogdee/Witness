import { useEffect, useMemo, useState } from "react";
import { gql } from "../api/client";
import { SEVERITY_LABELS } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { Nist, Term } from "../components/Tip";
import { Pivot } from "../state/Ui";
import { rowKeys, sevRank, SortTh, usePanelFocus, useSort } from "../components/Table";
import { dt, loadFilters, saveFilters } from "../state/prefs";
import { ALERT_SEV } from "./Alerts";
import { CoveragePanel } from "./Coverage";

interface Rule { id: string; platform: string; title: string; severity: string; flag: string; enabled: boolean; matches: string;
  threshold: string | null; nist: string[]; sources: string[]; note: string | null; }
interface Corr { id: string; title: string; kind: string; severity: string; enabled: boolean; pattern: string; nist: string[]; note: string | null; }
interface WL { path: string; sha256: string | null; modified: string | null; problem: string | null; businessHours: string;
  ignoreAccounts: string[]; serviceAccounts: string[]; privilegedAccounts: string[]; rules: Rule[]; correlations: Corr[]; }
interface Hit { ruleId: string; title: string; severity: string; flag: string; user: string | null; sourceIp: string | null; note: string | null; nist: string[]; }
interface Tested { parsed: { hostname: string | null; severity: number | null; appName: string | null; eventId: number | null; message: string }; hits: Hit[]; }
interface Tried { what: string; hours: number; scanned: number; matched: number; capped: boolean; problem: string | null;
  hits: { id: number; at: string; host: string; user: string | null; sourceIp: string | null; eventId: number | null; excerpt: string }[]; }

const FLAG: Record<string, string> = {
  always: "every occurrence", threshold: "count in a window", after_hours: "outside business hours",
  baseline: "unusual for the host", silence: "sender stops", context: "used by correlations",
};
type Tab = "rules" | "correlations" | "test" | "coverage";

export function Watchlist() {
  const saved = loadFilters("watchlist", { platform: "", severity: "", text: "", disabled: true });
  const [tab, setTab] = useState<Tab>("rules");
  const [w, setW] = useState<WL | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [f, setF] = useState(saved);
  const [open, setOpen] = useState<string | null>(null);
  const [trial, setTrial] = useState<{ ruleId?: string; title: string } | null>(null);

  useEffect(() => saveFilters("watchlist", f), [f]);
  async function load() {
    try {
      const d = await gql<{ watchlist: WL }>(`{ watchlist { path sha256 modified problem businessHours ignoreAccounts serviceAccounts privilegedAccounts
        rules { id platform title severity flag enabled matches threshold nist sources note }
        correlations { id title kind severity enabled pattern nist note } } }`);
      setW(d.watchlist);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load the watchlist");
    }
  }
  useEffect(() => { void load(); }, []);

  const rules = useMemo(() => {
    const t = f.text.trim().toLowerCase();
    return (w?.rules ?? []).filter((r) => (!f.platform || r.platform === f.platform) && (!f.severity || r.severity === f.severity) &&
      (f.disabled || r.enabled) && (!t || r.id.includes(t) || r.title.toLowerCase().includes(t) || r.matches.toLowerCase().includes(t) || r.nist.some((n) => n.toLowerCase() === t)));
  }, [w, f]);
  const { sorted, sort, toggle } = useSort(rules, (r: Rule, k: "severity" | "rule" | "platform" | "reported") =>
    k === "severity" ? sevRank(r.severity) : k === "rule" ? r.title : k === "platform" ? r.platform : FLAG[r.flag] ?? r.flag);
  const platforms = [...new Set((w?.rules ?? []).map((r) => r.platform))].sort();

  if (!w) return <StateSlot loading={!error} error={error} onRetry={() => void load()} />;
  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 border-b border-edge px-3 py-2 text-[12px] space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <div className="tabs">
            <button className={`tab ${tab === "rules" ? "tab-active" : ""}`} onClick={() => setTab("rules")}>Rules ({w.rules.length})</button>
            <button className={`tab ${tab === "correlations" ? "tab-active" : ""}`} onClick={() => setTab("correlations")}><Term k="correlation">Correlations</Term>&nbsp;({w.correlations.length})</button>
            <button className={`tab ${tab === "test" ? "tab-active" : ""}`} onClick={() => setTab("test")}>Test a message</button>
            <button className={`tab ${tab === "coverage" ? "tab-active" : ""}`} onClick={() => setTab("coverage")}>NSA event coverage</button>
          </div>
          <span className="flex-1" />
          <span className="text-dim font-mono truncate" title={w.sha256 ?? ""}>{w.path}{w.modified ? ` · changed ${dt(w.modified)}` : ""}</span>
          <button className="btn" onClick={() => void load()}>Reload</button>
        </div>
        {w.problem && <div className="text-danger">The watchlist file has a mistake. Live alerts keep using the last good version, and reports fail until it is fixed: {w.problem}</div>}
        <div className="text-dim">
          Business hours {w.businessHours}. Edit <span className="font-mono">watchlist.json</span> on the server to change rules; changes apply within a
          minute and are recorded in the audit log.
        </div>
      </div>

      {tab === "rules" && (
        <>
          <div className="shrink-0 flex flex-wrap items-center gap-2 px-3 py-2 border-b border-edge">
            <input className="input w-64" placeholder="Rule, event ID, text or NIST control" value={f.text} data-shortcut="filter"
              onChange={(e) => setF({ ...f, text: e.target.value })} aria-label="Filter rules" />
            <select className="input w-32" value={f.platform} onChange={(e) => setF({ ...f, platform: e.target.value })} aria-label="Platform">
              <option value="">all platforms</option>{platforms.map((p) => <option key={p}>{p}</option>)}
            </select>
            <select className="input w-32" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })} aria-label="Severity">
              <option value="">all severities</option><option>high</option><option>medium</option><option>low</option>
            </select>
            <label className="flex items-center gap-1.5 text-[12px] text-dim">
              <input type="checkbox" checked={f.disabled} onChange={(e) => setF({ ...f, disabled: e.target.checked })} /> Show switched-off rules
            </label>
            <span className="flex-1" />
            <button className="btn" onClick={() => setTrial({ title: "Draft rule" })}>Try a draft rule…</button>
          </div>
          <div className="flex-1 overflow-auto">
            <table className="w-full text-[12px] border-collapse">
              <thead className="sticky top-0 bg-panel2 text-dim">
                <tr className="text-left">
                  <SortTh k="severity" sort={sort} toggle={toggle} className="w-[90px]">severity</SortTh>
                  <SortTh k="rule" sort={sort} toggle={toggle}>rule</SortTh>
                  <SortTh k="platform" sort={sort} toggle={toggle} className="w-[90px]">platform</SortTh>
                  <SortTh k="reported" sort={sort} toggle={toggle} className="w-[160px]">reported</SortTh>
                  <th className="px-3 py-1.5 font-normal w-[150px]">NIST</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map((r) => (
                  <RuleRow key={r.id} r={r} open={open === r.id} onToggle={() => setOpen(open === r.id ? null : r.id)} onTry={() => setTrial({ ruleId: r.id, title: r.title })} />
                ))}
              </tbody>
            </table>
            {rules.length === 0 && <div className="p-8 text-center text-dim text-[12px]">No rule matches.</div>}
          </div>
        </>
      )}

      {tab === "correlations" && (
        <div className="flex-1 overflow-auto p-3 space-y-2">
          {w.correlations.map((c) => (
            <div key={c.id} className={`card p-3 text-[12px] ${c.enabled ? "" : "opacity-60"}`}>
              <div className="flex items-center gap-2">
                <span className={`sev ${ALERT_SEV[c.severity] ?? ALERT_SEV.low!}`}>{c.severity}</span>
                <span className="font-semibold">{c.title}</span>
                {!c.enabled && <span className="text-dim">(switched off)</span>}
                <span className="flex-1" /><span className="font-mono text-dim">{c.id}</span>
              </div>
              <div className="mt-1 font-mono text-dim break-words">{c.pattern}</div>
              {c.note && <div className="mt-1">{c.note}</div>}
              <div className="mt-1 text-dim">NIST <Nist codes={c.nist} /></div>
            </div>
          ))}
        </div>
      )}

      {tab === "test" && <Tester w={w} />}
      {tab === "coverage" && <CoveragePanel />}
      {trial && <TrialDrawer ruleId={trial.ruleId} title={trial.title} onClose={() => setTrial(null)} />}
    </div>
  );
}

function RuleRow({ r, open, onToggle, onTry }: { r: Rule; open: boolean; onToggle: () => void; onTry: () => void }) {
  return (
    <>
      <tr className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${r.enabled ? "" : "opacity-50"}`} onClick={onToggle} aria-expanded={open} {...rowKeys(onToggle)}>
        <td className="px-3 py-1"><span className={`sev ${ALERT_SEV[r.severity] ?? ALERT_SEV.low!}`}>{r.severity}</span></td>
        <td className="px-3 py-1">{r.title}{!r.enabled && <span className="text-dim"> (switched off)</span>}</td>
        <td className="px-3 py-1 text-dim">{r.platform}</td>
        <td className="px-3 py-1 text-dim">{FLAG[r.flag] ?? r.flag}</td>
        <td className="px-3 py-1 font-mono text-dim truncate max-w-0">{r.nist.join(", ")}</td>
      </tr>
      {open && (
        <tr className="bg-panel2/50" tabIndex={-1}>
          <td />
          <td colSpan={4} className="px-3 py-2 text-[12px] space-y-1">
            <div><span className="text-dim">Matches </span><span className="font-mono break-words">{r.matches}</span></div>
            {r.threshold && <div><span className="text-dim">Threshold </span>{r.threshold}</div>}
            {r.note && <div><span className="text-dim">Note </span>{r.note}</div>}
            <div><span className="text-dim">NIST </span><Nist codes={r.nist} /></div>
            <div><span className="text-dim">Sources </span>{r.sources.join("; ")}</div>
            <div className="flex items-center gap-2 pt-1">
              <span className="font-mono text-dim">{r.id}</span>
              <span className="flex-1" />
              {r.flag !== "silence" && <button className="btn" onClick={(e) => { e.stopPropagation(); onTry(); }}>Try on stored messages</button>}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function Tester({ w }: { w: WL }) {
  const [msg, setMsg] = useState("");
  const [eventId, setEventId] = useState("");
  const [res, setRes] = useState<Tested | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function run() {
    setBusy(true);
    setErr(null);
    try {
      const d = await gql<{ testWatchlist: Tested }>(`query($m:String!,$e:Int){ testWatchlist(message:$m, eventId:$e){
        parsed { hostname severity appName eventId message } hits { ruleId title severity flag user sourceIp note nist } } }`,
        { m: msg, e: eventId.trim() && /^\d+$/.test(eventId.trim()) ? Number(eventId) : null });
      setRes(d.testWatchlist);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Test failed");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="flex-1 overflow-auto p-3 text-[12px] space-y-3 max-w-5xl">
      <div className="text-dim">
        Paste a whole syslog line (it is parsed the way the collector parses it) or the message text from Search or Live. For a Windows event
        pasted as text, give its event ID. Nothing is stored or sent.
      </div>
      <textarea className="input w-full h-32 py-1 font-mono" value={msg} onChange={(e) => setMsg(e.target.value)} aria-label="Message to test"
        placeholder="<86>Dec  9 07:12:01 rhel8 sshd[2231]: Failed password for invalid user admin from 203.0.113.9 port 51522 ssh2" />
      <div className="flex items-center gap-2">
        <input className="input w-28" placeholder="Event ID" value={eventId} onChange={(e) => setEventId(e.target.value)} aria-label="Event ID" />
        <button className="btn btn-primary" disabled={busy || !msg.trim()} onClick={() => void run()}>Test against the watchlist</button>
        <span className="text-dim">{w.rules.filter((r) => r.enabled).length} rules switched on</span>
      </div>
      {err && <div className="text-danger">{err}</div>}
      {res && (
        <div className="space-y-2">
          <div className="card p-2 grid grid-cols-[90px_1fr] gap-y-0.5">
            <span className="text-dim">Hostname</span><span className="font-mono">{res.parsed.hostname ?? "—"}</span>
            <span className="text-dim">Severity</span><span>{res.parsed.severity !== null ? SEVERITY_LABELS[res.parsed.severity] : "—"}</span>
            <span className="text-dim">Application</span><span className="font-mono">{res.parsed.appName ?? "—"}</span>
            <span className="text-dim">Event ID</span><span className="font-mono">{res.parsed.eventId ?? "—"}</span>
            <span className="text-dim">Message</span><span className="font-mono break-all">{res.parsed.message}</span>
          </div>
          {res.hits.length === 0 ? (
            <div className="card p-3 text-warn">No watchlist rule matches this message, so it would not appear in reports or raise an alert.</div>
          ) : res.hits.map((h, i) => (
            <div key={i} className="card p-2">
              <div className="flex items-center gap-2">
                <span className={`sev ${ALERT_SEV[h.severity] ?? ALERT_SEV.low!}`}>{h.severity}</span>
                <span className="font-semibold">{h.title}</span>
                <span className="flex-1" /><span className="font-mono text-dim">{h.ruleId}</span>
              </div>
              <div className="mt-1 text-dim">Account <span className="text-ink font-mono">{h.user ?? "—"}</span> · source address <span className="text-ink font-mono">{h.sourceIp ?? "—"}</span> · {FLAG[h.flag] ?? h.flag} · NIST {h.nist.join(", ")}</div>
              {h.note && <div className="mt-1">{h.note}</div>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function TrialDrawer({ ruleId, title, onClose }: { ruleId?: string; title: string; onClose: () => void }) {
  const [hours, setHours] = useState(24);
  const [pattern, setPattern] = useState("");
  const [ids, setIds] = useState("");
  const [res, setRes] = useState<Tried | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const panel = usePanelFocus();
  async function run() {
    setBusy(true);
    setErr(null);
    setRes(null);
    try {
      const eventIds = ids.split(/[\s,]+/).filter((x) => /^\d+$/.test(x)).map(Number);
      const d = await gql<{ tryRule: Tried }>(`query($r:String,$p:String,$e:[Int!],$h:Int!){ tryRule(ruleId:$r, pattern:$p, eventIds:$e, hours:$h){
        what hours scanned matched capped problem hits { id at host user sourceIp eventId excerpt } } }`,
        { r: ruleId ?? null, p: ruleId ? null : pattern || null, e: ruleId ? null : eventIds, h: hours });
      if (d.tryRule.problem) setErr(d.tryRule.problem); else setRes(d.tryRule);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Trial failed");
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => { if (ruleId) void run(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [ruleId, hours]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-20 flex justify-end bg-black/30" onClick={onClose}>
      <div className="w-[760px] max-w-full h-full bg-panel border-l border-edge overflow-auto" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" ref={panel} tabIndex={-1}>
        <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
          <span className="font-semibold truncate">{title}</span>
          <button className="tab" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="p-4 space-y-3 text-[12px]">
          {!ruleId && (
            <div className="space-y-2">
              <div className="text-dim">A draft: Windows event IDs, or a text pattern (a .NET regular expression, case-insensitive) for other senders,
                or both (the events whose text also matches). Nothing is saved.</div>
              <div className="flex gap-2">
                <input className="input w-40" placeholder="Event IDs, e.g. 4625" value={ids} onChange={(e) => setIds(e.target.value)} aria-label="Event IDs" />
                <input className="input flex-1 font-mono" placeholder={String.raw`sudo:.*COMMAND=/bin/su\b`} value={pattern} onChange={(e) => setPattern(e.target.value)} aria-label="Pattern" />
              </div>
            </div>
          )}
          <div className="flex items-center gap-2">
            <span className="text-dim">Stored messages from the last</span>
            <select className="input w-28" value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Hours">
              <option value={1}>hour</option><option value={6}>6 hours</option><option value={24}>24 hours</option><option value={48}>48 hours</option>
            </select>
            {!ruleId && <button className="btn btn-primary" disabled={busy} onClick={() => void run()}>Try it</button>}
            {busy && <span className="text-dim">Checking…</span>}
          </div>
          {err && <div className="text-danger">{err}</div>}
          {res && (
            <>
              <div className="card p-2">
                <b>{res.matched.toLocaleString()}</b> of {res.scanned.toLocaleString()} messages checked would match ({res.what}), in the last {res.hours} h.
                {res.capped && <span className="text-warn"> Only the newest 500,000 were checked.</span>}
                {res.matched > 0 && " Newest first:"}
              </div>
              <div className="border border-edge rounded font-mono text-[11px]">
                {res.hits.map((h) => (
                  <div key={`${h.id}-${h.at}`} className="px-2 py-1 border-b border-edge/50">
                    <div className="text-dim">{dt(h.at)} · {h.host} · account {h.user ? <Pivot kind="account" value={h.user} /> : "—"} · from {h.sourceIp ? <Pivot kind="ip" value={h.sourceIp} /> : "—"}{h.eventId ? ` · event ${h.eventId}` : ""}</div>
                    <div className="break-all">{h.excerpt}</div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
