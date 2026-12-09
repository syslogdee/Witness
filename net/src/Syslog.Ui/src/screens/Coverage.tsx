import { useEffect, useMemo, useState } from "react";
import { gql } from "../api/client";
import { StateSlot } from "../components/StateSlot";
import { SortTh, useSort } from "../components/Table";
import { Pivot, useUi } from "../state/Ui";

interface Row {
  category: string; name: string; origin: string; eventId: number | null; search: string | null; note: string | null;
  rules: string[]; switchedOffRules: string[]; seen: number; seenElsewhere: string | null; status: string;
}
interface Platform {
  key: string; title: string; messages: number; senders: number; logNamesReadable: boolean; auditSenders: number; auditMessages: number;
  rows: Row[]; unwatched: { label: string; seen: number; detail: string | null; eventId: number | null }[];
  noAuditRecords: { host: string; ip: string; messages: number }[];
}
interface Coverage { days: number; countedAt: string; platforms: Platform[]; problem: string | null; }

const STATUS: Record<string, [string, string, string]> = {
  watched_arriving: ["On the watchlist and arriving", "bg-ok", "Working: the hosts send it and a rule looks at it."],
  watched_not_arriving: ["On the watchlist, not arriving", "bg-warn", "A rule is ready, but no host sent this in the period. Either it did not happen, or the hosts do not record or forward it."],
  arriving_not_watched: ["Arriving, not on the watchlist", "bg-accent", "The hosts send it and it is stored and searchable, but no rule reports or alerts on it. For routine messages that is how it should be."],
  neither: ["Not arriving, not on the watchlist", "bg-edge", "Not forwarded and not watched."],
  watched_not_counted: ["On the watchlist, not counted here", "bg-edge", "A rule of your own that matches none of the kinds listed. Its hits are in the weekly packet."],
};
const PERIOD: Record<number, string> = { 1: "day", 7: "7 days", 30: "30 days" };

/** The events worth collecting from each kind of sender, set against this server: which are on the watchlist, and which actually arrive. */
export function CoveragePanel() {
  const ui = useUi();
  const [days, setDays] = useState(7);
  const [d, setD] = useState<Coverage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [platform, setPlatform] = useState("");
  const [status, setStatus] = useState("");
  const [category, setCategory] = useState("");
  const [allQuiet, setAllQuiet] = useState(false);
  useEffect(() => {
    let live = true;
    setD(null);
    setError(null);
    gql<{ eventCoverage: Coverage }>(`query($d:Int!){ eventCoverage(days:$d){ days countedAt problem
      platforms { key title messages senders logNamesReadable auditSenders auditMessages
        rows { category name origin eventId search note rules switchedOffRules seen seenElsewhere status }
        unwatched { label seen detail eventId } noAuditRecords { host ip messages } } } }`, { d: days })
      .then((r) => { if (live) setD(r.eventCoverage); }).catch((e: unknown) => { if (live) setError(e instanceof Error ? e.message : "Could not load the comparison"); });
    return () => { live = false; };
  }, [days]);
  // Open on the first kind of sender that is actually sending.
  const p = useMemo(() => d?.platforms.find((x) => x.key === platform) ?? d?.platforms.find((x) => x.messages > 0) ?? d?.platforms[0] ?? null, [d, platform]);
  const shown = useMemo(() => (p?.rows ?? []).filter((r) => (!status || r.status === status) && (!category || r.category === category)), [p, status, category]);
  const { sorted, sort, toggle } = useSort(shown, (r: Row, k: "category" | "name" | "origin" | "seen" | "status") =>
    k === "category" ? r.category : k === "name" ? r.name : k === "origin" ? (r.eventId ?? r.origin) : k === "seen" ? r.seen : r.status);
  if (!d) return <StateSlot loading={!error} error={error} />;
  if (!p) return <div className="p-6 text-danger">{d.problem ?? "Nothing to show."}</div>;
  const count = (s: string) => p.rows.filter((r) => r.status === s).length;
  const categories = [...new Set(p.rows.map((r) => r.category))].sort();
  const windows = p.key === "windows";
  const period = PERIOD[days] ?? `${days} days`;
  const pick = (key: string) => { setPlatform(key); setStatus(""); setCategory(""); };
  return (
    <div className="flex-1 overflow-auto p-3 text-[12px] space-y-3">
      <details className="text-dim max-w-5xl">
        <summary className="cursor-pointer select-none hover:text-ink">What should arrive from each kind of sender, and whether a rule looks at it.</summary>
        <div className="mt-1">
          The lists come from published hardening guidance (the Windows and RHEL security baselines and the Cisco message guide). They cover things you
          may not run, so some entries not arriving is normal. "Arriving, not on the watchlist" is stored and searchable but never reported; for routine
          messages that is how it should be.
        </div>
      </details>
      {d.problem && <div className="text-danger">{d.problem}</div>}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex" role="tablist" aria-label="Kind of sender">
          {d.platforms.map((x) => (
            <button key={x.key} role="tab" aria-selected={x.key === p.key} className={`btn h-9 rounded-none first:rounded-l last:rounded-r ${x.key === p.key ? "border-accent text-accent" : ""}`} onClick={() => pick(x.key)}>
              {x.title} <span className="text-dim">{x.messages > 0 ? x.messages.toLocaleString() : "nothing arriving"}</span>
            </button>
          ))}
        </div>
        <span className="flex-1" />
        <span className="text-dim">
          {p.messages.toLocaleString()} {windows ? "Windows events" : "messages"} from {p.senders} {p.senders === 1 ? "sender" : "senders"} in the last
        </span>
        <select className="input w-24" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Period">
          <option value={1}>day</option><option value={7}>7 days</option><option value={30}>30 days</option>
        </select>
      </div>

      {p.messages === 0 ? (
        <div className="card p-3 border-warn/60">
          <b>Nothing from {p.title === "Windows" ? "Windows hosts" : p.title.toLowerCase()} reached this server in the last {period}.</b>{" "}
          {windows
            ? "If the Windows forwarder is not sending to this server yet, that is expected. The list below then shows what the watchlist is ready for; come back once forwarding is set up to see what actually arrives."
            : "If these senders are not pointed at this server yet, that is expected. The list below shows what the watchlist is ready for."}
        </div>
      ) : windows && !p.logNamesReadable ? (
        <div className="card p-3 border-danger/60">
          <b>Witness cannot read the Windows log name in the messages your forwarder sends.</b> It reads it from the tab-separated "MSWinEventLog" layout
          and from JSON events. Rules still match on the event number, so nothing is missed, but numbers used by two logs (2004 is a firewall change in one
          log and a Defender message in another) cannot be told apart, and the "arrived" column below goes by number alone.
        </div>
      ) : p.key === "rhel" && p.auditMessages === 0 ? (
        <div className="card p-3 border-danger/60">
          <b>No audit records are reaching this server from any Linux sender.</b> Every entry below marked "audit" depends on them: account and
          permission changes, privileged commands, kernel modules, SELinux. sshd, sudo and PAM lines arrive through ordinary syslog either way.
          On each RHEL host, check that the audit syslog plugin is installed and switched on
          (<span className="font-mono">active = yes</span> in <span className="font-mono">/etc/audit/plugins.d/syslog.conf</span>).
        </div>
      ) : p.key === "rhel" && p.noAuditRecords.length > 0 ? (
        <div className="card p-3 border-warn/60">
          <b>Audit records reach this server from {p.auditSenders} of {p.senders} Linux senders.</b> None arrived from the other {(p.senders - p.auditSenders).toLocaleString()}{p.senders - p.auditSenders > p.noAuditRecords.length ? ` (the busiest ${p.noAuditRecords.length} are below)` : ""},
          so the rules that read audit records see nothing from {p.senders - p.auditSenders === 1 ? "it" : "them"}. A sender that is not a RHEL host (an appliance, a hypervisor) can be ignored.
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5">
            {(allQuiet ? p.noAuditRecords : p.noAuditRecords.slice(0, 8)).map((s) => (
              <span key={s.ip}><Pivot kind="ip" value={s.ip}>{s.host}</Pivot>{s.host !== s.ip && <span className="text-dim font-mono"> {s.ip}</span>}<span className="text-dim"> · {s.messages.toLocaleString()}</span></span>
            ))}
            {!allQuiet && p.noAuditRecords.length > 8 && (
              <button type="button" className="underline decoration-dotted hover:text-accent" onClick={() => setAllQuiet(true)}>and {p.noAuditRecords.length - 8} more</button>
            )}
          </div>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        {Object.entries(STATUS).filter(([k]) => k !== "watched_not_counted" || count(k) > 0).map(([k, [label, dot, help]]) => (
          <button key={k} title={help} className={`btn h-9 ${status === k ? "border-accent" : ""}`} onClick={() => setStatus(status === k ? "" : k)}>
            <span className={`w-2 h-2 rounded-full ${dot}`} />{label} <b>{count(k)}</b>
          </button>
        ))}
        <select className="input w-64" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
          <option value="">all categories</option>{categories.map((c) => <option key={c}>{c}</option>)}
        </select>
      </div>
      <div className="card overflow-hidden">
        <table className="w-full border-collapse">
          <thead className="bg-panel2 text-dim">
            <tr className="text-left">
              <SortTh k="status" sort={sort} toggle={toggle} className="w-[40px]">&nbsp;</SortTh>
              <SortTh k="category" sort={sort} toggle={toggle} className="w-[190px]">category</SortTh>
              <SortTh k="name" sort={sort} toggle={toggle}>event</SortTh>
              <SortTh k="origin" sort={sort} toggle={toggle} className="w-[280px]">{windows ? "ID and Windows log" : "recognised by"}</SortTh>
              <SortTh k="seen" sort={sort} toggle={toggle} desc className="w-[100px] text-right">arrived</SortTh>
              <th className="px-3 py-1.5 font-normal w-[300px]">watchlist rule</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r, i) => (
              <tr key={`${r.name}-${r.origin}-${r.eventId}-${i}`} className="border-t border-edge/60 align-top">
                <td className="px-3 py-1.5"><span className={`inline-block w-2 h-2 rounded-full ${STATUS[r.status]?.[1] ?? "bg-edge"}`} title={STATUS[r.status]?.[0]} /></td>
                <td className="px-3 py-1 text-dim">{r.category}</td>
                <td className="px-3 py-1">{r.name}{r.note && <div className="text-dim">{r.note}</div>}</td>
                <td className="px-3 py-1 font-mono text-dim truncate max-w-0" title={r.origin}>
                  {r.eventId !== null && <><Pivot kind="event" value={String(r.eventId)} className="text-ink" />{" "}</>}{r.origin}
                </td>
                <td className="px-3 py-1 text-right font-mono">
                  {r.status === "watched_not_counted" ? <span className="text-dim font-sans">not counted</span>
                    : r.seen > 0 ? (r.search ? <button type="button" className="underline decoration-dotted decoration-edge underline-offset-2 hover:text-accent" title="Search for these messages" onClick={() => ui.search({ text: r.search!, range: days <= 1 ? "24h" : "7d" })}>{r.seen.toLocaleString()}</button> : r.seen.toLocaleString())
                    : r.seenElsewhere ? <span className="text-dim font-sans" title={`This number arrives, but from the ${r.seenElsewhere} log: a different event.`}>other log</span> : "—"}
                </td>
                <td className="px-3 py-1">{r.rules.join("; ")}{r.switchedOffRules.length > 0 && <span className="text-dim">{r.rules.length ? "; " : ""}{r.switchedOffRules.join("; ")} (switched off)</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {sorted.length === 0 && <div className="p-6 text-center text-dim">Nothing in this group.</div>}
      </div>
      {p.unwatched.length > 0 && (
        <div className="card p-3 max-w-5xl">
          <div className="font-semibold mb-1">Also arriving, and on neither list</div>
          <div className="text-dim mb-2">
            {windows ? "Event IDs your hosts send that no rule looks at and the list above does not mention" : "Programs, audit records and device messages that no rule looks at and the list above does not mention"},
            most frequent first. Stored and searchable; worth a glance for anything you expected to be reported.
          </div>
          <div className="grid grid-cols-[minmax(120px,240px)_90px_1fr] gap-x-3 gap-y-0.5 font-mono">
            {p.unwatched.map((u) => (
              <div key={u.label} className="contents">
                {u.eventId !== null ? <Pivot kind="event" value={String(u.eventId)} /> : <span className="truncate" title={u.label}>{u.label}</span>}
                <span className="text-right">{u.seen.toLocaleString()}</span>
                <span className="text-dim truncate" title={u.detail ?? ""}>{u.detail ?? ""}</span>
              </div>
            ))}
          </div>
        </div>
      )}
      <div className="text-dim">Counted at {new Date(d.countedAt).toLocaleTimeString()}. The count is kept for ten minutes; on a busy server the first one can take a minute.</div>
    </div>
  );
}
