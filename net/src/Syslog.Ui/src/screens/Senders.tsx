import { useEffect, useMemo, useRef, useState } from "react";
import { gql } from "../api/client";
import { ago, SENDER_FIELDS, senderNote, SEVERITY_LABELS, type SenderDetail, type SenderSummary } from "../api/types";
import { canAct } from "../api/client";
import { useAliases } from "../state/Aliases";
import { useConsole } from "../state/Console";
import { useUi } from "../state/Ui";
import { Bars } from "../components/Bars";
import { StateSlot } from "../components/StateSlot";
import { Term } from "../components/Tip";
import { rowKeys, SortTh, usePanelFocus, useSort } from "../components/Table";
import { dt, loadFilters, saveFilters, tm } from "../state/prefs";

const RANGES = [1, 7, 14, 30];
const DOT: Record<string, string> = { ok: "bg-ok", overdue: "bg-warn", stopped: "bg-edge" };

export function Senders({ onSearch, openAddress }: { onSearch: (sourceIp: string) => void; openAddress?: string | null }) {
  const { senderInfo } = useConsole();
  const [group, setGroup] = useState("");
  const groups = [...new Set(Object.values(senderInfo).map((i) => i.group).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const saved = loadFilters("senders", { days: 7, text: "", overdueOnly: false });
  const [days, setDays] = useState(saved.days);
  const [text, setText] = useState(saved.text);
  const [overdueOnly, setOverdueOnly] = useState(!!saved.overdueOnly);
  const [rows, setRows] = useState<SenderSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sel, setSel] = useState<SenderSummary | null>(null);
  const opened = useRef(false);

  useEffect(() => saveFilters("senders", { days, text, overdueOnly }), [days, text, overdueOnly]);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const d = await gql<{ senders: SenderSummary[] }>(
        `query($d:Int!){ senders(days:$d){ ${SENDER_FIELDS} } }`, { d: days });
      setRows(d.senders);
      if (openAddress && !opened.current) {
        opened.current = true;      // arriving from "open this sender's page"
        setSel(d.senders.find((x) => x.address === openAddress) ?? null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load senders");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [days]);

  const shown = useMemo(() => {
    const t = text.trim().toLowerCase();
    return rows.filter((r) => (!overdueOnly || r.status === "overdue") && (!group || senderInfo[r.address]?.group === group) &&
      (!t || r.address.includes(t) || r.name.toLowerCase().includes(t) || r.hostnames.some((h) => h.toLowerCase().includes(t)) ||
        `${senderInfo[r.address]?.owner ?? ""} ${senderInfo[r.address]?.location ?? ""} ${senderInfo[r.address]?.note ?? ""} ${senderInfo[r.address]?.group ?? ""}`.toLowerCase().includes(t)));
  }, [rows, text, overdueOnly, group, senderInfo]);
  const { sorted, sort, toggle } = useSort(shown, (r: SenderSummary, k: "name" | "group" | "address" | "last" | "hour" | "day" | "total") =>
    k === "name" ? r.name : k === "group" ? senderInfo[r.address]?.group : k === "address" ? r.address : k === "last" ? r.lastSeen : k === "hour" ? r.lastHour : k === "day" ? r.last24h : r.total);
  const overdue = rows.filter((r) => r.status === "overdue").length;
  const stopped = rows.filter((r) => r.status === "stopped").length;

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex flex-wrap items-center gap-2 px-3 py-2 border-b border-edge">
        <div className="tabs">
          {RANGES.map((d) => (
            <button key={d} className={`tab ${days === d ? "tab-active" : ""}`} onClick={() => setDays(d)}>{d === 1 ? "24 hours" : `${d} days`}</button>
          ))}
        </div>
        {groups.length > 0 && (
          <select className="input w-40" value={group} onChange={(e) => setGroup(e.target.value)} aria-label="Group">
            <option value="">all groups</option>{groups.map((g) => <option key={g}>{g}</option>)}
          </select>
        )}
        <input className="input w-56" placeholder="Name, address, owner or note" value={text} onChange={(e) => setText(e.target.value)}
          aria-label="Filter senders" data-shortcut="filter" />
        <label className="flex items-center gap-1.5 text-[12px] text-dim">
          <input type="checkbox" checked={overdueOnly} onChange={(e) => setOverdueOnly(e.target.checked)} /> Overdue only
        </label>
        <span className="flex-1" />
        <span className="text-[12px] text-dim">
          {rows.length} senders{overdue ? <>, {overdue} <Term k="overdue" /></> : null}{stopped ? <>, {stopped} <Term k="stopped" /></> : null}</span>
        <button className="btn" onClick={() => void load()}>Refresh</button>
      </div>

      <StateSlot loading={loading && rows.length === 0} error={error} empty={!loading && shown.length === 0} onRetry={() => void load()}>
        {!loading && shown.length === 0 ? (rows.length ? "No sender matches." : "Nothing received in this period.") : null}
        <div className="h-full overflow-auto">
          <table className="w-full text-[12px] border-collapse">
            <thead className="sticky top-0 bg-panel2 text-dim">
              <tr className="text-left">
                <SortTh k="name" sort={sort} toggle={toggle}>sender</SortTh>
                <SortTh k="group" sort={sort} toggle={toggle}>group</SortTh>
                <SortTh k="address" sort={sort} toggle={toggle}>address</SortTh>
                <th className="px-3 py-1.5 font-normal hidden xl:table-cell">hostnames in the messages</th>
                <SortTh k="last" sort={sort} toggle={toggle} desc>last message</SortTh>
                <SortTh k="hour" sort={sort} toggle={toggle} desc className="text-right">last hour</SortTh>
                <SortTh k="day" sort={sort} toggle={toggle} desc className="text-right">24 h</SortTh>
                <SortTh k="total" sort={sort} toggle={toggle} desc className="text-right">{days === 1 ? "today" : `${days} days`}</SortTh>
                <th className="px-3 py-1.5 font-normal">per day</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((r) => (
                <tr key={r.address} className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${r.status === "stopped" ? "opacity-60" : ""}`} onClick={() => setSel(r)} title={senderNote(r)} {...rowKeys(() => setSel(r))}>
                  <td className="px-3 py-1">
                    <span className={`inline-block w-2 h-2 rounded-full mr-2 ${DOT[r.status]}`} />
                    {r.name}
                  </td>
                  <td className="px-3 py-1 text-dim">{senderInfo[r.address]?.group ?? ""}{senderInfo[r.address]?.note ? <span title={senderInfo[r.address]!.note}> ✎</span> : null}</td>
                  <td className="px-3 py-1 font-mono">{r.address}</td>
                  <td className="px-3 py-1 font-mono text-dim truncate max-w-[260px] hidden xl:table-cell">{r.hostnames.join(", ")}</td>
                  <td className={`px-3 py-1 whitespace-nowrap ${r.status === "overdue" ? "text-warn" : "text-dim"}`} title={dt(r.lastSeen)}>
                    {ago(r.lastSeen)}{r.status !== "ok" && <span> · {r.status}</span>}
                  </td>
                  <td className="px-3 py-1 text-right font-mono">{r.lastHour.toLocaleString()}</td>
                  <td className="px-3 py-1 text-right font-mono">{r.last24h.toLocaleString()}</td>
                  <td className="px-3 py-1 text-right font-mono">{r.total.toLocaleString()}</td>
                  <td className="px-3 py-1"><Bars values={r.daily} labels={r.days} width={Math.min(140, r.daily.length * 12)} height={18} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>
      {sel && <Detail s={sel} onClose={() => setSel(null)} onSearch={onSearch} onRenamed={() => { setSel(null); void load(); }} />}
    </div>
  );
}

function Detail({ s, onClose, onSearch, onRenamed }: { s: SenderSummary; onClose: () => void; onSearch: (ip: string) => void; onRenamed: () => void }) {
  const aliases = useAliases();
  const panel = usePanelFocus();
  const ui = useUi();
  const { senderInfo, reloadSenderInfo } = useConsole();
  const mine = senderInfo[s.address];
  const [info, setInfo] = useState({ group: mine?.group ?? "", owner: mine?.owner ?? "", location: mine?.location ?? "", note: mine?.note ?? "" });
  const infoChanged = info.group !== (mine?.group ?? "") || info.owner !== (mine?.owner ?? "") || info.location !== (mine?.location ?? "") || info.note !== (mine?.note ?? "");
  const groups = [...new Set(Object.values(senderInfo).map((i) => i.group).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  async function saveInfo() {
    try {
      await gql(`mutation($a:String!,$g:String,$o:String,$l:String,$n:String){ setSenderInfo(address:$a, group:$g, owner:$o, location:$l, note:$n) }`,
        { a: s.address, g: info.group, o: info.owner, l: info.location, n: info.note });
      reloadSenderInfo();
      ui.toast("Saved.");
    } catch (e) {
      setNameErr(e instanceof Error ? e.message : "Could not save");
    }
  }
  const [name, setName] = useState(s.alias ?? "");
  const [nameErr, setNameErr] = useState<string | null>(null);
  async function rename() {
    setNameErr(null);
    try {
      await gql(`mutation($a:String!,$n:String){ setHostAlias(address:$a, name:$n) }`, { a: s.address, n: name.trim() });
      aliases.reload();
      onRenamed();
    } catch (e) {
      setNameErr(e instanceof Error ? e.message : "Could not save the name");
    }
  }
  const [d, setD] = useState<SenderDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    gql<{ sender: SenderDetail }>(`query($a:String!){ sender(address:$a){ address name hourly hourlyFrom severities { label count } apps { label count } eventIds { label count } } }`, { a: s.address })
      .then((r) => setD(r.sender)).catch((e: unknown) => setErr(e instanceof Error ? e.message : "Failed to load"));
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") close.current(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [s.address]);
  const hourLabels = d ? d.hourly.map((_, i) => tm(new Date(new Date(d.hourlyFrom).getTime() + i * 3600000).toISOString()).slice(0, 5)) : [];
  return (
    <div className="fixed inset-0 z-20 flex justify-end bg-black/30" onClick={onClose}>
      <div className="w-[600px] max-w-full h-full bg-panel border-l border-edge overflow-auto" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" ref={panel} tabIndex={-1}>
        <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
          <span className="font-semibold">{s.name} <span className="font-mono text-dim font-normal">{s.address}</span></span>
          <button className="tab" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="p-4 space-y-4 text-[12px]">
          <div className="flex gap-2">
            <button className="btn btn-primary" onClick={() => onSearch(s.address)}>Search this sender's messages</button>
          </div>
          {canAct() && (
            <div>
              <div className="flex items-center gap-2">
                <span className="text-dim w-[112px] shrink-0">Name</span>
                <input className="input flex-1" value={name} onChange={(e) => setName(e.target.value)} placeholder={s.hostnames[0] ?? "a name for this address"} aria-label="Sender name" />
                <button className="btn" disabled={name.trim() === (s.alias ?? "")} onClick={() => void rename()}>{name.trim() || !s.alias ? "Save name" : "Remove name"}</button>
              </div>
              <div className="text-dim mt-1 ml-[120px]">Used from now on in the console, reports, alerts and the per-host log folder. Leave empty to use the hostname in its messages.</div>
              {nameErr && <div className="text-danger mt-1 ml-[120px]">{nameErr}</div>}
            </div>
          )}
          <div className="card p-3 space-y-2">
            <div className="font-semibold">About this sender</div>
            <div className="grid grid-cols-[112px_1fr] gap-2 items-center">
              <span className="text-dim">Group</span>
              <input className="input" list="sender-groups" disabled={!canAct()} value={info.group} onChange={(e) => setInfo({ ...info, group: e.target.value })} placeholder="Windows servers, network, Linux…" aria-label="Group" />
              <datalist id="sender-groups">{groups.map((g) => <option key={g} value={g} />)}</datalist>
              <span className="text-dim">Owner</span>
              <input className="input" disabled={!canAct()} value={info.owner} onChange={(e) => setInfo({ ...info, owner: e.target.value })} placeholder="Who to ask about it" aria-label="Owner" />
              <span className="text-dim">Location</span>
              <input className="input" disabled={!canAct()} value={info.location} onChange={(e) => setInfo({ ...info, location: e.target.value })} placeholder="Room, rack, site" aria-label="Location" />
              <span className="text-dim self-start pt-1.5">Note</span>
              <textarea className="input h-16 py-1" disabled={!canAct()} value={info.note} onChange={(e) => setInfo({ ...info, note: e.target.value })} placeholder="What it is, what is normal for it" aria-label="Note" />
            </div>
            {canAct() && <button className="btn" disabled={!infoChanged} onClick={() => void saveInfo()}>Save</button>}
          </div>
          <div className="grid grid-cols-[120px_1fr] gap-y-1">
            <span className="text-dim">Status</span><span className={s.status === "overdue" ? "text-warn" : ""}>{s.status === "ok" ? "sending" : s.status}: {senderNote(s)}</span>
            <span className="text-dim">Last message</span><span>{dt(s.lastSeen)} ({ago(s.lastSeen)})</span>
            <span className="text-dim">Hostnames</span><span className="font-mono break-all">{s.hostnames.join(", ") || "—"}</span>
            <span className="text-dim">Last hour / 24 h</span><span className="font-mono">{s.lastHour.toLocaleString()} / {s.last24h.toLocaleString()}</span>
          </div>
          {err && <div className="text-danger">{err}</div>}
          {d && (
            <>
              <div>
                <div className="text-dim mb-1">Messages per hour, last 48 hours</div>
                <Bars values={d.hourly} labels={hourLabels} width={560} height={70} />
                <div className="flex justify-between text-dim text-[11px]"><span>48 h ago ({hourLabels[0]})</span><span>24 h ago ({hourLabels[24]})</span><span>now</span></div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <Top title="Severity (24 h)" rows={d.severities.map((x) => ({ label: x.label === "" ? "none" : SEVERITY_LABELS[Number(x.label)] ?? x.label, count: x.count }))} />
                <Top title="Application (24 h)" rows={d.apps.map((x) => ({ label: x.label || "none", count: x.count }))} />
                <Top title="Event ID (24 h)" rows={d.eventIds.map((x) => ({ label: x.label || "none", count: x.count }))} />
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function Top({ title, rows }: { title: string; rows: { label: string; count: number }[] }) {
  return (
    <div className="card p-2">
      <div className="text-dim mb-1">{title}</div>
      {rows.length === 0 ? <div className="text-dim">nothing</div> : rows.map((r) => (
        <div key={r.label} className="flex justify-between gap-2 font-mono"><span className="truncate">{r.label}</span><span>{r.count.toLocaleString()}</span></div>
      ))}
    </div>
  );
}
