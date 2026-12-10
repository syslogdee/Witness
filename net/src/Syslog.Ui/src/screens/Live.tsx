import { useEffect, useMemo, useRef, useState } from "react";
import { subscribeMessages } from "../api/client";
import { rowTint, SEVERITY_LABELS, severityBadge, shownSeverity, type Message } from "../api/types";
import { MessageDetail } from "../components/MessageDetail";
import { StateSlot } from "../components/StateSlot";
import { rowKeys } from "../components/Table";
import { summarize } from "../lib/explain";
import { useAliases } from "../state/Aliases";
import { fetchRecent, useFeed } from "../state/Feed";
import { loadFilters, saveFilters, tm } from "../state/prefs";

export function Live({ onSearchSender }: { onSearchSender: (ip: string) => void }) {
  const { nameOf } = useAliases();
  const plain = loadFilters<{ plain?: boolean }>("search-columns", {}).plain !== false;     // the Columns choice on Search
  const { messages, setMessages, paused, setPaused } = useFeed();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const saved = loadFilters<{ host: string; minSev: number | "" }>("live", { host: "", minSev: "" });
  const [hostFilter, setHostFilter] = useState(saved.host);
  const [minSev, setMinSev] = useState<number | "">(saved.minSev);
  useEffect(() => saveFilters("live", { host: hostFilter, minSev }), [hostFilter, minSev]);
  const [selected, setSelected] = useState<Message | null>(null);
  const [unseen, setUnseen] = useState(0);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const rows = await fetchRecent(undefined, minSev === "" ? undefined : minSev);
      setMessages(rows);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load messages");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const off = subscribeMessages((m) => {
      if (pausedRef.current) {
        setUnseen((n) => n + 1);
        return;
      }
      setMessages((prev) => {
        if (prev.some((x) => x.id === m.id)) return prev;
        return [m, ...prev].slice(0, 2000);
      });
    });
    return off;
  }, [setMessages]);

  const visible = useMemo(() => {
    return messages.filter((m) => {
      if (hostFilter && !`${m.hostname ?? ""} ${nameOf(m.sourceIp, m.hostname)} ${m.sourceIp ?? ""}`.toLowerCase().includes(hostFilter.toLowerCase())) return false;
      const sv = shownSeverity(m).sev;
      if (minSev !== "" && sv !== null && sv > (minSev as number)) return false;
      return true;
    });
  }, [messages, hostFilter, minSev, nameOf]);

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
        <button className={`btn ${paused ? "btn-primary" : ""}`} onClick={() => { setPaused(!paused); setUnseen(0); }}>
          {paused ? "⏵ Resume" : "⏸ Pause"}
        </button>
        <button className="btn" onClick={() => { setMessages([]); setUnseen(0); }}>Clear</button>
        <input
          className="input w-56"
          placeholder="name, hostname or address…"
          data-shortcut="filter"
          aria-label="Host filter"
          value={hostFilter}
          onChange={(e) => setHostFilter(e.target.value)}
        />
        <select
          className="input w-36"
          value={minSev}
          onChange={(e) => setMinSev(e.target.value === "" ? "" : Number(e.target.value))}
        >
          <option value="">any severity</option>
          {SEVERITY_LABELS.map((l, i) => (
            <option key={i} value={i}>≤ {l}</option>
          ))}
        </select>
        <button className="btn" onClick={() => void load()}>Refresh</button>
        <span className="flex-1" />
        <span className="text-[12px] text-dim">
          <span className={`inline-block w-2 h-2 rounded-full mr-1 ${paused ? "bg-warn" : "bg-ok"}`} />
          {paused ? `paused — ${unseen} new` : "live"} · {visible.length} shown
        </span>
      </div>

      <StateSlot loading={loading && messages.length === 0} error={error} empty={!loading && messages.length === 0} onRetry={() => void load()}>
        {(!loading || messages.length > 0) && messages.length === 0 ? "No messages match. Widen the filters." : null}
        <div className="h-full overflow-auto">
          <table className="w-full text-[12px] font-mono border-collapse">
            <thead className="sticky top-0 bg-panel2 text-dim">
              <tr className="text-left">
                <th className="px-3 py-1.5 font-normal w-[92px]">time</th>
                <th className="px-3 py-1.5 font-normal w-[150px]">host</th>
                <th className="px-3 py-1.5 font-normal w-[110px]">severity</th>
                <th className="px-3 py-1.5 font-normal w-[120px]">app</th>
                <th className="px-3 py-1.5 font-normal">message</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((m) => (
                <tr
                  key={m.id}
                  className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${rowTint(shownSeverity(m).sev)}`}
                  onClick={() => setSelected(m)}
                  {...rowKeys(() => setSelected(m))}
                >
                  <td className="px-3 py-1 whitespace-nowrap text-dim">{fmtTime(m.receivedAt)}</td>
                  <td className="px-3 py-1 whitespace-nowrap">{nameOf(m.sourceIp, m.hostname)}</td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {m.severity !== null && (
                      <span className={`sev ${severityBadge(m).cls}`} title={severityBadge(m).title}>
                        {severityBadge(m).label}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap text-dim">{m.appName ?? "—"}</td>
                  <td className="px-3 py-1 truncate max-w-0">{(plain ? summarize(m.message, m.eventId) : null) ?? firstLine(m.message)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {selected && <MessageDetail m={selected} onClose={() => setSelected(null)} onSearchSender={onSearchSender} />}
    </div>
  );
}

function firstLine(s: string): string {
  const i = s.indexOf("\n");
  return i === -1 ? s : s.slice(0, i);
}
const fmtTime = tm;
