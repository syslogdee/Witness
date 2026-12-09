import { useEffect, useMemo, useRef, useState } from "react";
import { subscribeMessages } from "../api/client";
import { rowTint, SEVERITY_CLASS, SEVERITY_LABELS, type Message } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { fetchRecent, useFeed } from "../state/Feed";
import { dt, loadFilters, saveFilters, tm } from "../state/prefs";

export function Live() {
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
      const rows = await fetchRecent(hostFilter || undefined, minSev === "" ? undefined : minSev);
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
      if (hostFilter && !(m.hostname ?? "").toLowerCase().includes(hostFilter.toLowerCase())) return false;
      if (minSev !== "" && m.severity !== null && m.severity > (minSev as number)) return false;
      return true;
    });
  }, [messages, hostFilter, minSev]);

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
        <button className={`btn ${paused ? "btn-primary" : ""}`} onClick={() => { setPaused(!paused); setUnseen(0); }}>
          {paused ? "⏵ Resume" : "⏸ Pause"}
        </button>
        <button className="btn" onClick={() => { setMessages([]); setUnseen(0); }}>Clear</button>
        <input
          className="input w-40"
          placeholder="host…"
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
                  className={`border-t border-edge/60 hover:bg-panel2 cursor-pointer ${rowTint(m.severity)}`}
                  onClick={() => setSelected(m)}
                >
                  <td className="px-3 py-1 whitespace-nowrap text-dim">{fmtTime(m.receivedAt)}</td>
                  <td className="px-3 py-1 whitespace-nowrap">{m.hostname ?? "—"}</td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {m.severity !== null && (
                      <span className={`sev ${SEVERITY_CLASS[m.severity] ?? SEVERITY_CLASS[7]!}`}>
                        {SEVERITY_LABELS[m.severity] ?? m.severity}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap text-dim">{m.appName ?? "—"}</td>
                  <td className="px-3 py-1 truncate max-w-0">{firstLine(m.message)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {selected && <DetailDrawer m={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function DetailDrawer({ m, onClose }: { m: Message; onClose: () => void }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-20 flex justify-end" onClick={onClose}>
      <div className="w-[480px] h-full bg-panel border-l border-edge overflow-auto" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
          <span className="font-semibold">Message</span>
          <button className="tab" onClick={onClose}>✕</button>
        </div>
        <div className="p-4 space-y-3 text-[12px]">
          <Field label="Received" value={dt(m.receivedAt)} />
          <Field label="Host" value={m.hostname ?? "—"} />
          <Field label="Source IP" value={m.sourceIp ?? "—"} />
          <Field label="Facility" value={m.facility !== null ? String(m.facility) : "—"} />
          <Field label="Severity" value={m.severity !== null ? SEVERITY_LABELS[m.severity] ?? String(m.severity) : "—"} />
          <Field label="App" value={m.appName ?? "—"} />
          <Field label="Event ID" value={m.eventId !== null ? String(m.eventId) : "—"} />
          <div>
            <div className="text-dim mb-1">Message</div>
            <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2">{m.message}</pre>
          </div>
        </div>
      </div>
    </div>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex gap-3">
      <div className="w-24 text-dim shrink-0">{label}</div>
      <div className="break-all">{value}</div>
    </div>
  );
}

function firstLine(s: string): string {
  const i = s.indexOf("\n");
  return i === -1 ? s : s.slice(0, i);
}
const fmtTime = tm;
