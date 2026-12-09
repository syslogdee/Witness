import { useEffect, useMemo, useRef, useState } from "react";
import type { Screen } from "../App";
import type { Filters } from "../screens/Search";
import { useConsole } from "../state/Console";
import { useUi } from "../state/Ui";

const PAGES: [Screen, string][] = [["overview", "Overview"], ["live", "Live"], ["search", "Search"], ["alerts", "Alerts"], ["reports", "Reports"],
  ["senders", "Senders"], ["watchlist", "Audit rules (watchlist)"], ["rules", "Routing"], ["system", "System log"], ["users", "Users"], ["settings", "Settings"], ["wall", "Wall display"]];
interface Item { kind: string; label: string; hint?: string; run: () => void; }

/** The jump box (Ctrl+K): type a page, a sender, a saved search, or anything to search the messages for. */
export function Palette() {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const ui = useUi();
  const { saved, senders } = useConsole();
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setOpen((o) => !o); setQ(""); setAt(0); }
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  useEffect(() => { if (open) input.current?.focus(); }, [open]);

  const items = useMemo(() => {
    const t = q.trim(), low = t.toLowerCase();
    const out: Item[] = [];
    const has = (s: string) => s.toLowerCase().includes(low);
    for (const [id, label] of PAGES) if (!low || has(label)) out.push({ kind: "Page", label, run: () => ui.go(id) });
    for (const s of saved) {
      if (!low || has(s.name)) out.push({ kind: "Saved search", label: s.name, run: () => { try { ui.search(JSON.parse(s.filters) as Partial<Filters>); } catch { /* unreadable */ } } });
    }
    if (low) {
      for (const s of senders.filter((x) => has(x.name) || x.address.includes(low)).slice(0, 8)) {
        out.push({ kind: "Sender", label: s.name, hint: s.address, run: () => ui.openSender(s.address) });
      }
      if (/^[0-9a-f:.]+$/i.test(t) && (t.includes(".") || t.includes(":")) && t.length >= 7) {
        out.push({ kind: "Search", label: `Messages sent from ${t}`, run: () => ui.search({ ip: t }) });
      }
      if (/^\d{1,5}$/.test(t)) out.push({ kind: "Search", label: `Event ID ${t}, last 24 hours`, run: () => ui.search({ eventId: t }) });
      out.push({ kind: "Search", label: `Messages containing "${t}", last 24 hours`, run: () => ui.search({ text: t }) });
      out.push({ kind: "Search", label: `Messages containing "${t}", last 7 days`, run: () => ui.search({ text: t, range: "7d" }) });
    }
    return out.slice(0, 40);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, saved, senders]);
  useEffect(() => setAt(0), [q]);
  useEffect(() => { list.current?.querySelector(`[data-i="${at}"]`)?.scrollIntoView({ block: "nearest" }); }, [at]);

  if (!open) return null;
  const run = (i: Item | undefined) => { if (i) { setOpen(false); i.run(); } };
  return (
    <div className="fixed inset-0 z-50 flex justify-center items-start pt-[12vh] bg-black/40" onClick={() => setOpen(false)}>
      <div className="card shadow-2xl w-[560px] max-w-[92vw] overflow-hidden" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Jump box">
        <input ref={input} className="w-full h-11 px-4 bg-transparent outline-none border-b border-edge text-[14px]" value={q}
          placeholder="Go to a page or sender, or type what to search for" aria-label="Jump to"
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setAt((a) => Math.min(items.length - 1, a + 1)); }
            if (e.key === "ArrowUp") { e.preventDefault(); setAt((a) => Math.max(0, a - 1)); }
            if (e.key === "Enter") { e.preventDefault(); run(items[at]); }
            if (e.key === "Escape") { e.stopPropagation(); setOpen(false); }
          }} />
        <div ref={list} className="max-h-[50vh] overflow-auto py-1 text-[12px]">
          {items.map((i, n) => (
            <button key={`${i.kind}-${i.label}-${i.hint ?? ""}`} data-i={n} className={`w-full text-left px-4 py-1.5 flex items-center gap-3 ${n === at ? "bg-panel2" : ""}`}
              onMouseEnter={() => setAt(n)} onClick={() => run(i)}>
              <span className="w-24 shrink-0 text-dim text-[11px] uppercase tracking-wide">{i.kind}</span>
              <span className="truncate">{i.label}</span>
              {i.hint && <span className="font-mono text-dim ml-auto">{i.hint}</span>}
            </button>
          ))}
          {items.length === 0 && <div className="px-4 py-3 text-dim">Nothing matches.</div>}
        </div>
        <div className="px-4 py-1.5 border-t border-edge text-[11px] text-dim flex gap-4"><span>↑ ↓ to choose</span><span>Enter to open</span><span>Esc to close</span></div>
      </div>
    </div>
  );
}
