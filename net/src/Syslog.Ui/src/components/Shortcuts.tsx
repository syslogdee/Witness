import { useEffect, useRef, useState } from "react";
import type { Screen } from "../App";

export const SHORTCUTS: [string, string][] = [
  ["g o", "Overview"], ["g l", "Live"], ["g s", "Search"], ["g a", "Alerts"], ["g r", "Reports"],
  ["g n", "Senders"], ["g w", "Audit rules"], ["Ctrl K", "Jump box: pages, senders, searches"], ["/", "Filter or search box on this page"], ["Esc", "Close a panel"], ["?", "This list"],
];
const GO: Record<string, Screen> = { o: "overview", l: "live", s: "search", a: "alerts", r: "reports", n: "senders", w: "watchlist" };

/** Keyboard shortcuts (ignored while typing in a box). */
export function Shortcuts({ onNavigate }: { onNavigate: (s: Screen) => void }) {
  const [help, setHelp] = useState(false);
  const pending = useRef(false);
  const nav = useRef(onNavigate);
  nav.current = onNavigate;
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const k = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (e.ctrlKey || e.metaKey || e.altKey || (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName)))) return;
      if (e.key === "Escape") { setHelp(false); return; }
      if (pending.current) {
        pending.current = false;
        const s = GO[e.key.toLowerCase()];
        if (s) { e.preventDefault(); nav.current(s); }
        return;
      }
      if (e.key === "g") { pending.current = true; clearTimeout(timer); timer = setTimeout(() => (pending.current = false), 1200); return; }
      if (e.key === "?") { e.preventDefault(); setHelp((h) => !h); return; }
      if (e.key === "/") {
        const box = document.querySelector<HTMLInputElement>("[data-shortcut=filter], input[aria-label=Text]");
        if (box) { e.preventDefault(); box.focus(); box.select(); }
      }
    };
    window.addEventListener("keydown", k);
    return () => { window.removeEventListener("keydown", k); clearTimeout(timer); };
  }, []);
  if (!help) return null;
  return (
    <div className="fixed inset-0 z-30 flex items-center justify-center bg-black/40" onClick={() => setHelp(false)}>
      <div className="card p-4 w-80 text-[12px] space-y-1" onClick={(e) => e.stopPropagation()}>
        <div className="font-semibold text-[13px] mb-2">Keyboard shortcuts</div>
        {SHORTCUTS.map(([k, v]) => (
          <div key={k} className="flex justify-between"><span className="text-dim">{v}</span><kbd className="font-mono px-1.5 rounded border border-edge bg-bg">{k}</kbd></div>
        ))}
      </div>
    </div>
  );
}
