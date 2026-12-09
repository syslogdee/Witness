import { createContext, useCallback, useContext, useEffect, useRef, useState, type MouseEvent, type ReactNode } from "react";
import type { Screen } from "../App";
import type { Filters } from "../screens/Search";

// Things every page can use: short confirmations at the bottom of the screen (with Undo where it
// applies), the small "what do you want to do with this value" menu, and jumps to other pages.

export type PivotKind = "ip" | "account" | "host" | "event";
interface PivotTarget { kind: PivotKind; value: string; x: number; y: number; }
interface Toast { id: number; text: string; undo?: () => void | Promise<void>; }

export interface Nav {
  go: (s: Screen) => void;
  search: (filters: Partial<Filters>) => void;
  openSender: (address: string) => void;
}
interface Ui extends Nav {
  toast: (text: string, undo?: () => void | Promise<void>) => void;
  pivot: (e: MouseEvent, kind: PivotKind, value: string) => void;
}
const noop = () => {};
const Ctx = createContext<Ui>({ go: noop, search: noop, openSender: noop, toast: noop, pivot: noop });
export const useUi = () => useContext(Ctx);

export function UiProvider({ nav, isSender, children }: { nav: Nav; isSender: (address: string) => boolean; children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [target, setTarget] = useState<PivotTarget | null>(null);
  const [copied, setCopied] = useState(false);
  const next = useRef(1);
  const menu = useRef<HTMLDivElement>(null);

  const toast = useCallback((text: string, undo?: () => void | Promise<void>) => {
    const id = next.current++;
    setToasts((t) => [...t.slice(-2), { id, text, undo }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), undo ? 9000 : 4000);
  }, []);
  const pivot = useCallback((e: MouseEvent, kind: PivotKind, value: string) => {
    e.stopPropagation();
    e.preventDefault();
    setCopied(false);
    setTarget({ kind, value, x: Math.min(e.clientX, window.innerWidth - 260), y: Math.min(e.clientY + 8, window.innerHeight - 190) });
  }, []);

  useEffect(() => {
    if (!target) return;
    const away = (e: globalThis.MouseEvent) => { if (!menu.current?.contains(e.target as Node)) setTarget(null); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); setTarget(null); } };
    window.addEventListener("mousedown", away);
    window.addEventListener("keydown", esc, true);
    menu.current?.querySelector<HTMLElement>("button")?.focus();
    return () => { window.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc, true); };
  }, [target]);

  const pick = (fn: () => void) => () => { setTarget(null); fn(); };
  const items: [string, () => void][] = !target ? [] : target.kind === "ip" ? [
    ["Search messages sent from this address", pick(() => nav.search({ ip: target.value }))],
    ["Search messages that mention it", pick(() => nav.search({ text: target.value }))],
    ...(isSender(target.value) ? [["Open this sender's page", pick(() => nav.openSender(target.value))] as [string, () => void]] : []),
  ] : target.kind === "account" ? [
    ["Search messages that mention this account", pick(() => nav.search({ text: target.value }))],
    ["The same, over the last 7 days", pick(() => nav.search({ text: target.value, range: "7d" }))],
  ] : target.kind === "host" ? [
    ["Search messages from this host", pick(() => nav.search({ host: target.value }))],
    ["Search messages that mention it", pick(() => nav.search({ text: target.value }))],
  ] : [
    ["Search for this event ID", pick(() => nav.search({ eventId: target.value }))],
    ["The same, over the last 7 days", pick(() => nav.search({ eventId: target.value, range: "7d" }))],
  ];

  return (
    <Ctx.Provider value={{ ...nav, toast, pivot }}>
      {children}
      {target && (
        <div ref={menu} role="menu" className="fixed z-40 card shadow-xl py-1 w-[250px] text-[12px]" style={{ left: target.x, top: target.y }}>
          <div className="px-3 py-1 font-mono text-dim truncate border-b border-edge mb-1">{target.value}</div>
          {items.map(([label, run]) => (
            <button key={label} role="menuitem" className="w-full text-left px-3 py-1.5 hover:bg-panel2" onClick={run}>{label}</button>
          ))}
          <button role="menuitem" className="w-full text-left px-3 py-1.5 hover:bg-panel2"
            onClick={() => void navigator.clipboard?.writeText(target.value).then(() => { setCopied(true); setTimeout(() => setTarget(null), 600); }).catch(() => setTarget(null))}>
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      )}
      <div className="fixed z-40 bottom-10 left-1/2 -translate-x-1/2 space-y-2" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="card shadow-xl px-4 py-2 text-[12px] flex items-center gap-3 bg-panel2">
            <span>{t.text}</span>
            {t.undo && (
              <button className="btn h-7" onClick={() => { setToasts((x) => x.filter((y) => y.id !== t.id)); void t.undo!(); }}>Undo</button>
            )}
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

/** A value you can click to search for it, open its page or copy it. */
export function Pivot({ kind, value, children, className = "" }: { kind: PivotKind; value: string | null | undefined; children?: ReactNode; className?: string }) {
  const { pivot } = useUi();
  if (!value) return <>{children ?? ""}</>;
  return (
    <button type="button" className={`text-left underline decoration-dotted decoration-edge underline-offset-2 hover:decoration-accent hover:text-accent ${className}`}
      onClick={(e) => pivot(e, kind, value)} title="Search, open or copy">
      {children ?? value}
    </button>
  );
}
