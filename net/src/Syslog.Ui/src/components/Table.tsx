import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode, type RefObject } from "react";

// Shared table behaviour: click a column heading to sort, reach rows with Tab and the arrow keys
// and open them with Enter, and keep keyboard focus inside a side panel while it is open.

export interface Sort<K extends string> { key: K; dir: 1 | -1; }
type Value = string | number | null | undefined;

/** Sorts rows by the chosen column. `get` gives the value to compare for a column. */
export function useSort<T, K extends string>(rows: T[], get: (row: T, key: K) => Value, initial: Sort<K> | null = null) {
  const [sort, setSort] = useState<Sort<K> | null>(initial);
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const cmp = (a: Value, b: Value) => {
      if (a === null || a === undefined || a === "") return b === null || b === undefined || b === "" ? 0 : 1;      // blanks last
      if (b === null || b === undefined || b === "") return -1;
      if (typeof a === "number" && typeof b === "number") return (a - b) * sort.dir;
      return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" }) * sort.dir;
    };
    return [...rows].sort((x, y) => cmp(get(x, sort.key), get(y, sort.key)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, sort]);
  /** First click sorts (numbers and times largest first when `desc`), second reverses, third returns to the original order. */
  const toggle = (key: K, desc = false) => setSort((s) => {
    const first: 1 | -1 = desc ? -1 : 1;
    if (!s || s.key !== key) return { key, dir: first };
    if (s.dir === first) return { key, dir: first === 1 ? -1 : 1 };
    return initial && initial.key !== key ? initial : null;
  });
  return { sorted, sort, toggle };
}

/** A column heading that sorts when clicked. */
export function SortTh<K extends string>({ k, sort, toggle, desc, className = "", children }: {
  k: K; sort: Sort<K> | null; toggle: (k: K, desc?: boolean) => void; desc?: boolean; className?: string; children: ReactNode;
}) {
  const on = sort?.key === k;
  return (
    <th className={`px-3 py-1.5 font-normal ${className}`} aria-sort={on ? (sort!.dir === 1 ? "ascending" : "descending") : "none"}>
      <button type="button" className={`inline-flex items-center gap-1 hover:text-ink ${on ? "text-ink" : ""}`} onClick={() => toggle(k, desc)}
        title="Sort by this column">
        {children}<span className="text-[9px] w-2">{on ? (sort!.dir === 1 ? "▲" : "▼") : ""}</span>
      </button>
    </th>
  );
}

/** Props for a table row that opens something: Tab reaches it, Enter or Space opens it, the arrow keys move between rows. */
export function rowKeys(open: () => void) {
  return {
    tabIndex: 0,
    onKeyDown: (e: KeyboardEvent<HTMLTableRowElement>) => {
      if (e.target !== e.currentTarget) return;      // a key pressed in a checkbox or button inside the row
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        let n = e.key === "ArrowDown" ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling;
        while (n && (n as HTMLElement).tabIndex < 0) n = e.key === "ArrowDown" ? n.nextElementSibling : n.previousElementSibling;
        (n as HTMLElement | null)?.focus();
      }
    },
  };
}

/**
 * For a side panel: moves keyboard focus into it when it opens, keeps Tab inside it, and gives
 * focus back to what was focused before (the row that opened it) when it closes.
 */
export function usePanelFocus(): RefObject<HTMLDivElement> {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    const panel = ref.current;
    panel?.focus();
    const trap = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "Tab" || !panel) return;
      const items = [...panel.querySelectorAll<HTMLElement>("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])")]
        .filter((x) => !x.hasAttribute("disabled") && x.offsetParent !== null);
      if (items.length === 0) { e.preventDefault(); return; }
      const first = items[0]!, last = items[items.length - 1]!;
      if (e.shiftKey && (document.activeElement === first || document.activeElement === panel)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener("keydown", trap);
    return () => {
      window.removeEventListener("keydown", trap);
      if (before && document.contains(before)) before.focus();
    };
  }, []);
  return ref;
}

/** Marks the searched phrase inside a text (the search keeps only messages that contain it, in any letter case). */
export function Highlight({ text, phrase }: { text: string; phrase?: string | null }) {
  const p = (phrase ?? "").trim();
  if (!p) return <>{text}</>;
  const lower = text.toLowerCase(), needle = p.toLowerCase();
  const out: ReactNode[] = [];
  let at = 0;
  for (let i = lower.indexOf(needle); i !== -1 && out.length < 200; i = lower.indexOf(needle, at)) {
    if (i > at) out.push(text.slice(at, i));
    out.push(<mark key={i} className="bg-warn/40 text-ink rounded-sm">{text.slice(i, i + p.length)}</mark>);
    at = i + p.length;
  }
  if (out.length === 0) return <>{text}</>;
  if (at < text.length) out.push(text.slice(at));
  return <>{out}</>;
}

/** The line to show for a message in a list: its first line, or the part around the searched phrase when that is further in. */
export function excerpt(message: string, phrase?: string | null): string {
  const first = message.split("\n")[0] ?? "";
  const p = (phrase ?? "").trim().toLowerCase();
  if (!p) return first;
  const i = message.toLowerCase().indexOf(p);
  if (i === -1 || i + p.length <= Math.min(first.length, 220)) return first;
  return "… " + message.slice(Math.max(0, i - 60), i + 240).replace(/\s+/g, " ");
}

/** A side panel: dims the page, closes on Escape or a click outside, and holds keyboard focus while open. */
export function Panel({ title, onClose, width = 560, children }: { title: ReactNode; onClose: () => void; width?: number; children: ReactNode }) {
  const ref = usePanelFocus();
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const k = (e: globalThis.KeyboardEvent) => { if (e.key === "Escape") close.current(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  return (
    <div className="fixed inset-0 z-20 flex justify-end bg-black/30" onClick={onClose}>
      <div className="max-w-full h-full bg-panel border-l border-edge overflow-auto" style={{ width }} onClick={(e) => e.stopPropagation()}
        role="dialog" aria-modal="true" ref={ref} tabIndex={-1}>
        <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
          <span className="font-semibold truncate">{title}</span>
          <button className="tab" onClick={onClose} aria-label="Close">✕</button>
        </div>
        {children}
      </div>
    </div>
  );
}

const RANK: Record<string, number> = { high: 0, medium: 1, low: 2 };
/** high, medium, low as 0, 1, 2 for sorting. */
export const sevRank = (s: string) => RANK[s] ?? 3;
