import { useSyncExternalStore } from "react";

// Per-browser console preferences (theme, time zone, remembered filters). Kept in localStorage,
// which can be unavailable (private windows, blocked site data): every access is guarded and the
// console works the same without it.

export type Theme = "dark" | "light" | "system";
export type Zone = "local" | "utc";
export type Density = "compact" | "roomy";
export interface Prefs { theme: Theme; zone: Zone; density: Density; }

const KEY = "witness.prefs";
const DEFAULTS: Prefs = { theme: "dark", zone: "local", density: "compact" };

function read<T>(key: string, fallback: T): T {
  try {
    const s = localStorage.getItem(key);
    return s ? ({ ...fallback, ...(JSON.parse(s) as object) } as T) : fallback;
  } catch {
    return fallback;
  }
}
function write(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // storage unavailable: the preference lasts until the page is reloaded
  }
}

let prefs: Prefs = read(KEY, DEFAULTS);
const listeners = new Set<() => void>();

export function getPrefs(): Prefs { return prefs; }
export function setPrefs(p: Partial<Prefs>) {
  prefs = { ...prefs, ...p };
  write(KEY, prefs);
  applyTheme();
  listeners.forEach((l) => l());
}
export function usePrefs(): Prefs {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => prefs);
}

const media = typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
export function applyTheme() {
  const light = prefs.theme === "light" || (prefs.theme === "system" && !!media?.matches);
  document.documentElement.dataset.theme = light ? "light" : "dark";
  document.documentElement.dataset.density = prefs.density;
}
media?.addEventListener?.("change", () => { if (prefs.theme === "system") applyTheme(); });

/** Filters a screen remembers between visits in this browser. */
export function loadFilters<T extends object>(screen: string, fallback: T): T {
  return read(`witness.filters.${screen}`, fallback);
}
export function saveFilters(screen: string, value: object) {
  write(`witness.filters.${screen}`, value);
}

// Times shown in the chosen zone. The App re-renders on a zone change, so screens call these directly.
const pad = (n: number) => String(n).padStart(2, "0");
function parts(iso: string) {
  const d = new Date(iso);
  const utc = prefs.zone === "utc";
  return {
    y: utc ? d.getUTCFullYear() : d.getFullYear(), mo: (utc ? d.getUTCMonth() : d.getMonth()) + 1, d: utc ? d.getUTCDate() : d.getDate(),
    h: utc ? d.getUTCHours() : d.getHours(), mi: utc ? d.getUTCMinutes() : d.getMinutes(), s: utc ? d.getUTCSeconds() : d.getSeconds(),
  };
}
/** 2026-12-09 07:51:03 (plus " UTC" in UTC mode). */
export function dt(iso: string | null | undefined): string {
  if (!iso) return "—";
  const p = parts(iso);
  return `${p.y}-${pad(p.mo)}-${pad(p.d)} ${pad(p.h)}:${pad(p.mi)}:${pad(p.s)}${prefs.zone === "utc" ? " UTC" : ""}`;
}
/** 07:51:03 */
export function tm(iso: string | null | undefined): string {
  if (!iso) return "—";
  const p = parts(iso);
  return `${pad(p.h)}:${pad(p.mi)}:${pad(p.s)}`;
}
/** A datetime-local input's value as an instant, in the chosen zone. */
export function fromInput(v: string): string {
  return new Date(prefs.zone === "utc" ? `${v}:00Z` : v).toISOString();
}
/** An instant as a datetime-local input value (to the minute), in the chosen zone. */
export function toInput(iso: string): string {
  const p = parts(iso);
  return `${p.y}-${pad(p.mo)}-${pad(p.d)}T${pad(p.h)}:${pad(p.mi)}`;
}
