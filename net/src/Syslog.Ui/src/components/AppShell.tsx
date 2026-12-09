import { useEffect, useRef, useState } from "react";
import type { Screen } from "../App";
import { gql, sessionUser, setToken } from "../api/client";
import { useAlerts } from "../state/AlertWatch";
import { SessionBanner } from "./SessionBanner";

/** The pages in the top bar. */
const MAIN: { id: Screen; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "live", label: "Live" },
  { id: "search", label: "Search" },
  { id: "alerts", label: "Alerts" },
  { id: "reports", label: "Reports" },
  { id: "senders", label: "Senders" },
  { id: "watchlist", label: "Audit rules" },
];

/** The pages in the Admin menu. Routing is listed only while routing is switched on (or while it is open). */
const MORE: { id: Screen; label: string; adminOnly?: boolean; routing?: boolean }[] = [
  { id: "settings", label: "Settings" },
  { id: "system", label: "System log" },
  { id: "users", label: "Users", adminOnly: true },
  { id: "rules", label: "Routing", routing: true },
];

/** The name of every page, for the jump box and page titles. */
export const PAGE_NAMES: Record<Screen, string> = Object.fromEntries([...MAIN, ...MORE].map((p) => [p.id, p.label]).concat([["wall", "Wall display"]])) as Record<Screen, string>;

export function AppShell({
  screen,
  onNavigate,
  role,
  onLogout,
  children,
}: {
  screen: Screen;
  onNavigate: (s: Screen) => void;
  role: string;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const { open } = useAlerts();
  const high = open.some((a) => a.severity === "high");
  const [routing, setRouting] = useState(false);
  const [menu, setMenu] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    gql<{ service: { routingEnabled: boolean } }>(`{ service { routingEnabled } }`).then((d) => setRouting(d.service.routingEnabled)).catch(() => setRouting(false));
  }, []);
  useEffect(() => {
    if (!menu) return;
    const away = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setMenu(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setMenu(false); };
    window.addEventListener("mousedown", away);
    window.addEventListener("keydown", esc);
    box.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus();
    return () => { window.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc); };
  }, [menu]);
  const more = MORE.filter((t) => (!t.adminOnly || role === "Admin") && (!t.routing || routing || screen === t.id));
  const inMore = more.find((t) => t.id === screen);
  const go = (s: Screen) => { setMenu(false); onNavigate(s); };
  return (
    <div className="h-full flex flex-col">
      <header className="h-12 shrink-0 flex items-center gap-3 px-3 xl:px-4 border-b border-edge bg-panel">
        <div className="flex items-center gap-2 font-semibold tracking-tight shrink-0">
          <span className="inline-block w-4 h-4 rounded bg-accent" />
          Witness
        </div>
        <nav className="tabs flex-1 min-w-0 overflow-x-auto [scrollbar-width:none] [&>.tab]:px-2 xl:[&>.tab]:px-3 [&>.tab]:shrink-0" aria-label="Pages">
          {MAIN.map((t) => (
            <button key={t.id} className={`tab ${screen === t.id ? "tab-active" : ""}`} onClick={() => go(t.id)} aria-current={screen === t.id ? "page" : undefined}>
              {t.label}
              {t.id === "alerts" && open.length > 0 && (
                <span className={`ml-1.5 min-w-[18px] h-[18px] px-1 rounded-full text-[10px] font-semibold inline-flex items-center justify-center ${high ? "bg-red-600 text-white" : "bg-amber-500 text-black"}`}>
                  {open.length > 99 ? "99+" : open.length}
                </span>
              )}
            </button>
          ))}
        </nav>
        <div ref={box} className="relative shrink-0">
          <button className={`tab ${inMore ? "tab-active" : ""}`} aria-haspopup="menu" aria-expanded={menu} onClick={() => setMenu(!menu)}>
            {role === "Admin" ? "Admin" : "More"}{inMore ? <span className="text-dim"> · {inMore.label}</span> : null}<span aria-hidden className="text-dim ml-1">▾</span>
          </button>
          {menu && (
            <div role="menu" className="absolute right-0 top-full mt-1 z-40 card shadow-xl py-1 w-48 text-[13px]">
              {more.map((t) => (
                <button key={t.id} role="menuitem" className={`w-full text-left px-3 py-1.5 hover:bg-panel2 focus:bg-panel2 outline-none ${screen === t.id ? "text-accent" : ""}`} onClick={() => go(t.id)}>
                  {t.label}
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="flex items-center gap-3 text-[12px] text-dim shrink-0">
          <span className="inline-flex items-center gap-1" title={`Signed in as ${sessionUser() ?? ""} (${role})`}>
            <span className="w-2 h-2 rounded-full bg-ok" /> {sessionUser() ?? role}
          </span>
          <button
            className="tab"
            onClick={() => {
              setToken(null);
              onLogout();
            }}
          >
            Sign out
          </button>
        </div>
      </header>

      <SessionBanner />
      <main className="flex-1 min-h-0 overflow-hidden">{children}</main>

      <footer className="h-7 shrink-0 flex items-center gap-4 px-4 border-t border-edge bg-panel text-[11px] text-dim">
        <span>Witness</span>
        <span className="text-edge">·</span>
        <span>syslog management</span>
        <span className="flex-1" />
        <span>press ? for shortcuts</span>
      </footer>
    </div>
  );
}
