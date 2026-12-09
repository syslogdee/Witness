import type { Screen } from "../App";
import { setToken } from "../api/client";
import { useAlerts } from "../state/AlertWatch";
import { SessionBanner } from "./SessionBanner";

const TABS: { id: Screen; label: string; adminOnly?: boolean }[] = [
  { id: "overview", label: "Overview" },
  { id: "live", label: "Live" },
  { id: "search", label: "Search" },
  { id: "alerts", label: "Alerts" },
  { id: "reports", label: "Reports" },
  { id: "senders", label: "Senders" },
  { id: "watchlist", label: "Watchlist" },
  { id: "rules", label: "Rules" },
  { id: "system", label: "System log" },
  { id: "users", label: "Users", adminOnly: true },
  { id: "settings", label: "Settings" },
];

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
  return (
    <div className="h-full flex flex-col">
      <header className="h-12 shrink-0 flex items-center gap-3 px-3 xl:px-4 border-b border-edge bg-panel">
        <div className="flex items-center gap-2 font-semibold tracking-tight shrink-0">
          <span className="inline-block w-4 h-4 rounded bg-accent" />
          Witness
        </div>
        <nav className="tabs flex-1 min-w-0 overflow-x-auto [scrollbar-width:none] [&>.tab]:px-2 xl:[&>.tab]:px-3 [&>.tab]:shrink-0" aria-label="Pages">
          {TABS.filter((t) => !t.adminOnly || role === "Admin").map((t) => (
            <button
              key={t.id}
              className={`tab ${screen === t.id ? "tab-active" : ""}`}
              onClick={() => onNavigate(t.id)}
            >
              {t.label}
              {t.id === "alerts" && open.length > 0 && (
                <span className={`ml-1.5 min-w-[18px] h-[18px] px-1 rounded-full text-[10px] font-semibold inline-flex items-center justify-center ${high ? "bg-red-600 text-white" : "bg-amber-500 text-black"}`}>
                  {open.length > 99 ? "99+" : open.length}
                </span>
              )}
            </button>
          ))}
        </nav>
        <div className="flex items-center gap-3 text-[12px] text-dim shrink-0">
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-ok" /> {role}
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
