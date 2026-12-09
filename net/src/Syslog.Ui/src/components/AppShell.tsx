import type { Screen } from "../App";
import { setToken } from "../api/client";

const TABS: { id: Screen; label: string; adminOnly?: boolean }[] = [
  { id: "live", label: "Live" },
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
  return (
    <div className="h-full flex flex-col">
      <header className="h-12 shrink-0 flex items-center gap-4 px-4 border-b border-edge bg-panel">
        <div className="flex items-center gap-2 font-semibold tracking-tight">
          <span className="inline-block w-4 h-4 rounded bg-accent" />
          Witness
        </div>
        <nav className="tabs flex-1">
          {TABS.filter((t) => !t.adminOnly || role === "Admin").map((t) => (
            <button
              key={t.id}
              className={`tab ${screen === t.id ? "tab-active" : ""}`}
              onClick={() => onNavigate(t.id)}
            >
              {t.label}
            </button>
          ))}
        </nav>
        <div className="flex items-center gap-3 text-[12px] text-dim">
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

      <main className="flex-1 min-h-0 overflow-hidden">{children}</main>

      <footer className="h-7 shrink-0 flex items-center gap-4 px-4 border-t border-edge bg-panel text-[11px] text-dim">
        <span>Witness</span>
        <span className="text-edge">·</span>
        <span>syslog management</span>
        <span className="flex-1" />
        <span>{new Date().toLocaleDateString()}</span>
      </footer>
    </div>
  );
}
