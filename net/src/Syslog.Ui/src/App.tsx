import { useEffect, useState } from "react";
import { AppShell } from "./components/AppShell";
import { Login } from "./screens/Login";
import { Live } from "./screens/Live";
import { Rules } from "./screens/Rules";
import { Users } from "./screens/Users";
import { SystemLog } from "./screens/SystemLog";
import { Settings } from "./screens/Settings";
import { FeedProvider } from "./state/Feed";
import { getRole, onSessionChange } from "./api/client";
import { Senders } from "./screens/Senders";
import { Watchlist } from "./screens/Watchlist";
import { Shortcuts } from "./components/Shortcuts";
import { toInput, usePrefs } from "./state/prefs";
import { Overview } from "./screens/Overview";
import { Alerts } from "./screens/Alerts";
import { Reports } from "./screens/Reports";
import { Search } from "./screens/Search";
import { AlertWatchProvider } from "./state/AlertWatch";
import { AliasProvider } from "./state/Aliases";
import type { Filters } from "./screens/Search";
import type { Alert } from "./api/types";

export type Screen = "overview" | "live" | "search" | "alerts" | "reports" | "senders" | "watchlist" | "rules" | "system" | "users" | "settings";
const SCREENS: Screen[] = ["overview", "live", "search", "alerts", "reports", "senders", "watchlist", "rules", "system", "users", "settings"];

/** Each page has its own address (#/alerts), so the back button, bookmarks and a reload keep the page. */
function fromHash(): Screen {
  const h = location.hash.replace(/^#\/?/, "") as Screen;
  return SCREENS.includes(h) ? h : "overview";
}

export function App() {
  const [role, setRoleState] = useState<string | null>(getRole());
  const [screen, setScreenState] = useState<Screen>(fromHash);
  const [preset, setPreset] = useState<{ n: number; filters: Partial<Filters> } | null>(null);
  usePrefs();     // a theme or time-zone change re-renders every screen
  // When the session ends (expired, or the server refused the token), go back to the sign-in page.
  useEffect(() => onSessionChange(() => { if (!getRole()) setRoleState(null); }), []);
  useEffect(() => {
    const onHash = () => setScreenState(fromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const setScreen = (s: Screen) => {
    if (s === "search") setPreset(null);
    if (location.hash !== `#/${s}`) location.hash = `#/${s}`; else setScreenState(s);
  };
  /** Open Search with these filters and run it. */
  const search = (filters: Partial<Filters>) => {
    setPreset((p) => ({ n: (p?.n ?? 0) + 1, filters }));
    if (location.hash !== "#/search") location.hash = "#/search"; else setScreenState("search");
  };
  const alertMessages = (a: Alert) => search({
    text: a.account ?? "", host: a.host ?? "", range: "custom",
    from: toInput(new Date(new Date(a.firstAt).getTime() - 60000).toISOString()), to: toInput(new Date(new Date(a.lastAt).getTime() + 120000).toISOString()),
  });

  if (!role) {
    return <Login onLogin={(r) => setRoleState(r)} />;
  }
  const signedIn = role;
  return (
    <FeedProvider>
      <AliasProvider>
      <AlertWatchProvider onOpenAlerts={() => setScreen("alerts")}>
      <AppShell screen={screen} onNavigate={setScreen} role={signedIn} onLogout={() => setRoleState(null)}>
        {screen === "overview" && <Overview onNavigate={setScreen} />}
        {screen === "live" && <Live onSearchSender={(ip) => search({ ip })} />}
        {screen === "search" && <Search key={preset?.n ?? 0} preset={preset?.filters} />}
        {screen === "alerts" && <Alerts onShowMessages={alertMessages} />}
        {screen === "reports" && <Reports />}
        {screen === "senders" && <Senders onSearch={(ip) => search({ ip })} />}
        {screen === "watchlist" && <Watchlist />}
        {screen === "rules" && <Rules />}
        {screen === "system" && <SystemLog />}
        {screen === "users" && <Users />}
        {screen === "settings" && <Settings />}
        <Shortcuts onNavigate={setScreen} />
      </AppShell>
      </AlertWatchProvider>
      </AliasProvider>
    </FeedProvider>
  );
}
