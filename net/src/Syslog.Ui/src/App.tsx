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
import { usePrefs } from "./state/prefs";
import { Overview } from "./screens/Overview";
import { Alerts } from "./screens/Alerts";
import { Reports } from "./screens/Reports";
import { Search } from "./screens/Search";
import { AlertWatchProvider } from "./state/AlertWatch";

export type Screen = "overview" | "live" | "search" | "alerts" | "reports" | "senders" | "watchlist" | "rules" | "system" | "users" | "settings";

export function App() {
  const [role, setRoleState] = useState<string | null>(getRole());
  const [screen, setScreen] = useState<Screen>("overview");
  const [searchIp, setSearchIp] = useState<string | null>(null);
  usePrefs();     // a theme or time-zone change re-renders every screen
  // When the session ends (expired, or the server refused the token), go back to the sign-in page.
  useEffect(() => onSessionChange(() => { if (!getRole()) setRoleState(null); }), []);

  if (!role) {
    return <Login onLogin={(r) => setRoleState(r)} />;
  }
  const signedIn = role;
  return (
    <FeedProvider>
      <AlertWatchProvider onOpenAlerts={() => setScreen("alerts")}>
      <AppShell
        screen={screen}
        onNavigate={(s) => { if (s === "search") setSearchIp(null); setScreen(s); }}
        role={signedIn}
        onLogout={() => setRoleState(null)}
      >
        {screen === "overview" && <Overview onNavigate={setScreen} />}
        {screen === "live" && <Live />}
        {screen === "search" && <Search key={searchIp ?? ""} sourceIp={searchIp} />}
        {screen === "alerts" && <Alerts />}
        {screen === "reports" && <Reports />}
        {screen === "senders" && <Senders onSearch={(ip) => { setSearchIp(ip); setScreen("search"); }} />}
        {screen === "watchlist" && <Watchlist />}
        {screen === "rules" && <Rules />}
        {screen === "system" && <SystemLog />}
        {screen === "users" && <Users />}
        {screen === "settings" && <Settings />}
        <Shortcuts onNavigate={(s) => { if (s === "search") setSearchIp(null); setScreen(s); }} />
      </AppShell>
      </AlertWatchProvider>
    </FeedProvider>
  );
}
