import { useState } from "react";
import { AppShell } from "./components/AppShell";
import { Login } from "./screens/Login";
import { Live } from "./screens/Live";
import { Rules } from "./screens/Rules";
import { Users } from "./screens/Users";
import { SystemLog } from "./screens/SystemLog";
import { Settings } from "./screens/Settings";
import { FeedProvider } from "./state/Feed";
import { getRole } from "./api/client";
import { Overview } from "./screens/Overview";
import { Alerts } from "./screens/Alerts";
import { Reports } from "./screens/Reports";
import { Search } from "./screens/Search";
import { AlertWatchProvider } from "./state/AlertWatch";

export type Screen = "overview" | "live" | "search" | "alerts" | "reports" | "rules" | "system" | "users" | "settings";

export function App() {
  const [role, setRoleState] = useState<string | null>(getRole());
  const [screen, setScreen] = useState<Screen>("overview");

  if (!role) {
    return <Login onLogin={(r) => setRoleState(r)} />;
  }
  const signedIn = role;
  return (
    <FeedProvider>
      <AlertWatchProvider onOpenAlerts={() => setScreen("alerts")}>
      <AppShell
        screen={screen}
        onNavigate={setScreen}
        role={signedIn}
        onLogout={() => setRoleState(null)}
      >
        {screen === "overview" && <Overview onNavigate={setScreen} />}
        {screen === "live" && <Live />}
        {screen === "search" && <Search />}
        {screen === "alerts" && <Alerts />}
        {screen === "reports" && <Reports />}
        {screen === "rules" && <Rules />}
        {screen === "system" && <SystemLog />}
        {screen === "users" && <Users />}
        {screen === "settings" && <Settings />}
      </AppShell>
      </AlertWatchProvider>
    </FeedProvider>
  );
}
