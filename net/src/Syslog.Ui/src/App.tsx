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

export type Screen = "live" | "rules" | "system" | "users" | "settings";

export function App() {
  const [role, setRoleState] = useState<string | null>(getRole());
  const [screen, setScreen] = useState<Screen>("live");

  if (!role) {
    return <Login onLogin={(r) => setRoleState(r)} />;
  }
  const signedIn = role;
  return (
    <FeedProvider>
      <AppShell
        screen={screen}
        onNavigate={setScreen}
        role={signedIn}
        onLogout={() => setRoleState(null)}
      >
        {screen === "live" && <Live />}
        {screen === "rules" && <Rules />}
        {screen === "system" && <SystemLog />}
        {screen === "users" && <Users />}
        {screen === "settings" && <Settings />}
      </AppShell>
    </FeedProvider>
  );
}
