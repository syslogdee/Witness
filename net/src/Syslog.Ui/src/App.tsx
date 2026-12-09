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
import { Palette } from "./components/Palette";
import { Wall } from "./screens/Wall";
import { ConsoleProvider, useConsole } from "./state/Console";
import { UiProvider, type Nav } from "./state/Ui";
import type { ReactNode } from "react";

export type Screen = "overview" | "live" | "search" | "alerts" | "reports" | "senders" | "watchlist" | "rules" | "system" | "users" | "settings" | "wall";
const SCREENS: Screen[] = ["overview", "live", "search", "alerts", "reports", "senders", "watchlist", "rules", "system", "users", "settings", "wall"];

/** Each page has its own address (#/alerts), so the back button, bookmarks and a reload keep the page. */
function fromHash(): Screen {
  const h = location.hash.replace(/^#\/?/, "") as Screen;
  return SCREENS.includes(h) ? h : "overview";
}

export function App() {
  const [role, setRoleState] = useState<string | null>(getRole());
  const [screen, setScreenState] = useState<Screen>(fromHash);
  const [preset, setPreset] = useState<{ n: number; filters: Partial<Filters> } | null>(null);
  const [sender, setSender] = useState<{ n: number; address: string } | null>(null);
  usePrefs();     // a theme, time-zone or density change re-renders every screen
  // When the session ends (expired, or the server refused the token), go back to the sign-in page.
  useEffect(() => onSessionChange(() => { if (!getRole()) setRoleState(null); }), []);
  useEffect(() => {
    const onHash = () => setScreenState(fromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const show = (s: Screen) => { if (location.hash !== `#/${s}`) location.hash = `#/${s}`; else setScreenState(s); };
  const nav: Nav = {
    go: (s) => { if (s === "search") setPreset(null); if (s === "senders") setSender(null); show(s); },
    /** Open Search with these filters and run it. */
    search: (filters) => { setPreset((p) => ({ n: (p?.n ?? 0) + 1, filters })); show("search"); },
    openSender: (address) => { setSender((p) => ({ n: (p?.n ?? 0) + 1, address })); show("senders"); },
  };
  const alertMessages = (a: Alert) => nav.search({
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
      <ConsoleProvider>
      <WithUi nav={nav}>
      <AlertWatchProvider onOpenAlerts={() => nav.go("alerts")}>
        {screen === "wall" ? <Wall onExit={() => nav.go("overview")} /> : (
          <AppShell screen={screen} onNavigate={nav.go} role={signedIn} onLogout={() => setRoleState(null)}>
            {screen === "overview" && <Overview onNavigate={nav.go} />}
            {screen === "live" && <Live onSearchSender={(ip) => nav.search({ ip })} />}
            {screen === "search" && <Search key={preset?.n ?? 0} preset={preset?.filters} />}
            {screen === "alerts" && <Alerts onShowMessages={alertMessages} />}
            {screen === "reports" && <Reports />}
            {screen === "senders" && <Senders key={sender?.n ?? 0} openAddress={sender?.address} onSearch={(ip) => nav.search({ ip })} />}
            {screen === "watchlist" && <Watchlist />}
            {screen === "rules" && <Rules />}
            {screen === "system" && <SystemLog />}
            {screen === "users" && <Users />}
            {screen === "settings" && <Settings />}
            <Shortcuts onNavigate={nav.go} />
          </AppShell>
        )}
        <Palette />
      </AlertWatchProvider>
      </WithUi>
      </ConsoleProvider>
      </AliasProvider>
    </FeedProvider>
  );
}

/** The shared menus and confirmations, told which addresses are known senders. */
function WithUi({ nav, children }: { nav: Nav; children: ReactNode }) {
  const { senders } = useConsole();
  return <UiProvider nav={nav} isSender={(a) => senders.some((s) => s.address === a)}>{children}</UiProvider>;
}
