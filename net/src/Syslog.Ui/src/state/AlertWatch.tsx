import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { gql } from "../api/client";
import { ALERT_FIELDS, type Alert } from "../api/types";

// Polls open alerts every 20 seconds. New ones raise a desktop notification when the user has
// allowed them (the browser asks once, from the Alerts page). Browsers allow notifications only on
// https pages, which is how the console is served.

interface AlertState { open: Alert[]; refresh: () => void; permission: NotificationPermission | "unsupported"; ask: () => void; }
const Ctx = createContext<AlertState>({ open: [], refresh: () => {}, permission: "unsupported", ask: () => {} });
export const useAlerts = () => useContext(Ctx);

export function AlertWatchProvider({ onOpenAlerts, children }: { onOpenAlerts: () => void; children: ReactNode }) {
  const [open, setOpen] = useState<Alert[]>([]);
  const [permission, setPermission] = useState<NotificationPermission | "unsupported">(
    typeof Notification === "undefined" ? "unsupported" : Notification.permission,
  );
  const seen = useRef<number | null>(null);
  const jump = useRef(onOpenAlerts);
  jump.current = onOpenAlerts;

  async function poll() {
    try {
      const d = await gql<{ alerts: Alert[] }>(`{ alerts(openOnly:true, first:100){ ${ALERT_FIELDS} } }`);
      setOpen(d.alerts);
      const max = d.alerts.reduce((m, a) => Math.max(m, a.id), 0);
      if (seen.current !== null && typeof Notification !== "undefined" && Notification.permission === "granted") {
        const fresh = d.alerts.filter((a) => a.id > seen.current!).reverse();
        for (const a of fresh.slice(-3)) {
          const n = new Notification(`Witness: ${a.title}`, {
            body: [a.host, a.account, a.source].filter(Boolean).join(" · ") + `\n${a.count} events`,
            tag: `witness-alert-${a.id}`,
            requireInteraction: a.severity === "high",
          });
          n.onclick = () => { window.focus(); jump.current(); n.close(); };
        }
      }
      seen.current = Math.max(seen.current ?? 0, max);
    } catch {
      // signed out or offline: the next poll tries again
    }
  }

  useEffect(() => {
    void poll();
    const t = setInterval(() => void poll(), 20000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const ask = () => {
    if (typeof Notification === "undefined") return;
    void Notification.requestPermission().then(setPermission);
  };
  return <Ctx.Provider value={{ open, refresh: () => void poll(), permission, ask }}>{children}</Ctx.Provider>;
}
