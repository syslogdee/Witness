import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { gql } from "../api/client";
import { ALERT_FIELDS, type Alert } from "../api/types";

// Polls open alerts every 20 seconds. New ones raise a desktop notification when the user has
// allowed them (the browser asks once, from the Alerts page). Browsers allow notifications only on
// https pages, which is how the console is served.

/** The open-alert count in the browser tab: "(3) Witness" and a dot on the icon, so it shows from another tab. */
let lastBadge = "";
export function badge(count: number, high: boolean) {
  const key = `${count}/${high}`;
  if (key === lastBadge) return;
  lastBadge = key;
  document.title = count > 0 ? `(${count}) Witness` : "Witness";
  try {
    const c = document.createElement("canvas");
    c.width = c.height = 64;
    const g = c.getContext("2d")!;
    g.fillStyle = "#3b82f6";
    g.beginPath(); g.roundRect(4, 4, 56, 56, 12); g.fill();
    g.fillStyle = "#fff"; g.font = "bold 38px sans-serif"; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText("W", 32, 35);
    if (count > 0) {
      g.fillStyle = high ? "#dc2626" : "#f59e0b";
      g.beginPath(); g.arc(46, 18, 17, 0, Math.PI * 2); g.fill();
      g.fillStyle = high ? "#fff" : "#000"; g.font = "bold 22px sans-serif"; g.fillText(count > 9 ? "9+" : String(count), 46, 19);
    }
    let link = document.querySelector<HTMLLinkElement>("link[rel~='icon']");
    if (!link) { link = document.createElement("link"); link.rel = "icon"; document.head.appendChild(link); }
    link.href = c.toDataURL("image/png");
  } catch {
    // no canvas: the title still shows the count
  }
}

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
      badge(d.alerts.length, d.alerts.some((a) => a.severity === "high"));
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
    return () => { clearInterval(t); badge(0, false); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const ask = () => {
    if (typeof Notification === "undefined") return;
    void Notification.requestPermission().then(setPermission);
  };
  return <Ctx.Provider value={{ open, refresh: () => void poll(), permission, ask }}>{children}</Ctx.Provider>;
}
