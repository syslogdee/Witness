import { useEffect, useState, useSyncExternalStore } from "react";
import { onSessionChange, refreshSession, sessionExpires } from "../api/client";

/** Five minutes before the sign-in ends: a banner with "Stay signed in". */
export function SessionBanner() {
  const expires = useSyncExternalStore(onSessionChange, sessionExpires);
  const [now, setNow] = useState(Date.now());
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 15000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => setFailed(false), [expires]);
  const left = expires - now;
  if (!expires || left > 5 * 60000) return null;
  const mins = Math.max(0, Math.ceil(left / 60000));
  return (
    <div className="shrink-0 flex items-center gap-3 px-4 h-9 bg-warn/15 border-b border-warn/40 text-[12px]" role="status">
      <span>{failed ? "This session cannot be extended any more: save your work and sign in again." : `Your session ends in ${mins} minute${mins === 1 ? "" : "s"}.`}</span>
      {!failed && <button className="btn h-7" onClick={() => void refreshSession().then((ok) => setFailed(!ok))}>Stay signed in</button>}
    </div>
  );
}
