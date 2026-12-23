import { useCallback, useEffect, useRef, useState } from "react";
import { gql } from "./client";
import { ALERT_FIELDS, SENDER_FIELDS, type Overview } from "./types";

type SenderFields = "messagesLast24h" | "sendersActive" | "overdueSenders" | "stoppedSenders" | "overdue" | "hourly" | "hourlyFrom";
type Status = Omit<Overview, SenderFields>;
type History = Pick<Overview, SenderFields | "at">;

const STATUS = `{ dashboardStatus {
  auditDay nextWeeklyAt
  machine at messagesLast5Min messagesLastHour openAlerts openHighAlerts unsignedWeekly
  health { checkedAt healthy problems known }
  recentAlerts { ${ALERT_FIELDS} }
  lastBackup { kind name startedAt finishedAt status error }
  lastRestoreTest { kind name startedAt finishedAt status error }
  lastDaily { job periodStart status finishedAt }
  lastWeekly { job periodStart status finishedAt }
  cutover { matchingDays needed lastDay lastVerdict }
} }`;

const HISTORY = `{ dashboardHistory {
  at messagesLast24h sendersActive overdueSenders stoppedSenders hourly hourlyFrom
  overdue { ${SENDER_FIELDS} }
} }`;

// One outstanding request per section. A slow history scan never pauses status polling.
function useSection<T>(field: string, query: string, interval: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const running = useRef(false);
  const load = useCallback(async () => {
    if (running.current) return;
    running.current = true;
    setPending(true);
    try {
      const result = await gql<Record<string, T>>(query);
      const value = result[field];
      if (value == null) throw new Error("No data returned");
      setData(value);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      running.current = false;
      setPending(false);
    }
  }, [field, query]);
  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), interval);
    return () => clearInterval(timer);
  }, [load, interval]);
  return { data, error, pending, load };
}

export function useDashboard(interval: number) {
  const status = useSection<Status>("dashboardStatus", STATUS, interval);
  const history = useSection<History>("dashboardHistory", HISTORY, interval);
  function load() {
    void status.load();
    void history.load();
  }
  return { d: status.data, error: status.error, refreshing: status.pending, load,
    h: history.data, historyError: history.error, historyPending: history.pending };
}
