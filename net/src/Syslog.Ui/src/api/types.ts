export type Severity = number; // 0 Emergency .. 7 Debug

export interface Message {
  id: string;
  receivedAt: string;
  sourceIp: string | null;
  hostname: string | null;
  facility: number | null;
  severity: number | null;
  appName: string | null;
  eventId: number | null;
  message: string;
}

export interface RouteCondition { field: string; op: string; values: string[]; }
export interface RouteAction {
  type: string; host: string | null; port: number | null; protocol: string | null;
  format: string | null; path: string | null; to: string | null; subject: string | null;
  url: string | null; program: string | null; arguments: string | null;
}
export interface RouteRule {
  id: string; name: string; enabled: boolean; rank: number; version: number;
  conditions: RouteCondition[]; actions: RouteAction[];
}
export interface RouteCatalog { total: number; sha256: string; rules: RouteRule[]; }

export interface User { username: string; role: "Viewer" | "Operator" | "Admin"; enabled: boolean; }
export interface ImportReport { imported: number; warningCount: number; warnings: string[]; }

export const SEVERITY_LABELS = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"];
/**
 * The severity to show for a message, and why it differs from the one the sender put on it.
 * A sender's severity is kept as received (in storage, Search filters and the per-host files); these
 * corrections cover messages whose own text says the opposite of the level they were sent at.
 * Each one is a documented meaning of that message, nothing guessed.
 */
export function shownSeverity(m: { severity: number | null; eventId: number | null; message: string }): { sev: number | null; note: string | null } {
  const sent = m.severity;
  if (sent === null || sent > 4) return { sev: sent, note: null };
  const was = SEVERITY_LABELS[sent] ?? String(sent);
  // Cisco files every link change as %LINK-3-UPDOWN (level 3, error), whether the link went down or came up.
  if (/%LINK-\d-UPDOWN: Interface \S+, changed state to up\b/.test(m.message))
    return { sev: 5, note: `Sent as ${was}: Cisco gives every link change that level, but this one says the interface came up.` };
  // 4776 (account validation) and 4768 (Kerberos ticket) are logged for successes too; a result of 0x0 is success.
  if (m.eventId === 4776 && /Error Code:\s*0x0*0\b/i.test(m.message))
    return { sev: 6, note: `Sent as ${was} by the forwarder, which raises every 4776 to that level, but error code 0x0 means the account was validated.` };
  if (m.eventId === 4768 && /Result Code:\s*0x0*0\b/i.test(m.message))
    return { sev: 6, note: `Sent as ${was} by the forwarder, but result code 0x0 means the ticket was issued.` };
  return { sev: sent, note: null };
}

/** A severity badge for a message: the corrected level, with the sender's in the tooltip when they differ. */
export function severityBadge(m: { severity: number | null; eventId: number | null; message: string }): { label: string; cls: string; title: string | undefined; sev: number | null } {
  const { sev, note } = shownSeverity(m);
  if (sev === null) return { label: "", cls: "", title: undefined, sev };
  return { label: (SEVERITY_LABELS[sev] ?? String(sev)) + (note ? "*" : ""), cls: SEVERITY_CLASS[sev] ?? SEVERITY_CLASS[7]!, title: note ?? undefined, sev };
}

export const SEVERITY_CLASS: Record<number, string> = {
  0: "bg-red-600 text-white", 1: "bg-red-500 text-white", 2: "bg-orange-600 text-white",
  3: "bg-orange-500 text-white", 4: "bg-amber-500 text-black", 5: "bg-sky-600 text-white",
  6: "bg-slate-600 text-white", 7: "bg-slate-700 text-slate-200",
};
export const FACTORY_LABELS = [
  "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
  "authpriv", "ftp", "ntp", "security", "console", "solaris-cron", "local0", "local1",
  "local2", "local3", "local4", "local5", "local6", "local7",
];
export const ROLES: User["role"][] = ["Viewer", "Operator", "Admin"];

export interface Alert {
  id: number; raisedAt: string; ruleId: string; title: string; severity: string;
  host: string | null; account: string | null; source: string | null;
  firstAt: string; lastAt: string; count: number; detail: string; example: string | null; nist: string;
  acknowledgedAt: string | null; acknowledgedBy: string | null; ackNote: string | null;
}
export const ALERT_FIELDS = "id raisedAt ruleId title severity host account source firstAt lastAt count detail example nist acknowledgedAt acknowledgedBy ackNote";

export interface Run { kind: string; name: string; startedAt: string; finishedAt: string | null; status: string; error: string | null; }
export interface ReportBrief { job: string; periodStart: string; status: string; finishedAt: string | null; }
export interface Overview {
  machine: string; at: string;
  health: { checkedAt: string | null; healthy: boolean; problems: string[]; known: boolean };
  messagesLast5Min: number; messagesLastHour: number; messagesLast24h: number;
  sendersActive: number; overdueSenders: number; stoppedSenders: number; overdue: SenderSummary[];
  hourly: number[]; hourlyFrom: string; openAlerts: number; openHighAlerts: number; recentAlerts: Alert[];
  lastBackup: Run | null; lastRestoreTest: Run | null; lastDaily: ReportBrief | null; lastWeekly: ReportBrief | null;
  auditDay: string; nextWeeklyAt: string;
  unsignedWeekly: number; cutover: { matchingDays: number; needed: number; lastDay: string | null; lastVerdict: string | null } | null;
}
export interface Report {
  job: string; periodStart: string; periodEnd: string; status: string; finishedAt: string | null; sha256: string | null;
  emailed: boolean; error: string | null; summary: string | null; files: { name: string; bytes: number }[];
  review: { reviewedAt: string; reviewedBy: string; note: string } | null;
}

/** "3 min ago", "5 h ago", "2 d ago". */
export function ago(iso: string | null | undefined): string {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
export const MESSAGE_FIELDS = "id receivedAt sourceIp hostname facility severity appName eventId message";

export interface SenderSummary {
  address: string; name: string; alias: string | null; hostnames: string[]; lastSeen: string; lastHour: number; last24h: number;
  total: number; daily: number[]; days: string[]; status: "ok" | "overdue" | "stopped"; usualGapHours: number; silentHours: number;
}
export const SENDER_FIELDS = "address name alias hostnames lastSeen lastHour last24h total daily days status usualGapHours silentHours";
/** "2 h", "3 d" */
export function hoursText(h: number): string {
  return h < 48 ? `${Math.max(1, Math.round(h))} h` : `${Math.round(h / 24)} d`;
}
/** Why a sender is flagged, in words. */
export function senderNote(s: SenderSummary): string {
  if (s.status === "stopped") return `nothing for ${hoursText(s.silentHours)}`;
  if (s.status === "overdue") return `silent ${hoursText(s.silentHours)}; normally sends at least every ${hoursText(s.usualGapHours)}`;
  return s.usualGapHours > 0 ? `sends at least every ${hoursText(s.usualGapHours)}` : "too few messages to know its habit";
}
export interface SenderDetail {
  address: string; name: string; hourly: number[]; hourlyFrom: string;
  severities: { label: string; count: number }[]; apps: { label: string; count: number }[]; eventIds: { label: string; count: number }[];
}

/** A light row tint for errors and worse, and for warnings, so they stand out in long lists. */
export function rowTint(sev: number | null): string {
  if (sev === null) return "";
  if (sev <= 3) return "bg-danger/[0.08]";
  if (sev === 4) return "bg-warn/[0.07]";
  return "";
}
