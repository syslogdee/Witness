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
export const SEVERITY_CLASS: Record<number, string> = {
  0: "bg-red-600 text-white", 1: "bg-red-500 text-white", 2: "bg-orange-600 text-white",
  3: "bg-orange-500 text-white", 4: "bg-amber-500 text-black", 5: "bg-sky-600 text-white",
  6: "bg-slate-600 text-white", 7: "bg-slate-700 text-dim",
};
export const FACTORY_LABELS = [
  "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
  "authpriv", "ftp", "ntp", "security", "console", "solaris-cron", "local0", "local1",
  "local2", "local3", "local4", "local5", "local6", "local7",
];
export const ROLES: User["role"][] = ["Viewer", "Operator", "Admin"];
