import { createClient } from "graphql-ws";
import type { Message } from "./types";

// The token lives in memory only (never localStorage): an XSS cannot exfiltrate it, and a reload
// requires re-login. The API token endpoint exchanges username/password for a short-lived JWT.
let token: string | null = null;
let tokenRole: string | null = null;
let tokenExpires = 0;        // ms since epoch
let tokenUser: string | null = null;
const sessionListeners = new Set<() => void>();

export function setToken(t: string | null, role?: string | null) {
  token = t;
  tokenRole = role ?? null;
  const p = t ? decodePayload(t) : null;
  tokenExpires = p && typeof p["exp"] === "number" ? (p["exp"] as number) * 1000 : 0;
  tokenUser = p ? ((p["sub"] as string) ?? (p["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] as string) ?? null) : null;
  sessionListeners.forEach((l) => l());
}
/** When the current sign-in ends (ms since epoch; 0 when signed out). */
export function sessionExpires(): number { return tokenExpires; }
export function sessionUser(): string | null { return tokenUser; }
/** Called when the token changes or the server says the session is over. */
export function onSessionChange(l: () => void): () => void {
  sessionListeners.add(l);
  return () => sessionListeners.delete(l);
}
/** "Stay signed in": a fresh token for the same account (up to Api:SessionHours after the password). */
export async function refreshSession(): Promise<boolean> {
  if (!token) return false;
  const res = await fetch("/token/refresh", { method: "POST", headers: { authorization: `Bearer ${token}` } });
  if (!res.ok) return false;
  const data = (await res.json()) as { access_token: string };
  setToken(data.access_token, decodeRole(data.access_token));
  return true;
}
function decodePayload(jwt: string): Record<string, unknown> | null {
  try {
    return JSON.parse(atob(jwt.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/"))) as Record<string, unknown>;
  } catch {
    return null;
  }
}
export function getRole(): string | null {
  return tokenRole;
}
export function hasScope(_scope: string): boolean {
  // The server enforces scopes; the client only grooms the UI by role.
  return token !== null;
}
export function isAdmin(): boolean {
  return tokenRole === "Admin";
}
export function canWriteRules(): boolean {
  return tokenRole === "Admin" || tokenRole === "Operator";
}

export class ApiError extends Error {}

async function login(username: string, password: string): Promise<void> {
  const res = await fetch("/token", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) throw new ApiError("Invalid username or password");
  const data = (await res.json()) as { access_token: string };
  // decode role from the JWT payload (no signature check here; the server validated it)
  const role = decodeRole(data.access_token);
  setToken(data.access_token, role);
}

function decodeRole(jwt: string): string | null {
  try {
    const payload = JSON.parse(atob(jwt.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/"))) as Record<string, unknown>;
    const role =
      (payload["role"] as string) ??
      (payload["http://schemas.microsoft.com/ws/2008/06/identity/claims/role"] as string) ??
      null;
    return role;
  } catch {
    return null;
  }
}

export const auth = { login };

export async function gql<T>(query: string, variables?: Record<string, unknown>): Promise<T> {
  const res = await fetch("/graphql", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ query, variables }),
  });
  if (res.status === 401) {
    setToken(null);           // the session ended: back to the sign-in page
    throw new ApiError("Your session has ended. Sign in again.");
  }
  if (!res.ok && !res.headers.get("content-type")?.includes("json")) throw new ApiError(`Request failed (${res.status})`);
  const json = (await res.json()) as { data?: T; errors?: { message: string }[] };
  if (json.errors?.length) throw new ApiError(json.errors[0]!.message);
  if (!json.data) throw new ApiError("No data returned");
  return json.data;
}

/** Subscribe to new messages over graphql-ws. Returns an unsubscribe function. */
export function subscribeMessages(onMessage: (m: Message) => void): () => void {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  // Browsers can't set an Authorization header on a WS upgrade, so pass the bearer in the query.
  const url = `${proto}://${location.host}/graphql${token ? `?access_token=${encodeURIComponent(token)}` : ""}`;
  const client = createClient({
    url,
    connectionParams: () => ({ authorization: token ? `Bearer ${token}` : "" }),
    retryAttempts: 10,
    shouldRetry: () => true,
  });
  const dispose = client.subscribe(
    { query: `subscription { messageAdded { id receivedAt sourceIp hostname facility severity appName eventId message } }` },
    {
      next: (payload) => {
        const data = payload.data as { messageAdded: Message } | undefined;
        if (data?.messageAdded) onMessage(data.messageAdded);
      },
      error: () => { /* reconnect handled by client */ },
      complete: () => {},
    },
  );
  return () => {
    dispose();
    void client.dispose();
  };
}

/** Operators and admins can acknowledge alerts and sign off weekly packets (the server checks too). */
export function canAct(): boolean {
  return tokenRole === "Admin" || tokenRole === "Operator";
}

/** Fetch a report file with the bearer token (files are not public). */
export async function fetchFile(path: string): Promise<Blob> {
  const res = await fetch(path, { headers: token ? { authorization: `Bearer ${token}` } : {} });
  if (res.status === 401) { setToken(null); throw new ApiError("Your session has ended. Sign in again."); }
  if (!res.ok) throw new ApiError(res.status === 404 ? "That file is no longer in the reports folder" : `Download failed (${res.status})`);
  return res.blob();
}

/** Save a blob as a file in the browser's downloads. */
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
