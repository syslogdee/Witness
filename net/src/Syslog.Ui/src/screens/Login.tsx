import { useState } from "react";
import { auth, getRole } from "../api/client";

export function Login({ onLogin }: { onLogin: (role: string) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await auth.login(username, password);
      onLogin(getRole() ?? "Viewer");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="h-full grid place-items-center">
      <div className="w-[360px]">
        <div className="text-center mb-6">
          <div className="inline-flex items-center gap-2 text-lg font-semibold">
            <span className="inline-block w-4 h-4 rounded bg-accent" /> Witness
          </div>
          <div className="text-dim text-[12px] mt-1">Syslog management</div>
        </div>
        <form onSubmit={submit} className="card p-5 space-y-3">
          <label className="block text-[12px] text-dim">
            Username
            <input
              className="input w-full mt-1"
              value={username}
              autoFocus
              onChange={(e) => setUsername(e.target.value)}
            />
          </label>
          <label className="block text-[12px] text-dim">
            Password
            <input
              className="input w-full mt-1"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <button className="btn btn-primary w-full justify-center" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <div className="h-4 text-[12px] text-danger">{error}</div>
        </form>
      </div>
    </div>
  );
}
