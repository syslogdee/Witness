import { useEffect, useState } from "react";
import { gql, isAdmin } from "../api/client";
import { ROLES, type User } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { SortTh, useSort } from "../components/Table";

export function Users() {
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<User | null>(null);
  const admin = isAdmin();
  const { sorted, sort, toggle: sortBy } = useSort(users, (u: User, k: "username" | "role" | "enabled") =>
    k === "username" ? u.username : k === "role" ? u.role : u.enabled ? 0 : 1);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const data = await gql<{ users: User[] }>(`{ users { username role enabled } }`);
      setUsers(data.users);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load users");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void load(); /* eslint-disable-next-line */ }, []);

  async function toggle(u: User) {
    try {
      setError(null);
      await gql(`mutation($u:String!,$e:Boolean!){ setUser(username:$u, enabled:$e){ username } }`, { u: u.username, e: !u.enabled });
      await load();
    } catch (e) { setError(e instanceof Error ? e.message : "Update failed"); }
  }

  async function remove(u: User) {
    if (!confirm(`Delete user "${u.username}"?`)) return;
    try {
      await gql(`mutation($u:String!){ deleteUser(username:$u) }`, { u: u.username });
      await load();
    } catch (e) { setError(e instanceof Error ? e.message : "Delete failed"); }
  }

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
        <button className="btn btn-primary" disabled={!admin} onClick={() => setEditing({ username: "", role: "Viewer", enabled: true })}>＋ Add user</button>
        <span className="flex-1" />
        <span className="text-[12px] text-dim">{users.length} users</span>
        {!admin && <span className="text-[12px] text-warn">Admins only</span>}
      </div>

      {error && users.length > 0 && <div className="mx-3 mt-2 p-2 rounded border border-danger/40 bg-danger/10 text-danger text-[12px]">{error}</div>}
      <StateSlot loading={loading} error={users.length === 0 ? error : null} empty={!loading && users.length === 0} onRetry={() => void load()}>
        {!loading && users.length === 0 ? "No users." : null}
        <div className="h-full overflow-auto">
          <table className="w-full text-[12px] border-collapse">
            <thead className="sticky top-0 bg-panel2 text-dim">
              <tr className="text-left">
                <SortTh k="username" sort={sort} toggle={sortBy}>username</SortTh>
                <SortTh k="role" sort={sort} toggle={sortBy} className="w-32">role</SortTh>
                <SortTh k="enabled" sort={sort} toggle={sortBy} className="w-28">enabled</SortTh>
                <th className="px-3 py-2 font-normal w-56">actions</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((u) => (
                <tr key={u.username} className="border-t border-edge/60 hover:bg-panel2/60">
                  <td className="px-3 py-2">{u.username}</td>
                  <td className="px-3 py-2">{u.role}</td>
                  <td className="px-3 py-2">
                    <span className={`inline-block w-2 h-2 rounded-full mr-2 ${u.enabled ? "bg-ok" : "bg-edge"}`} />
                    {u.enabled ? "on" : "off"}
                  </td>
                  <td className="px-3 py-2 flex gap-1">
                    <button className="tab" disabled={!admin} onClick={() => setEditing(u)}>Edit</button>
                    <button className="tab" disabled={!admin} onClick={() => void toggle(u)}>{u.enabled ? "Disable" : "Enable"}</button>
                    <button className="tab text-danger" disabled={!admin} onClick={() => void remove(u)}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </StateSlot>

      {editing && (
        <UserModal
          user={editing}
          isNew={!users.some((u) => u.username === editing.username)}
          onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); void load(); }}
        />
      )}
    </div>
  );
}

function UserModal({ user, isNew, onClose, onSaved }: { user: User; isNew: boolean; onClose: () => void; onSaved: () => void }) {
  const [username, setUsername] = useState(user.username);
  const [role, setRole] = useState<User["role"]>(user.role);
  const [enabled, setEnabled] = useState(user.enabled);
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      if (isNew && password.length < 12) { setError("The password must be at least 12 characters."); return; }
      if (!isNew && password && password.length < 12) { setError("The new password must be at least 12 characters."); return; }
      if (!isNew && !password) {
        // role and enabled only: the password stays as it is
        await gql(`mutation($u:String!,$r:UserRoleInput,$e:Boolean){ setUser(username:$u, role:$r, enabled:$e){ username } }`,
          { u: username, r: role.toUpperCase(), e: enabled });
      } else {
        await gql(
          `mutation($u:String!,$p:String!,$r:UserRoleInput!,$e:Boolean!){ upsertUser(username:$u,password:$p,role:$r,enabled:$e){ username } }`,
          { u: username.trim(), p: password, r: role.toUpperCase(), e: enabled },
        );
      }
      onSaved();
    } catch (e) { setError(e instanceof Error ? e.message : "Save failed"); }
    finally { setBusy(false); }
  }

  return (
    <div className="fixed inset-0 z-30 grid place-items-center bg-black/50" onClick={onClose}>
      <div className="w-[380px] card p-5 space-y-3" onClick={(e) => e.stopPropagation()}>
        <h2 className="font-semibold">{isNew ? "Add user" : "Edit user"}</h2>
        <label className="block text-[12px] text-dim">
          Username
          <input className="input w-full mt-1" value={username} disabled={!isNew} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="block text-[12px] text-dim">
          Role
          <select className="input w-full mt-1" value={role} onChange={(e) => setRole(e.target.value as User["role"])}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </label>
        <label className="block text-[12px] text-dim">
          {isNew ? "Password (12 characters or more)" : "New password (leave blank to keep the current one)"}
          <input className="input w-full mt-1" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label className="flex items-center gap-2 text-[12px] text-dim">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> enabled
        </label>
        {error && <div className="text-[12px] text-danger">{error}</div>}
        <div className="flex justify-end gap-2">
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={busy} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button>
        </div>
      </div>
    </div>
  );
}
