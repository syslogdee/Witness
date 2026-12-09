import { useEffect, useState } from "react";
import { ApiError, canWriteRules, gql } from "../api/client";
import type { RouteAction, RouteCatalog, RouteCondition, RouteRule } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { ImportModal } from "./ImportModal";

const EMPTY_RULE: RouteRule = {
  id: "", name: "New rule", enabled: true, rank: 0, version: 0, conditions: [], actions: [],
};

export function Rules() {
  const [catalog, setCatalog] = useState<RouteCatalog | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState<RouteRule | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const writable = canWriteRules();
  const [routingOn, setRoutingOn] = useState<boolean | null>(null);
  useEffect(() => { gql<{ service: { routingEnabled: boolean } }>(`{ service { routingEnabled } }`).then((d) => setRoutingOn(d.service.routingEnabled)).catch(() => setRoutingOn(null)); }, []);

  async function load(select?: string) {
    setLoading(true);
    setError(null);
    try {
      const data = await gql<{ routes: RouteCatalog }>(
        `{ routes { total sha256 rules { id name enabled rank version conditions { field op values } actions { type host port protocol format path to subject url program arguments } } } }`,
      );
      setCatalog(data.routes);
      const id = select ?? selectedId ?? data.routes.rules[0]?.id ?? null;
      setSelectedId(id);
      setDraft(data.routes.rules.find((r) => r.id === id) ?? null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load rules");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); /* eslint-disable-next-line */ }, []);

  function select(id: string) {
    setSelectedId(id);
    setDraft(catalog?.rules.find((r) => r.id === id) ?? null);
  }

  async function toggleEnabled(r: RouteRule) {
    if (!writable) return;
    try {
      await gql(`mutation($id:String!,$e:Boolean!){ setRuleEnabled(id:$id, enabled:$e) }`, { id: r.id, e: !r.enabled });
      await load(r.id);
    } catch (e) { setError(msg(e)); }
  }

  async function remove(r: RouteRule) {
    if (!writable) return;
    if (!confirm(`Delete rule "${r.name}"?`)) return;
    try {
      await gql(`mutation($id:String!){ deleteRule(id:$id) }`, { id: r.id });
      setSelectedId(null);
      await load();
    } catch (e) { setError(msg(e)); }
  }

  async function save() {
    if (!draft || !writable) return;
    setSaving(true);
    setError(null);
    try {
      await gql(
        `mutation($rule:RouteRuleInput!,$v:Long){ upsertRule(rule:$rule, expectedVersion:$v){ id version } }`,
        { rule: { ...draft }, v: draft.version },
      );
      await load(draft.id);
    } catch (e) { setError(msg(e)); }
    finally { setSaving(false); }
  }

  function addRule() {
    const r: RouteRule = { ...EMPTY_RULE, id: "rule-" + Date.now().toString(36), rank: (catalog?.rules.length ?? 0) + 1 };
    setDraft(r);
    setSelectedId(null);
  }

  return (
    <div className="h-full flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
        <button className="btn btn-primary" disabled={!writable} onClick={addRule}>＋ New rule</button>
        <button className="btn" disabled={!writable} onClick={() => setImportOpen(true)}>⤓ Import Kiwi backup</button>
        <span className="flex-1" />
        <span className="text-[12px] text-dim">{catalog?.rules.length ?? 0} rules</span>
        {!writable && <span className="text-[12px] text-warn">read-only (needs Operator/Admin)</span>}
      </div>

      {routingOn === false && (
        <div className="shrink-0 px-3 py-2 text-[12px] border-b border-edge text-warn">
          Routing is switched off on this server, so none of these rules run. That is deliberate while Witness runs beside the old server.
          It is switched on in appsettings.json (Routing, Enabled) and takes a restart of the Witness service.
        </div>
      )}
      <StateSlot loading={loading} error={error} empty={!loading && (catalog?.rules.length ?? 0) === 0 && !draft} onRetry={() => void load()}>
        {!loading && (catalog?.rules.length ?? 0) === 0 && !draft ? (
          <div className="space-y-3">
            <div>No routing rules yet. Routing rules forward messages, write extra log files or run collectors; security alerts come from Audit rules, not from here.</div>
            {writable && (
              <div className="flex justify-center gap-2">
                <button className="btn btn-primary" onClick={addRule}>＋ New rule</button>
                <button className="btn" onClick={() => setImportOpen(true)}>⤓ Import Kiwi backup</button>
              </div>
            )}
          </div>
        ) : (
        <div className="flex-1 min-h-0 flex">
          {/* list */}
          <div className="w-[38%] shrink-0 border-r border-edge overflow-auto">
            {catalog?.rules.map((r) => (
              <div
                key={r.id}
                onClick={() => select(r.id)}
                className={`px-3 py-2 border-b border-edge/60 cursor-pointer flex items-center gap-2 ${selectedId === r.id ? "bg-panel2" : "hover:bg-panel2/60"}`}
              >
                <span className="text-dim text-[11px] w-6">{r.rank}</span>
                <span className={`w-2 h-2 rounded-full ${r.enabled ? "bg-ok" : "bg-edge"}`} />
                <span className="flex-1 truncate">{r.name}</span>
                <button
                  className="tab text-[11px]"
                  onClick={(e) => { e.stopPropagation(); void toggleEnabled(r); }}
                  disabled={!writable}
                >
                  {r.enabled ? "on" : "off"}
                </button>
              </div>
            ))}
          </div>

          {/* editor */}
          <div className="flex-1 min-w-0 overflow-auto p-4">
            {draft ? (
              <RuleEditor draft={draft} onChange={setDraft} onSave={save} onDelete={() => remove(draft)} saving={saving} writable={writable} isNew={!selectedId} />
            ) : (
              <div className="text-dim text-[12px] p-6">Select a rule to edit.</div>
            )}
          </div>
        </div>
        )}
      </StateSlot>

      {importOpen && (
        <ImportModal
          onClose={() => setImportOpen(false)}
          onImported={() => { setImportOpen(false); void load(); }}
        />
      )}
    </div>
  );
}

function RuleEditor({
  draft, onChange, onSave, onDelete, saving, writable, isNew,
}: {
  draft: RouteRule; onChange: (r: RouteRule) => void; onSave: () => void;
  onDelete: () => void; saving: boolean; writable: boolean; isNew: boolean;
}) {
  const set = (patch: Partial<RouteRule>) => onChange({ ...draft, ...patch });

  return (
    <div className="space-y-4 max-w-3xl">
      <div className="flex items-center gap-2">
        <input className="input flex-1" value={draft.name} onChange={(e) => set({ name: e.target.value })} disabled={!writable} />
        <label className="flex items-center gap-2 text-[12px] text-dim">
          rank <input className="input w-16" type="number" value={draft.rank} onChange={(e) => set({ rank: Number(e.target.value) })} disabled={!writable} />
        </label>
        <label className="flex items-center gap-2 text-[12px] text-dim">
          <input type="checkbox" checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} disabled={!writable} /> enabled
        </label>
        <button className="btn btn-primary" onClick={onSave} disabled={!writable || saving}>{saving ? "Saving…" : "Save"}</button>
        {!isNew && <button className="btn btn-danger" onClick={onDelete} disabled={!writable}>Delete</button>}
      </div>

      <Section title="Conditions (all must match)">
        {draft.conditions.map((c, i) => (
          <ConditionRow
            key={i}
            c={c}
            disabled={!writable}
            onChange={(nc) => set({ conditions: draft.conditions.map((x, j) => (j === i ? nc : x)) })}
            onRemove={() => set({ conditions: draft.conditions.filter((_, j) => j !== i) })}
          />
        ))}
        <button className="btn" disabled={!writable} onClick={() => set({ conditions: [...draft.conditions, { field: "message", op: "contains", values: [""] }] })}>＋ condition</button>
      </Section>

      <Section title="Actions (in order)">
        {draft.actions.map((a, i) => (
          <ActionRow
            key={i}
            a={a}
            disabled={!writable}
            onChange={(na) => set({ actions: draft.actions.map((x, j) => (j === i ? na : x)) })}
            onRemove={() => set({ actions: draft.actions.filter((_, j) => j !== i) })}
          />
        ))}
        <button className="btn" disabled={!writable} onClick={() => set({ actions: [...draft.actions, emptyAction("forward")] })}>＋ action</button>
      </Section>
    </div>
  );
}

const FIELDS = ["message", "hostname", "sourceip", "facility", "severity", "appname", "eventid", "msgid", "procid", "raw"];
const OPS = ["=", "!=", "contains", "!contains", "startswith", "endswith", "regex", ">", ">=", "<", "<="];

function ConditionRow({ c, onChange, onRemove, disabled }: { c: RouteCondition; onChange: (c: RouteCondition) => void; onRemove: () => void; disabled: boolean }) {
  return (
    <div className="flex items-center gap-2">
      <select className="input" value={c.field} onChange={(e) => onChange({ ...c, field: e.target.value })} disabled={disabled}>
        {FIELDS.map((f) => <option key={f} value={f}>{f}</option>)}
      </select>
      <select className="input w-28" value={c.op} onChange={(e) => onChange({ ...c, op: e.target.value })} disabled={disabled}>
        {OPS.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
      <input
        className="input flex-1"
        value={c.values.join(",")}
        onChange={(e) => onChange({ ...c, values: e.target.value.split(",").map((s) => s.trim()).filter(Boolean) })}
        disabled={disabled}
        placeholder="value(s), comma-separated"
      />
      <button className="tab" onClick={onRemove} disabled={disabled}>✕</button>
    </div>
  );
}

const ACTION_TYPES = ["forward", "logfile", "email", "webhook", "runprogram", "collect", "stop"];

function emptyAction(type: string): RouteAction {
  return { type, host: null, port: type === "forward" ? 514 : null, protocol: "udp", format: "raw", path: null, to: null, subject: null, url: null, program: null, arguments: null };
}

function ActionRow({ a, onChange, onRemove, disabled }: { a: RouteAction; onChange: (a: RouteAction) => void; onRemove: () => void; disabled: boolean }) {
  return (
    <div className="flex items-center gap-2">
      <select className="input w-32" value={a.type} onChange={(e) => onChange(emptyAction(e.target.value))} disabled={disabled}>
        {ACTION_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
      </select>
      {a.type === "forward" && (<>
        <input className="input w-40" placeholder="host" value={a.host ?? ""} onChange={(e) => onChange({ ...a, host: e.target.value })} disabled={disabled} />
        <input className="input w-20" placeholder="port" value={a.port ?? ""} onChange={(e) => onChange({ ...a, port: e.target.value ? Number(e.target.value) : null })} disabled={disabled} />
        <select className="input w-20" value={a.protocol ?? "udp"} onChange={(e) => onChange({ ...a, protocol: e.target.value })} disabled={disabled}>
          <option value="udp">udp</option><option value="tcp">tcp</option>
        </select>
      </>)}
      {a.type === "logfile" && <input className="input flex-1" placeholder="directory path" value={a.path ?? ""} onChange={(e) => onChange({ ...a, path: e.target.value })} disabled={disabled} />}
      {a.type === "email" && (<>
        <input className="input flex-1" placeholder="to (comma-separated)" value={a.to ?? ""} onChange={(e) => onChange({ ...a, to: e.target.value })} disabled={disabled} />
        <input className="input w-48" placeholder="subject" value={a.subject ?? ""} onChange={(e) => onChange({ ...a, subject: e.target.value })} disabled={disabled} />
      </>)}
      {a.type === "webhook" && <input className="input flex-1" placeholder="https://…" value={a.url ?? ""} onChange={(e) => onChange({ ...a, url: e.target.value })} disabled={disabled} />}
      {a.type === "runprogram" && (<>
        <input className="input flex-1" placeholder="program (must be allow-listed)" value={a.program ?? ""} onChange={(e) => onChange({ ...a, program: e.target.value })} disabled={disabled} />
        <input className="input w-40" placeholder="arguments" value={a.arguments ?? ""} onChange={(e) => onChange({ ...a, arguments: e.target.value })} disabled={disabled} />
      </>)}
      {a.type === "collect" && (<>
        <input className="input flex-1" placeholder="collector script (under collectors dir)" value={a.program ?? ""} onChange={(e) => onChange({ ...a, program: e.target.value })} disabled={disabled} />
        <input className="input w-48" placeholder="args, e.g. --eventid {eventid}" value={a.arguments ?? ""} onChange={(e) => onChange({ ...a, arguments: e.target.value })} disabled={disabled} />
      </>)}
      {a.type === "stop" && <span className="text-[12px] text-dim">halt further rules for matching messages</span>}
      <button className="tab" onClick={onRemove} disabled={disabled}>✕</button>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="card p-3 space-y-2">
      <div className="text-[12px] text-dim font-medium">{title}</div>
      {children}
    </div>
  );
}

function msg(e: unknown): string {
  const text = e instanceof ApiError ? e.message : e instanceof Error ? e.message : "Request failed";
  if (/changed by someone else/i.test(text)) {
    return "This rule was changed by someone else while you were editing. Reload to get the latest version.";
  }
  return text;
}
