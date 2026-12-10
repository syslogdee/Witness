import { useEffect, useMemo, useRef, useState } from "react";
import { gql } from "../api/client";
import { MESSAGE_FIELDS, SEVERITY_LABELS, shownSeverity, type Message } from "../api/types";
import { explain, facilityName } from "../lib/explain";
import { formatMessage } from "../lib/format";
import { useAliases } from "../state/Aliases";
import { dt, tm } from "../state/prefs";
import { Pivot } from "../state/Ui";
import { Highlight, usePanelFocus } from "./Table";
import { Nist } from "./Tip";

interface RuleHit { ruleId: string; title: string; severity: string; note: string | null; nist: string[]; }
const SEV_DOT: Record<string, string> = { high: "bg-red-600", medium: "bg-amber-500", low: "bg-slate-500" };

/** The side panel for one message: what it means in words, its fields, the full text, what the sender sent around it, and a jump to Search. */
export function MessageDetail({ m, onClose, onSearchSender, phrase }: { m: Message; onClose: () => void; onSearchSender?: (ip: string) => void; phrase?: string | null }) {
  const panel = usePanelFocus();
  const { nameOf } = useAliases();
  const [ctx, setCtx] = useState<Message[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [rules, setRules] = useState<RuleHit[] | null>(null);
  const [original, setOriginal] = useState(() => { try { return localStorage.getItem("witness.message.original") === "1"; } catch { return false; } });
  const shown = useMemo(() => formatMessage(m.message), [m.message]);
  const showOriginal = (v: boolean) => { setOriginal(v); try { localStorage.setItem("witness.message.original", v ? "1" : "0"); } catch { /* per-browser preference only */ } };
  const close = useRef(onClose);
  close.current = onClose;
  const what = useMemo(() => explain(m.message, m.eventId), [m.message, m.eventId]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") close.current(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  useEffect(() => {
    setCtx(null); setErr(null); setCopied(false); setRules(null);
    // Which watchlist rules this message matches (viewers without access to the watchlist simply do not see this).
    let live = true;
    gql<{ testWatchlist: { hits: RuleHit[] } }>(`query($m:String!,$e:Int,$s:String){ testWatchlist(message:$m, eventId:$e, sourceIp:$s){ hits { ruleId title severity note nist } } }`,
      { m: m.message, e: m.eventId, s: m.sourceIp }).then((d) => { if (live) setRules(d.testWatchlist.hits); }).catch(() => {});
    return () => { live = false; };
  }, [m.id, m.message, m.eventId, m.sourceIp]);

  async function context() {
    if (!m.sourceIp) return;
    try {
      const d = await gql<{ messagesAround: Message[] }>(
        `query($i:Long!,$t:DateTime!,$s:String!){ messagesAround(id:$i, receivedAt:$t, sourceIp:$s, each:20){ ${MESSAGE_FIELDS} } }`,
        { i: Number(m.id), t: m.receivedAt, s: m.sourceIp });
      setCtx(d.messagesAround);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not load the surrounding messages");
    }
  }
  function copy() {
    void navigator.clipboard?.writeText(m.message).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }).catch(() => {});
  }
  const name = nameOf(m.sourceIp, m.hostname);
  return (
    <div className="fixed inset-0 z-20 flex justify-end bg-black/30" onClick={onClose}>
      <div className="w-[720px] max-w-full h-full bg-panel border-l border-edge overflow-auto" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Message" ref={panel} tabIndex={-1}>
        <div className="flex items-center justify-between px-4 h-12 border-b border-edge">
          <span className="font-semibold truncate">{name} · {dt(m.receivedAt)}</span>
          <button className="tab" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="p-4 space-y-3 text-[12px]">
          {what && (
            <div className="rounded border border-accent/40 bg-accent/10 p-3 space-y-2">
              <div className="text-[13px] font-semibold">{what.title}</div>
              {what.detail && <div>{what.detail}</div>}
              {what.check && <div className="text-dim">Worth checking: {what.check}</div>}
              {what.fields.length > 0 && (
                <div className="grid grid-cols-[minmax(120px,auto)_1fr] gap-x-3 gap-y-0.5 pt-1">
                  {what.fields.map((f, i) => (
                    <div key={i} className="contents">
                      <span className="text-dim">{f.label}</span>
                      <span className="font-mono break-all">
                        {f.kind ? <Pivot kind={f.kind} value={f.value} /> : f.value}
                        {f.note && <span className="font-sans text-dim"> ({f.note})</span>}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
          {rules && rules.length > 0 && (
            <div className="space-y-1">
              <div className="text-dim">On the watchlist</div>
              {rules.map((r) => (
                <div key={r.ruleId} className="flex gap-2 items-baseline">
                  <span className={`w-2 h-2 rounded-full shrink-0 translate-y-[1px] ${SEV_DOT[r.severity] ?? SEV_DOT.low}`} />
                  <span><b>{r.title}</b>{r.note ? <span className="text-dim"> · {r.note}</span> : null} <span className="text-dim">· <Nist codes={r.nist} /></span></span>
                </div>
              ))}
            </div>
          )}
          <div className="grid grid-cols-[90px_1fr] gap-y-1">
            <span className="text-dim">Sender</span><span className="font-mono">{name}{m.sourceIp && name !== m.sourceIp ? " (" : ""}<Pivot kind="ip" value={m.sourceIp} />{m.sourceIp && name !== m.sourceIp ? ")" : ""}</span>
            <span className="text-dim">Hostname</span><span className="font-mono"><Pivot kind="host" value={m.hostname}>{m.hostname ?? "—"}</Pivot></span>
            <span className="text-dim">Severity</span><span>{(() => {
              const { sev, note } = shownSeverity(m);
              if (sev === null) return "—";
              return <>{SEVERITY_LABELS[sev] ?? sev}{note && <span className="text-dim"> ({note})</span>}</>;
            })()} · facility {facilityName(m.facility)}</span>
            <span className="text-dim">Application</span><span className="font-mono">{m.appName ?? "—"}</span>
            <span className="text-dim">Event ID</span><span className="font-mono"><Pivot kind="event" value={m.eventId !== null ? String(m.eventId) : null}>{m.eventId ?? "—"}</Pivot></span>
            <span className="text-dim">Received</span><span className="font-mono">{dt(m.receivedAt)}</span>
          </div>
          <div className="bg-bg border border-edge rounded">
            <div className="flex items-center gap-1 px-2 h-8 border-b border-edge">
              <button className={`tab h-7 ${!original ? "tab-active" : ""}`} onClick={() => showOriginal(false)}>Laid out</button>
              <button className={`tab h-7 ${original ? "tab-active" : ""}`} onClick={() => showOriginal(true)}>Original text</button>
              <span className="flex-1" />
              {!original && shown.kind !== "text" && <span className="text-dim">{shown.kind === "windows" ? "Windows event" : shown.kind === "audit" ? "Linux audit record" : "Cisco message"}</span>}
            </div>
            {original || shown.kind === "text" ? (
              <pre className="whitespace-pre-wrap break-words p-2 font-mono"><Highlight text={m.message} phrase={phrase} /></pre>
            ) : (
              <div className="p-3 space-y-2">
                {shown.header.length > 0 && (
                  <div className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-0.5 pb-2 border-b border-edge/60">
                    {shown.header.map((h) => (
                      <div key={h.label} className="contents">
                        <span className="text-dim">{h.label}</span>
                        <span className="font-mono break-all">{h.pivot ? <Pivot kind={h.pivot} value={h.value} /> : <Highlight text={h.value} phrase={phrase} />}</span>
                      </div>
                    ))}
                  </div>
                )}
                <div className="space-y-0.5">
                  {shown.lines.map((l, i) =>
                    l.t === "head" ? <div key={i} className="font-semibold pt-1.5">{l.text}</div>
                    : l.t === "text" ? <div key={i} className={`leading-relaxed ${i > 0 ? "pt-1.5" : ""}`}><Highlight text={l.text} phrase={phrase} /></div>
                    : (
                      <div key={i} className="grid grid-cols-[230px_1fr] gap-x-3">
                        <span className={`text-dim ${l.indent ? "pl-4" : ""}`}>{l.label}</span>
                        <span className="font-mono break-all"><Highlight text={l.value} phrase={phrase} /></span>
                      </div>
                    ))}
                </div>
              </div>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn" onClick={copy}>{copied ? "Copied" : "Copy message"}</button>
            {m.sourceIp && ctx === null && <button className="btn" onClick={() => void context()}>Show what this sender sent around it</button>}
            {m.sourceIp && onSearchSender && <button className="btn" onClick={() => onSearchSender(m.sourceIp!)}>Search this sender</button>}
          </div>
          {err && <div className="text-danger">{err}</div>}
          {ctx && (
            <div>
              <div className="text-dim mb-1">20 messages before and after, from {m.sourceIp}</div>
              <div className="border border-edge rounded font-mono text-[11px]">
                {ctx.map((c) => (
                  <div key={c.id} className={`px-2 py-0.5 border-b border-edge/50 flex gap-2 ${c.id === m.id ? "bg-accent/20" : ""}`}>
                    <span className="text-dim shrink-0">{tm(c.receivedAt)}</span>
                    <span className="break-all">{c.message}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
