import { useEffect, useRef, useState } from "react";
import { gql } from "../api/client";
import { MESSAGE_FIELDS, SEVERITY_LABELS, type Message } from "../api/types";
import { useAliases } from "../state/Aliases";
import { dt, tm } from "../state/prefs";
import { Highlight, usePanelFocus } from "./Table";

/** The side panel for one message: its fields, the full text, what the sender sent around it, and a jump to Search. */
export function MessageDetail({ m, onClose, onSearchSender, phrase }: { m: Message; onClose: () => void; onSearchSender?: (ip: string) => void; phrase?: string | null }) {
  const panel = usePanelFocus();
  const { nameOf } = useAliases();
  const [ctx, setCtx] = useState<Message[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") close.current(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  useEffect(() => { setCtx(null); setErr(null); setCopied(false); }, [m.id]);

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
          <div className="grid grid-cols-[90px_1fr] gap-y-1">
            <span className="text-dim">Sender</span><span className="font-mono">{name}{m.sourceIp && name !== m.sourceIp ? ` (${m.sourceIp})` : ""}</span>
            <span className="text-dim">Hostname</span><span className="font-mono">{m.hostname ?? "—"}</span>
            <span className="text-dim">Severity</span><span>{m.severity !== null ? SEVERITY_LABELS[m.severity] ?? m.severity : "—"}{m.facility !== null ? ` · facility ${m.facility}` : ""}</span>
            <span className="text-dim">Application</span><span className="font-mono">{m.appName ?? "—"}</span>
            <span className="text-dim">Event ID</span><span className="font-mono">{m.eventId ?? "—"}</span>
            <span className="text-dim">Received</span><span className="font-mono">{dt(m.receivedAt)}</span>
          </div>
          <pre className="whitespace-pre-wrap break-words bg-bg border border-edge rounded p-2 font-mono"><Highlight text={m.message} phrase={phrase} /></pre>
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
