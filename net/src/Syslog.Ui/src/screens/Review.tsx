import { useEffect, useMemo, useRef, useState } from "react";
import { canAct, fetchFile, gql, saveBlob } from "../api/client";
import type { Report } from "../api/types";
import { Nist, Term } from "../components/Tip";
import { parseCsv, toCsv } from "../lib/csv";
import { dt } from "../state/prefs";
import { Pivot, useUi } from "../state/Ui";
import { ALERT_SEV } from "./Alerts";

// The guided weekly review: four steps through the packet (integrity, collection gaps, each
// finding with the action taken, sign-off). Progress is kept on the server as you go, so it can be
// left and picked up again, by the same person or another reviewer.

interface Mark { ok?: boolean; note?: string; }
interface State { step: number; integrity?: Mark; gaps: Record<string, Mark>; items: Record<string, Mark>; note: string; }
const EMPTY: State = { step: 0, gaps: {}, items: {}, note: "" };
const STEPS = ["Log integrity", "Collection gaps", "Findings", "Sign off"];
type Row = Record<string, string>;
const keyOf = (r: Row) => `${r.when_local}|${r.system}|${r.account}|${r.source}|${r.what_happened}`;

export function Review({ report, onClose, onSigned }: { report: Report; onClose: () => void; onSigned: () => void }) {
  const ui = useUi();
  const [state, setState] = useState<State>(EMPTY);
  const [items, setItems] = useState<Row[] | null>(null);
  const [gaps, setGaps] = useState<Row[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<{ by: string; at: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [onlyOpen, setOnlyOpen] = useState(false);
  const loaded = useRef(false);
  const signed = !!report.review;
  const editable = canAct() && !signed;
  const file = (prefix: string) => report.files.find((f) => f.name.startsWith(prefix) && f.name.endsWith(".csv"))?.name;

  useEffect(() => {
    let live = true;
    loaded.current = false;
    (async () => {
      try {
        const [p, li, cov] = await Promise.all([
          gql<{ reviewProgress: { by: string; updated: string; state: string } | null }>(`query($p:LocalDate!){ reviewProgress(periodStart:$p){ by updated state } }`, { p: report.periodStart }),
          file("logbook_items") ? fetchFile(`/files/reports/weekly/${file("logbook_items")}`).then((b) => b.text()) : Promise.resolve(""),
          file("coverage") ? fetchFile(`/files/reports/weekly/${file("coverage")}`).then((b) => b.text()) : Promise.resolve(""),
        ]);
        if (!live) return;
        setItems(parseCsv(li));
        setGaps(parseCsv(cov).filter((r) => Number(r.longest_gap_hours) >= 12));
        if (p.reviewProgress) {
          try { setState({ ...EMPTY, ...(JSON.parse(p.reviewProgress.state) as State) }); } catch { setState(EMPTY); }
          setSaved({ by: p.reviewProgress.by, at: p.reviewProgress.updated });
        } else setState(EMPTY);
        loaded.current = true;
      } catch (e) {
        if (live) setError(e instanceof Error ? e.message : "Could not open the review");
      }
    })();
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report.periodStart]);

  // Keep progress on the server a moment after each change.
  useEffect(() => {
    if (!loaded.current || !editable) return;
    const t = setTimeout(() => {
      gql(`mutation($p:LocalDate!,$s:String!){ saveReviewProgress(periodStart:$p, state:$s) }`, { p: report.periodStart, s: JSON.stringify(state) })
        .then(() => setSaved({ by: "you", at: new Date().toISOString() })).catch((e: unknown) => setError(e instanceof Error ? e.message : "Progress could not be saved"));
    }, 1200);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state]);

  const mark = (group: "gaps" | "items", key: string, patch: Mark) => setState((s) => ({ ...s, [group]: { ...s[group], [key]: { ...s[group][key], ...patch } } }));
  const doneItems = items?.filter((r) => state.items[keyOf(r)]?.ok).length ?? 0;
  const doneGaps = gaps?.filter((r) => state.gaps[r.source_ip!]?.ok).length ?? 0;
  const stepDone = [!!state.integrity?.ok, !!gaps && doneGaps === gaps.length, !!items && doneItems === items.length, signed];
  const problems = /(\d+) integrity problems/.exec(report.summary ?? "")?.[1];
  const shownItems = useMemo(() => (items ?? []).filter((r) => !onlyOpen || !state.items[keyOf(r)]?.ok), [items, onlyOpen, state.items]);

  function actionsCsv() {
    const head = ["when_local", "system", "account", "source", "what_happened", "count", "severity", "nist", "action_taken", "reviewed"];
    const rows = (items ?? []).map((r) => [r.when_local, r.system, r.account, r.source, r.what_happened, r.count, r.severity, r.nist, state.items[keyOf(r)]?.note ?? "", state.items[keyOf(r)]?.ok ? "yes" : "no"]);
    saveBlob(new Blob([toCsv(head, rows)], { type: "text/csv" }), `logbook_items_with_actions_${report.periodStart}.csv`);
  }
  async function sign() {
    setBusy(true);
    try {
      // The sign-off note carries the reviewer's note and every action taken, so they are in the audit record.
      const actions = (items ?? []).filter((r) => state.items[keyOf(r)]?.note?.trim()).map((r) => `${r.system}${r.account ? "/" + r.account : ""}: ${state.items[keyOf(r)]!.note!.trim()}`);
      const gapNotes = (gaps ?? []).filter((r) => state.gaps[r.source_ip!]?.note?.trim()).map((r) => `gap ${r.host}: ${state.gaps[r.source_ip!]!.note!.trim()}`);
      let note = [state.note.trim(), `Guided review: ${doneItems} of ${items?.length ?? 0} findings and ${doneGaps} of ${gaps?.length ?? 0} gaps checked.`, ...actions, ...gapNotes].filter(Boolean).join(" | ");
      if (note.length > 3800) note = note.slice(0, 3800) + " … (full list in the downloaded logbook items)";
      await gql(`mutation($p:LocalDate!,$n:String){ signReport(periodStart:$p, note:$n) }`, { p: report.periodStart, n: note });
      ui.toast(`Week of ${report.periodStart} signed off.`);
      onSigned();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Sign-off failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="h-full flex flex-col bg-bg">
      <div className="shrink-0 flex items-center gap-2 px-3 h-12 border-b border-edge">
        <span className="font-semibold">Guided review · week of {report.periodStart}</span>
        <span className="text-dim text-[12px]">{signed ? "already signed off: read-only" : !canAct() ? "read-only: operators and admins review" : saved ? `progress saved ${dt(saved.at)}${saved.by !== "you" ? ` (${saved.by})` : ""}` : "progress is saved as you go"}</span>
        <span className="flex-1" />
        <button className="btn" onClick={onClose}>Back to the report</button>
      </div>
      <ol className="shrink-0 flex gap-1 px-3 py-2 border-b border-edge text-[12px]">
        {STEPS.map((s, i) => (
          <li key={s}>
            <button className={`tab ${state.step === i ? "tab-active" : ""}`} aria-current={state.step === i ? "step" : undefined} onClick={() => setState({ ...state, step: i })}>
              <span className={`inline-flex items-center justify-center w-5 h-5 rounded-full mr-2 text-[11px] ${stepDone[i] ? "bg-ok text-white" : "bg-edge"}`}>{stepDone[i] ? "✓" : i + 1}</span>{s}
              {i === 1 && gaps ? <span className="text-dim ml-1">{doneGaps}/{gaps.length}</span> : null}
              {i === 2 && items ? <span className="text-dim ml-1">{doneItems}/{items.length}</span> : null}
            </button>
          </li>
        ))}
      </ol>
      {error && <div className="mx-3 mt-2 p-2 rounded border border-danger/40 bg-danger/10 text-danger text-[12px]">{error}</div>}

      <div className="flex-1 overflow-auto p-4 text-[12px]">
        {!items || !gaps ? <div className="text-dim">Opening the packet…</div> : (
          <div className="max-w-5xl space-y-3">
            {state.step === 0 && (
              <>
                <h2 className="text-[14px] font-semibold">1. Were the stored logs intact?</h2>
                <p className="text-dim">Witness checks the <Term k="integrity">hash chain</Term> of every batch stored in the week. A problem here means stored logs were altered or lost, and comes before anything else.</p>
                <div className={`card p-3 ${problems && problems !== "0" ? "border-danger/60" : ""}`}>
                  <div className="text-[13px]">{report.summary ?? "No summary was recorded for this packet: read the Log integrity line of the logbook entry in the report."}</div>
                  {problems && problems !== "0" && <div className="text-danger mt-1">Integrity problems were found. Open the report's integrity section, and do not sign off until they are explained.</div>}
                </div>
                <Check label="I have checked the integrity result" mark={state.integrity} disabled={!editable} onChange={(m) => setState({ ...state, integrity: { ...state.integrity, ...m } })} placeholder="Note (only needed if there was a problem)" />
              </>
            )}
            {state.step === 1 && (
              <>
                <h2 className="text-[14px] font-semibold">2. Did every system keep sending?</h2>
                <div className="flex flex-wrap items-center gap-3">
                  <p className="text-dim flex-1">Senders with a gap of 12 hours or more in the week. A gap means events on that system in that time were not collected.</p>
                  {editable && gaps.length > 3 && (
                    <button className="btn" onClick={() => setState((s) => ({ ...s, gaps: { ...s.gaps, ...Object.fromEntries(gaps.map((g) => [g.source_ip!, { ...s.gaps[g.source_ip!], ok: true }])) } }))}>Mark all as explained</button>
                  )}
                </div>
                {gaps.length === 0 ? <div className="card p-3 text-ok">No sender had a gap of 12 hours or more.</div> : gaps.map((g) => (
                  <div key={g.source_ip} className="card p-3 space-y-2">
                    <div><b>{g.host}</b> <Pivot kind="ip" value={g.source_ip} className="font-mono text-dim" /> · longest gap <b>{g.longest_gap_hours} hours</b></div>
                    <Check label="Explained" mark={state.gaps[g.source_ip!]} disabled={!editable} onChange={(m) => mark("gaps", g.source_ip!, m)} placeholder="Why (planned shutdown, network work, decommissioned…)" />
                  </div>
                ))}
              </>
            )}
            {state.step === 2 && (
              <>
                <div className="flex flex-wrap items-center gap-3">
                  <h2 className="text-[14px] font-semibold">3. Go through the findings</h2>
                  <span className="text-dim">{doneItems} of {items.length} reviewed</span>
                  <span className="flex-1" />
                  <label className="flex items-center gap-1.5 text-dim"><input type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} /> Only those still to review</label>
                  {editable && <button className="btn" onClick={() => setState((s) => ({ ...s, items: { ...s.items, ...Object.fromEntries(items.filter((r) => r.severity === "low").map((r) => [keyOf(r), { ...s.items[keyOf(r)], ok: true }])) } }))}>Mark all low as reviewed</button>}
                </div>
                <div className="h-1.5 rounded bg-panel2 overflow-hidden"><div className="h-full bg-ok" style={{ width: `${items.length ? (doneItems / items.length) * 100 : 100}%` }} /></div>
                {items.length === 0 && <div className="card p-3 text-ok">The week had no findings.</div>}
                {shownItems.map((r) => {
                  const k = keyOf(r), m = state.items[k];
                  return (
                    <div key={k} className={`card p-3 space-y-2 ${m?.ok ? "opacity-70" : ""}`}>
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className={`sev ${ALERT_SEV[r.severity ?? ""] ?? ALERT_SEV.low!}`}>{r.severity}</span>
                        <span className="font-semibold">{r.what_happened}</span>
                      </div>
                      <div className="text-dim">
                        {r.when_local} · <Pivot kind="host" value={r.system} className="text-ink" />
                        {r.account ? <> · account <Pivot kind="account" value={r.account} className="text-ink" /></> : null}
                        {r.source ? <> · from <Pivot kind="ip" value={r.source} className="text-ink" /></> : null}
                        {" · "}<Nist codes={[r.nist ?? ""]} />
                      </div>
                      <Check label="Reviewed" mark={m} disabled={!editable} onChange={(x) => mark("items", k, x)} placeholder="Action taken (who was asked, what was found, ticket number)" />
                    </div>
                  );
                })}
              </>
            )}
            {state.step === 3 && (
              <>
                <h2 className="text-[14px] font-semibold">4. Sign off</h2>
                <div className="card p-3 space-y-1">
                  <Line ok={stepDone[0]!} text="Log integrity checked" />
                  <Line ok={stepDone[1]!} text={`Collection gaps explained (${doneGaps} of ${gaps.length})`} />
                  <Line ok={stepDone[2]!} text={`Findings reviewed (${doneItems} of ${items.length})`} />
                </div>
                {signed ? (
                  <div className="rounded border border-ok/40 bg-ok/10 p-3">Signed off by <b>{report.review!.reviewedBy}</b> on {dt(report.review!.reviewedAt)}{report.review!.note ? <div className="text-dim mt-1 break-words">{report.review!.note}</div> : null}</div>
                ) : editable ? (
                  <>
                    <textarea className="input w-full h-20 py-1" placeholder="Overall note (optional)" value={state.note} onChange={(e) => setState({ ...state, note: e.target.value })} aria-label="Overall note" />
                    <p className="text-dim">The <Term k="sign-off">sign-off</Term> record will hold this note and every action you wrote, under your console name. It cannot be changed afterwards.</p>
                    {!(stepDone[0] && stepDone[1] && stepDone[2]) && <div className="text-warn">Some steps are not finished. You can still sign off; the record will say how many were checked.</div>}
                  </>
                ) : null}
                <div className="flex gap-2">
                  {editable && <button className="btn btn-primary" disabled={busy} onClick={() => void sign()}>Sign off this week</button>}
                  <button className="btn" onClick={actionsCsv}>↓ Logbook items with the actions taken (CSV)</button>
                </div>
              </>
            )}
            <div className="flex gap-2 pt-2">
              {state.step > 0 && <button className="btn" onClick={() => setState({ ...state, step: state.step - 1 })}>← {STEPS[state.step - 1]}</button>}
              {state.step < 3 && <button className="btn btn-primary" onClick={() => setState({ ...state, step: state.step + 1 })}>Next: {STEPS[state.step + 1]} →</button>}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Check({ label, mark, onChange, placeholder, disabled }: { label: string; mark: Mark | undefined; onChange: (m: Mark) => void; placeholder: string; disabled: boolean }) {
  return (
    <div className="flex items-center gap-3">
      <label className="flex items-center gap-1.5 shrink-0"><input type="checkbox" disabled={disabled} checked={!!mark?.ok} onChange={(e) => onChange({ ok: e.target.checked })} /> {label}</label>
      <input className="input flex-1" disabled={disabled} placeholder={placeholder} value={mark?.note ?? ""} onChange={(e) => onChange({ note: e.target.value })} aria-label={placeholder} />
    </div>
  );
}
function Line({ ok, text }: { ok: boolean; text: string }) {
  return <div className="flex items-center gap-2"><span className={`inline-flex items-center justify-center w-4 h-4 rounded-full text-[10px] ${ok ? "bg-ok text-white" : "bg-edge"}`}>{ok ? "✓" : ""}</span>{text}</div>;
}
