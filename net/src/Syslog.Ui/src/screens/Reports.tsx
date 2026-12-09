import { useEffect, useState } from "react";
import { canAct, fetchFile, gql, saveBlob } from "../api/client";
import type { Report } from "../api/types";
import { StateSlot } from "../components/StateSlot";
import { dt } from "../state/prefs";

/**
 * The saved report is never changed (its SHA-256 is on record), so a packet made before its sign-off has
 * blank "Reviewed by" and "Date reviewed" lines. On screen only, those are filled from the sign-off record.
 */
function withReview(html: string, r: Report): string {
  if (!r.review) return html;
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const mark = ' <span style="color:#6b7280">(from the sign-off record)</span>';
  const fill = (label: string, value: string) => {
    html = html.replace(new RegExp(`(<th[^>]*>${label}</th><td>)(</td>)`), `$1${esc(value)}${mark}$2`);
  };
  fill("Reviewed by", r.review.reviewedBy);
  fill("Date reviewed", dt(r.review.reviewedAt));
  if (r.review.note) fill("Actions taken", r.review.note);
  return html;
}

const FIELDS = "job periodStart periodEnd status finishedAt sha256 emailed error summary files { name bytes } review { reviewedAt reviewedBy note }";

export function Reports() {
  const [job, setJob] = useState<"weekly" | "daily">("weekly");
  const [rows, setRows] = useState<Report[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sel, setSel] = useState<Report | null>(null);
  const [html, setHtml] = useState<string | null>(null);
  const [viewing, setViewing] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);

  async function load(keep?: string) {
    setLoading(true);
    setError(null);
    try {
      const d = await gql<{ reports: Report[] }>(`query($j:String!){ reports(job:$j, first:60){ ${FIELDS} } }`, { j: job });
      setRows(d.reports);
      const next = d.reports.find((r) => r.periodStart === keep) ?? d.reports[0] ?? null;
      pick(next);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load reports");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [job]);

  function pick(r: Report | null) {
    setSel(r);
    setHtml(null);
    setViewing(null);
    setNote("");
    setFileError(null);
    const page = r?.files.find((f) => f.name.endsWith(".html"));
    if (r && page) void view(r, page.name);
  }

  async function view(r: Report, name: string) {
    try {
      const b = await fetchFile(`/files/reports/${r.job}/${encodeURIComponent(name)}`);
      setHtml(withReview(await b.text(), r));
      setViewing(name);
    } catch (e) {
      setFileError(e instanceof Error ? e.message : "Could not open the report");
    }
  }
  async function download(r: Report, name: string) {
    try {
      saveBlob(await fetchFile(`/files/reports/${r.job}/${encodeURIComponent(name)}`), name);
    } catch (e) {
      setFileError(e instanceof Error ? e.message : "Download failed");
    }
  }
  async function sign(r: Report) {
    setBusy(true);
    try {
      await gql(`mutation($p:LocalDate!,$n:String){ signReport(periodStart:$p, note:$n) }`, { p: r.periodStart, n: note.trim() || null });
      await load(r.periodStart);
    } catch (e) {
      setFileError(e instanceof Error ? e.message : "Sign-off failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="h-full flex">
      <div className="w-[340px] shrink-0 border-r border-edge flex flex-col">
        <div className="shrink-0 flex items-center gap-2 px-3 h-14 border-b border-edge">
          <div className="tabs">
            <button className={`tab ${job === "weekly" ? "tab-active" : ""}`} onClick={() => setJob("weekly")}>Weekly packets</button>
            <button className={`tab ${job === "daily" ? "tab-active" : ""}`} onClick={() => setJob("daily")}>Daily</button>
          </div>
        </div>
        <StateSlot loading={loading} error={error} empty={!loading && rows.length === 0} onRetry={() => void load()}>
          {!loading && rows.length === 0 ? "No reports yet." : null}
          <div className="flex-1 overflow-auto">
            {rows.map((r) => (
              <button key={r.periodStart} onClick={() => pick(r)}
                className={`w-full text-left px-3 py-2 border-b border-edge/60 text-[12px] hover:bg-panel2 ${sel?.periodStart === r.periodStart ? "bg-panel2" : ""}`}>
                <div className="flex items-center gap-2">
                  <span className="font-semibold">{job === "weekly" ? `Week of ${r.periodStart}` : r.periodStart}</span>
                  <span className="flex-1" />
                  {job === "weekly" && (r.review
                    ? <span className="sev bg-ok/20 text-ok">signed</span>
                    : r.status === "done" ? <span className="sev bg-warn/20 text-warn">needs sign-off</span> : null)}
                  {r.status !== "done" && <span className={`sev ${r.status === "failed" ? "bg-danger/20 text-danger" : "bg-panel2 text-dim"}`}>{r.status}</span>}
                </div>
                <div className="text-dim mt-0.5">{r.periodStart} to {r.periodEnd}{r.summary ? ` · ${r.summary}` : ""}</div>
              </button>
            ))}
          </div>
        </StateSlot>
      </div>

      <div className="flex-1 min-w-0 flex flex-col">
        {sel ? (
          <>
            <div className="shrink-0 border-b border-edge px-3 py-2 text-[12px] space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                {sel.files.map((f) => (
                  <button key={f.name} className={`btn ${viewing === f.name ? "border-accent" : ""}`}
                    onClick={() => void (f.name.endsWith(".html") ? view(sel, f.name) : download(sel, f.name))}
                    title={f.name.endsWith(".html") ? "Show here" : "Download"}>
                    {f.name.endsWith(".html") ? "View" : "↓"} {f.name}
                    <span className="text-dim">{(f.bytes / 1024).toFixed(0)} KB</span>
                  </button>
                ))}
                {html && viewing && (
                  <button className="btn" onClick={() => void download(sel, viewing)}>↓ Save page</button>
                )}
              </div>
              {sel.error && <div className="text-danger">{sel.error}</div>}
              {fileError && <div className="text-danger">{fileError}</div>}
              {sel.job === "weekly" && (sel.review ? (
                <div className="rounded border border-ok/40 bg-ok/10 px-2 py-1.5">
                  Signed off by <b>{sel.review.reviewedBy}</b> on {dt(sel.review.reviewedAt)}
                  {sel.review.note ? <span className="text-dim"> · {sel.review.note}</span> : null}
                </div>
              ) : sel.status === "done" && canAct() ? (
                <div className="flex items-center gap-2">
                  <input className="input flex-1" placeholder="Sign-off note (optional): what was checked, follow-ups" value={note} onChange={(e) => setNote(e.target.value)} />
                  <button className="btn btn-primary" disabled={busy} onClick={() => void sign(sel)}>Sign off this week</button>
                </div>
              ) : sel.status === "done" ? <div className="text-warn">Waiting for an operator or admin to sign off.</div> : null)}
              {sel.sha256 && <div className="text-dim font-mono truncate" title="SHA-256 of the report page">SHA-256 {sel.sha256}</div>}
            </div>
            <div className="flex-1 min-h-0 bg-white">
              {html ? (
                <iframe title="Report" sandbox="" srcDoc={html} className="w-full h-full border-0" />
              ) : (
                <div className="p-10 text-center text-dim text-[12px] bg-bg h-full">{sel.files.length ? "Choose a file above." : "This run has no files."}</div>
              )}
            </div>
          </>
        ) : (
          <div className="p-10 text-center text-dim text-[12px]">Select a report.</div>
        )}
      </div>
    </div>
  );
}
