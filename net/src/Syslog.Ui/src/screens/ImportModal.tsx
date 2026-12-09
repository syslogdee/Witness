import { useState } from "react";
import { gql } from "../api/client";
import type { ImportReport } from "../api/types";

function toBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      const s = String(r.result ?? "");
      resolve(s.slice(s.indexOf(",") + 1));
    };
    r.onerror = () => reject(r.error);
    r.readAsDataURL(file);
  });
}

export function ImportModal({ onClose, onImported }: { onClose: () => void; onImported: () => void }) {
  const [password, setPassword] = useState("");
  const [replace, setReplace] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ImportReport | null>(null);

  async function onFile(file: File) {
    setBusy(true);
    setError(null);
    try {
      const b64 = await toBase64(file);
      const data = await gql<{ importKiwiBackup: ImportReport }>(
        `mutation($b:String!,$p:String!,$r:Boolean!){ importKiwiBackup(backupBase64:$b, password:$p, replaceExisting:$r){ imported warningCount warnings } }`,
        { b: b64, p: password, r: replace },
      );
      setReport(data.importKiwiBackup);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Import failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-30 grid place-items-center bg-black/50" onClick={onClose}>
      <div className="w-[520px] card p-5 space-y-3" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">Import Kiwi backup</h2>
          <button className="tab" onClick={onClose}>✕</button>
        </div>
        <p className="text-[12px] text-dim">
          Choose a Kiwi Syslog Server NG configuration backup and provide its password. Rules are
          mapped best-effort; anything unsupported is listed below for manual review.
        </p>
        <label className="block text-[12px] text-dim">
          Backup password
          <input className="input w-full mt-1" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label className="flex items-center gap-2 text-[12px] text-dim">
          <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
          replace previously imported (kiwi-*) rules
        </label>

        <input
          type="file"
          className="text-[12px]"
          disabled={busy}
          onChange={(e) => { const f = e.target.files?.[0]; if (f) void onFile(f); }}
        />
        {busy && <div className="text-[12px] text-dim">Importing…</div>}
        {error && <div className="text-[12px] text-danger">{error}</div>}

        {report && (
          <div className="space-y-2">
            <div className="text-[12px]">
              Imported <b>{report.imported}</b> rule(s), {report.warningCount} warning(s).
            </div>
            {report.warnings.length > 0 && (
              <ul className="max-h-40 overflow-auto text-[11px] text-warn list-disc pl-5 space-y-0.5">
                {report.warnings.map((w, i) => <li key={i}>{w}</li>)}
              </ul>
            )}
            <button className="btn btn-primary" onClick={onImported}>Done</button>
          </div>
        )}
      </div>
    </div>
  );
}
