import { useRef, useState } from "react";
import { dt } from "../state/prefs";

/** Matches over time. Drag across the bars to zoom the search into that period. */
export function Histogram({ from, bucketSeconds, counts, onZoom }: {
  from: string; bucketSeconds: number; counts: number[]; onZoom: (fromIso: string, toIso: string) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [drag, setDrag] = useState<{ a: number; b: number } | null>(null);
  const max = Math.max(1, ...counts);
  const t0 = new Date(from).getTime();
  const at = (i: number) => new Date(t0 + i * bucketSeconds * 1000).toISOString();
  const index = (clientX: number) => {
    const r = box.current!.getBoundingClientRect();
    return Math.max(0, Math.min(counts.length - 1, Math.floor(((clientX - r.left) / r.width) * counts.length)));
  };
  const width = bucketSeconds >= 86400 ? "day" : bucketSeconds >= 3600 ? `${bucketSeconds / 3600} h` : `${bucketSeconds / 60} min`;
  const lo = drag ? Math.min(drag.a, drag.b) : -1, hi = drag ? Math.max(drag.a, drag.b) : -1;
  return (
    <div className="shrink-0 px-3 pt-2 pb-1 border-b border-edge select-none">
      <div ref={box} className="relative flex items-end gap-px h-12 cursor-crosshair" role="img"
        aria-label={`Matches over time, one bar per ${width}, busiest ${max}`}
        onMouseDown={(e) => { const i = index(e.clientX); setDrag({ a: i, b: i }); }}
        onMouseMove={(e) => { if (drag) setDrag({ a: drag.a, b: index(e.clientX) }); }}
        onMouseLeave={() => setDrag(null)}
        onMouseUp={() => {
          if (drag && hi > lo) onZoom(at(lo), at(hi + 1));
          setDrag(null);
        }}>
        {counts.map((v, i) => (
          <div key={i} className="flex-1 min-w-0 h-full flex items-end" title={`${dt(at(i))}  ${v.toLocaleString()}`}>
            <div className={`w-full rounded-t-sm ${i >= lo && i <= hi ? "bg-warn" : v === 0 ? "bg-edge" : "bg-accent"}`} style={{ height: v === 0 ? "1px" : `${Math.max(6, (v / max) * 100)}%` }} />
          </div>
        ))}
      </div>
      <div className="flex justify-between text-dim text-[11px] mt-0.5">
        <span>{dt(at(0))}</span>
        <span>{drag && hi > lo ? `${dt(at(lo))} to ${dt(at(hi + 1))}: release to zoom in` : `one bar per ${width} · busiest ${max.toLocaleString()} · drag across to zoom in`}</span>
        <span>{dt(at(counts.length))}</span>
      </div>
    </div>
  );
}
