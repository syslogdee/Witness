/** A small bar chart (counts over time) in one colour, with a title on each bar for the exact value. */
export function Bars({ values, labels, height = 28, width = 84, className = "fill-accent" }: {
  values: number[]; labels?: string[]; height?: number; width?: number; className?: string;
}) {
  const max = Math.max(1, ...values);
  const w = width / Math.max(1, values.length);
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img"
      aria-label={values.map((v, i) => `${labels?.[i] ?? i}: ${v}`).join(", ")}>
      {values.map((v, i) => {
        const h = v === 0 ? 1 : Math.max(2, (v / max) * height);
        return (
          <rect key={i} x={i * w + 1} y={height - h} width={Math.max(1, w - 2)} height={h} rx={1}
            className={v === 0 ? "fill-edge" : className}>
            <title>{`${labels?.[i] ?? ""} ${v.toLocaleString()}`.trim()}</title>
          </rect>
        );
      })}
    </svg>
  );
}
