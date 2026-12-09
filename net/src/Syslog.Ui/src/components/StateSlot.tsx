import type { ReactNode } from "react";
/** Shared empty / loading / error rendering so every screen behaves the same. */
export function StateSlot({
  loading,
  error,
  empty,
  onRetry,
  children,
}: {
  loading?: boolean;
  error?: string | null;
  empty?: boolean;
  onRetry?: () => void;
  children?: ReactNode;
}) {
  if (error) {
    return (
      <div className="m-4 p-3 rounded border border-danger/40 bg-danger/10 text-danger text-[12px] flex items-center gap-3">
        <span className="flex-1">{error}</span>
        {onRetry && <button className="btn" onClick={onRetry}>Retry</button>}
      </div>
    );
  }
  if (loading) {
    return (
      <div className="p-4 space-y-2">
        {Array.from({ length: 6 }).map((_, i) => (
          <div key={i} className="h-6 rounded bg-panel2 animate-pulse" style={{ opacity: 1 - i * 0.12 }} />
        ))}
      </div>
    );
  }
  if (empty) {
    return <div className="p-10 text-center text-dim text-[12px]">{children ?? "Nothing here yet."}</div>;
  }
  return <>{children}</>;
}
