import type { ReactNode } from "react";
import { GLOSSARY, NIST } from "../lib/explain";

/** Text with an explanation that shows on hover or keyboard focus. */
export function Tip({ text, children, className = "" }: { text: string | undefined; children: ReactNode; className?: string }) {
  if (!text) return <>{children}</>;
  return (
    <span className={`relative group/tip inline-block cursor-help border-b border-dotted border-dim ${className}`} tabIndex={0}>
      {children}
      <span role="tooltip" className="pointer-events-none absolute z-30 left-0 top-full mt-1 w-64 card shadow-xl px-2 py-1.5 text-[11px] font-sans font-normal text-ink normal-case tracking-normal whitespace-normal
        hidden group-hover/tip:block group-focus/tip:block">{text}</span>
    </span>
  );
}

/** A console term ("overdue", "sign-off") with its meaning on hover. */
export function Term({ k, children }: { k: keyof typeof GLOSSARY | string; children?: ReactNode }) {
  return <Tip text={GLOSSARY[k]}>{children ?? k}</Tip>;
}

/** NIST control numbers, each with what it is about on hover. */
export function Nist({ codes }: { codes: string[] }) {
  return (
    <span className="inline-flex flex-wrap gap-x-2">
      {codes.flatMap((c) => c.split(/[\s,]+/)).filter(Boolean).map((c) => <Tip key={c} text={NIST[c] ?? NIST[c.replace(/\(.*\)$/, "")]} className="font-mono">{c}</Tip>)}
    </span>
  );
}
