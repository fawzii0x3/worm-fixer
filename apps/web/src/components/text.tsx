import type * as React from "react";

import { cn } from "~/lib/utils";

/**
 * Renders text with `backticked` parts as inline code. The text comes from the scanner
 * and can quote attacker-controlled names, so it is only ever placed as text nodes.
 */
export function RichText({ text }: { text: string }) {
  return (
    <>
      {text.split("`").map((part, i) =>
        i % 2 === 1 ? (
          <code className="rounded-sm bg-accent px-1 py-px font-mono text-[0.8em]" key={i}>
            {part}
          </code>
        ) : (
          <span key={i}>{part}</span>
        ),
      )}
    </>
  );
}

export function Mono({ className, ...props }: React.ComponentProps<"span">) {
  return <span className={cn("selectable break-all font-mono text-xs", className)} {...props} />;
}

export function PageHeader({ title, children, actions }: { title: string; children?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <header className="mb-5 flex items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="font-semibold text-xl tracking-tight">{title}</h1>
        {children ? <p className="mt-1 max-w-2xl text-muted-foreground">{children}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </header>
  );
}

export function SectionTitle({ children, count, hint }: { children: React.ReactNode; count?: number; hint?: React.ReactNode }) {
  return (
    <div className="mt-6 mb-2 flex items-baseline gap-2">
      <h2 className="font-semibold text-sm">{children}</h2>
      {count !== undefined ? <span className="text-muted-foreground text-xs tabular-nums">{count}</span> : null}
      {hint ? <span className="text-muted-foreground text-xs">{hint}</span> : null}
    </div>
  );
}
