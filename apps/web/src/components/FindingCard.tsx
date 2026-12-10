import type { Finding, FindingActionId, Severity } from "@worm-fixer/contracts";
import { ChevronRight, CircleCheck, EyeOff } from "lucide-react";
import { useState } from "react";

import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import { Card } from "~/components/ui/card";
import { cn, tildify } from "~/lib/utils";

import { Mono, RichText } from "./text";

const SEVERITY: Record<Severity, { label: string; variant: "error" | "warning" | "secondary" }> = {
  high: { label: "High", variant: "error" },
  medium: { label: "Medium", variant: "warning" },
  low: { label: "Low", variant: "secondary" },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge variant={SEVERITY[severity].variant}>{SEVERITY[severity].label}</Badge>;
}

interface FindingCardProps {
  finding: Finding;
  home: string | null;
  /** "find" shows review actions only; "clean" adds the ones that change the machine. */
  mode: "find" | "clean";
  busy: boolean;
  onAction: (finding: Finding, action: FindingActionId) => void;
}

export function FindingCard({ finding, home, mode, busy, onAction }: FindingCardProps) {
  const [open, setOpen] = useState(finding.severity === "high" && mode === "find");
  const handled = finding.status !== "open";
  const where = finding.path ?? finding.repo;
  const actions = finding.actions.filter((a) => (mode === "clean" ? a.id !== "dismiss" : !a.destructive));

  return (
    <Card className={cn("overflow-hidden", handled && "opacity-72")}>
      <button
        aria-expanded={open}
        className="flex w-full cursor-pointer items-start gap-2.5 px-3.5 py-3 text-left outline-none focus-visible:bg-accent/50"
        onClick={() => setOpen((v) => !v)}
        type="button"
      >
        <ChevronRight className={cn("mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium">
              <RichText text={finding.title} />
            </span>
            <SeverityBadge severity={finding.severity} />
            {finding.status === "resolved" ? (
              <Badge variant="success">
                <CircleCheck /> Handled
              </Badge>
            ) : null}
            {finding.status === "dismissed" ? (
              <Badge variant="outline">
                <EyeOff /> Kept
              </Badge>
            ) : null}
          </div>
          {where ? <Mono className="mt-0.5 block text-muted-foreground">{tildify(where, home)}</Mono> : null}
        </div>
      </button>

      {open ? (
        <div className="border-t px-3.5 pt-3 pb-3.5 pl-10">
          <p className="selectable max-w-3xl text-muted-foreground">
            <RichText text={finding.detail} />
          </p>
          {finding.evidence.length > 0 ? (
            <dl className="mt-3 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
              {finding.evidence.map(([label, value]) => (
                <div className="contents" key={label}>
                  <dt className="text-muted-foreground text-xs leading-5">{label}</dt>
                  <dd>
                    <Mono>{tildify(value, home)}</Mono>
                  </dd>
                </div>
              ))}
            </dl>
          ) : null}
          {finding.resolution ? (
            <p className="selectable mt-3 rounded-lg bg-accent/60 px-2.5 py-1.5 text-xs">{tildify(finding.resolution, home)}</p>
          ) : null}
          <div className="mt-3 flex flex-wrap items-center gap-2">
            {handled
              ? null
              : actions.map((action) => (
                  <Button
                    disabled={busy}
                    key={action.id}
                    onClick={() => onAction(finding, action.id)}
                    size="sm"
                    variant={action.destructive ? "destructive-outline" : action.id === "dismiss" ? "ghost" : "outline"}
                  >
                    {action.label}
                  </Button>
                ))}
            {finding.status === "dismissed" ? (
              <Button disabled={busy} onClick={() => onAction(finding, "reopen")} size="sm" variant="outline">
                Reopen
              </Button>
            ) : null}
          </div>
        </div>
      ) : null}
    </Card>
  );
}
