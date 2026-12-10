import type { Finding, FindingActionId, FindingCategory, QuarantineEntry, ScanResult } from "@worm-fixer/contracts";
import { Archive, Eraser, RotateCcw } from "lucide-react";

import { FindingCard } from "~/components/FindingCard";
import { Mono, PageHeader, SectionTitle } from "~/components/text";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import { Card } from "~/components/ui/card";
import { Empty } from "~/components/ui/empty";
import { formatBytes, formatTime, tildify } from "~/lib/utils";

// Stop what runs, stop what restarts it, then remove what it left, then harden.
const STEPS: Array<{ title: string; hint: string; categories: FindingCategory[] }> = [
  { title: "1. Stop what is running", hint: "Note the folder it runs from first: that is the entry point.", categories: ["process"] },
  { title: "2. Remove what restarts it", hint: "Launch agents, hooks and startup files.", categories: ["persistence"] },
  { title: "3. Quarantine payload files", hint: "Files move to ~/.worm-fixer/quarantine and can be restored.", categories: ["worktree"] },
  { title: "4. Deal with branches that carry the worm", hint: "Deleting a branch here is local; nothing is pushed or fetched. Open each one: some hold work that exists nowhere else.", categories: ["branch"] },
  { title: "5. Close the way in", hint: "Stop editors from running folderOpen tasks, and review odd git config.", categories: ["editor", "config", "credentials"] },
];

interface CleanViewProps {
  scan: ScanResult | null;
  quarantine: ReadonlyArray<QuarantineEntry>;
  home: string | null;
  busy: boolean;
  onAction: (finding: Finding, action: FindingActionId) => void;
  onRestore: (entry: QuarantineEntry) => void;
  onGoFind: () => void;
}

export function CleanView({ scan, quarantine, home, busy, onAction, onRestore, onGoFind }: CleanViewProps) {
  const open = scan?.findings.filter((f) => f.status === "open") ?? [];

  return (
    <div>
      <PageHeader title="Clean">
        Work down the list. Each action shows exactly what it will do and asks before it does it. Files are moved to
        quarantine, never deleted, and their size, date and SHA-256 are recorded first so the root cause can still be
        traced.
      </PageHeader>

      {!scan ? (
        <Empty icon={<Eraser />} title="Scan first">
          Cleaning works on the findings of the last scan.
          <div className="mt-3">
            <Button onClick={onGoFind} variant="outline">
              Go to Find
            </Button>
          </div>
        </Empty>
      ) : open.length === 0 ? (
        <Empty icon={<Eraser />} title="Nothing open to clean">
          The last scan has no open findings. Scan again after any change to confirm.
        </Empty>
      ) : (
        STEPS.map((step) => {
          const list = open.filter((f) => step.categories.includes(f.category));
          if (list.length === 0) return null;
          return (
            <section key={step.title}>
              <SectionTitle count={list.length} hint={step.hint}>
                {step.title}
              </SectionTitle>
              <div className="flex flex-col gap-2">
                {list.map((finding) => (
                  <FindingCard busy={busy} finding={finding} home={home} key={finding.id} mode="clean" onAction={onAction} />
                ))}
              </div>
            </section>
          );
        })
      )}

      <SectionTitle count={quarantine.length} hint="Everything removed on this machine, newest first.">
        Quarantine
      </SectionTitle>
      {quarantine.length === 0 ? (
        <p className="text-muted-foreground">Nothing has been quarantined.</p>
      ) : (
        <Card className="divide-y">
          {quarantine.map((entry) => (
            <div className="flex items-start gap-3 px-3.5 py-2.5" key={entry.id}>
              <Archive className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Mono className="text-sm">
                    {entry.kind === "branch" ? `branch ${entry.original}` : tildify(entry.original, home)}
                  </Mono>
                  <Badge variant={entry.restored ? "outline" : "secondary"}>
                    {entry.restored ? "Restored" : entry.kind === "backup" ? "Backup" : entry.kind === "branch" ? "Deleted" : "Quarantined"}
                  </Badge>
                </div>
                <div className="selectable mt-0.5 text-muted-foreground text-xs">
                  {formatTime(entry.time)}
                  {entry.size !== null ? ` · ${formatBytes(entry.size)}` : ""}
                  {entry.mtime ? ` · last changed ${formatTime(entry.mtime)}` : ""}
                  {entry.repo ? ` · ${tildify(entry.repo, home)}` : ""}
                  {entry.commit ? ` · ${entry.commit.slice(0, 10)}` : ""}
                </div>
                {entry.sha256 ? <Mono className="block text-muted-foreground">sha256 {entry.sha256}</Mono> : null}
              </div>
              {entry.restored ? null : (
                <Button disabled={busy} onClick={() => onRestore(entry)} size="sm" variant="ghost">
                  <RotateCcw /> Restore
                </Button>
              )}
            </div>
          ))}
        </Card>
      )}
    </div>
  );
}
