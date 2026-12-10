import type { Finding, FindingActionId, FindingCategory, ScanProgress, ScanResult } from "@worm-fixer/contracts";
import { FolderPlus, Search, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useState } from "react";

import { FindingCard } from "~/components/FindingCard";
import { Mono, PageHeader, SectionTitle } from "~/components/text";
import { Alert, AlertDescription, AlertTitle } from "~/components/ui/alert";
import { Button } from "~/components/ui/button";
import { Empty } from "~/components/ui/empty";
import { Spinner } from "~/components/ui/spinner";
import { cn, formatTime, tildify } from "~/lib/utils";

export const CATEGORY_LABEL: Record<FindingCategory, string> = {
  process: "Running now",
  persistence: "Starts by itself",
  worktree: "Files in checkouts",
  branch: "Local branches",
  credentials: "Credentials",
  config: "Git configuration",
  editor: "Editor settings",
};
const CATEGORY_ORDER = Object.keys(CATEGORY_LABEL) as FindingCategory[];

interface FindViewProps {
  scan: ScanResult | null;
  scanning: boolean;
  progress: ScanProgress | null;
  roots: string[];
  home: string | null;
  busy: boolean;
  error: string | null;
  onRoots: (roots: string[]) => void;
  onPickRoot: () => void;
  onScan: () => void;
  onAction: (finding: Finding, action: FindingActionId) => void;
  onGoClean: () => void;
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: "error" | "warning" }) {
  return (
    <div className="rounded-xl border bg-card px-3.5 py-2.5 shadow-xs">
      <div
        className={cn(
          "font-semibold text-2xl tabular-nums tracking-tight",
          tone === "error" && value > 0 && "text-destructive-foreground",
          tone === "warning" && value > 0 && "text-warning-foreground",
        )}
      >
        {value.toLocaleString()}
      </div>
      <div className="text-muted-foreground text-xs">{label}</div>
    </div>
  );
}

export function FindView(props: FindViewProps) {
  const { scan, scanning, progress, roots, home, busy, error } = props;
  const [filter, setFilter] = useState<"open" | "handled">("open");

  const open = scan?.findings.filter((f) => f.status === "open") ?? [];
  const handled = scan?.findings.filter((f) => f.status !== "open") ?? [];
  const high = open.filter((f) => f.severity === "high").length;
  const medium = open.filter((f) => f.severity === "medium").length;
  const hasDiskOrLive = open.some(
    (f) => f.severity !== "low" && (f.category === "process" || f.category === "persistence" || f.category === "worktree"),
  );
  const onlyBranches = open.every((f) => f.severity !== "high" || f.category === "branch") && !hasDiskOrLive;
  /** Marked "not a problem" (now or in an earlier scan) but still there. Never counted as nothing. */
  const kept = handled.filter((f) => f.status === "dismissed" && f.severity !== "low").length;
  const shown = filter === "open" ? open : handled;
  const fixable = open.filter((f) => f.actions.some((a) => a.destructive)).length;

  return (
    <div>
      <PageHeader
        actions={
          <Button data-testid="scan-button" disabled={scanning} onClick={props.onScan} size="lg">
            {scanning ? <Spinner /> : <Search />}
            {scanning ? "Scanning" : scan ? "Scan again" : "Scan this machine"}
          </Button>
        }
        title="Find the worm"
      >
        Looks for the fake-font and folderOpen payloads of the supply-chain worm in every git checkout, on every local
        branch, and in the places that restart them. The scan only reads: it runs no repo code, fetches nothing and
        pushes nothing.
      </PageHeader>

      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground text-xs">Folders</span>
        {roots.map((root) => (
          <span className="flex h-7 items-center gap-1 rounded-lg border bg-card pr-1 pl-2.5 shadow-xs" key={root}>
            <Mono>{tildify(root, home)}</Mono>
            {roots.length > 1 ? (
              <button
                aria-label={`Remove ${root}`}
                className="flex size-5 cursor-pointer items-center justify-center rounded-sm text-muted-foreground hover:bg-accent"
                disabled={scanning}
                onClick={() => props.onRoots(roots.filter((r) => r !== root))}
                type="button"
              >
                <X className="size-3" />
              </button>
            ) : (
              <span className="w-1.5" />
            )}
          </span>
        ))}
        <Button disabled={scanning} onClick={props.onPickRoot} size="sm" variant="ghost">
          <FolderPlus /> Add folder
        </Button>
      </div>

      {scanning ? (
        <div className="mt-5 rounded-xl border bg-card px-4 py-3.5 shadow-xs">
          <div className="mb-2 flex items-center justify-between gap-3">
            <span className="font-medium">
              {progress?.phase === "repos"
                ? `Scanning checkouts (${progress.done} of ${progress.total})`
                : progress?.phase === "machine"
                  ? "Checking processes, startup items and editor settings"
                  : `Looking for git repositories${progress?.done ? ` (${progress.done} found)` : ""}`}
            </span>
          </div>
          <progress
            className="scan-progress"
            max={progress?.phase === "repos" ? Math.max(progress.total, 1) : 1}
            value={progress?.phase === "repos" ? progress.done : progress?.phase === "machine" ? 1 : undefined}
          />
          <Mono className="mt-2 block truncate text-muted-foreground">{progress ? tildify(progress.message, home) : ""}</Mono>
        </div>
      ) : null}

      {error ? (
        <Alert className="mt-5" variant="error">
          <ShieldAlert />
          <div>
            <AlertTitle>The scan stopped</AlertTitle>
            <AlertDescription className="selectable">{error}</AlertDescription>
          </div>
        </Alert>
      ) : null}

      {!scan && !scanning ? (
        <Empty className="mt-6" icon={<Search />} title="No scan yet">
          Start with a scan. Until it finishes, run nothing from a checkout you are unsure about: no install, dev or
          build, and do not open it in VS Code or Cursor.
        </Empty>
      ) : null}

      {scan && !scanning ? (
        <div data-testid="scan-summary">
          <div className="mt-5 grid grid-cols-4 gap-3">
            <Stat label="Checkouts scanned" value={scan.repos.length} />
            <Stat label="Local branches read" value={scan.repos.reduce((n, r) => n + r.branches, 0)} />
            <Stat label="High findings open" tone="error" value={high} />
            <Stat label="Medium findings open" tone="warning" value={medium} />
          </div>

          {high > 0 ? (
            <Alert className="mt-4" variant="error">
              <ShieldAlert />
              <div className="flex-1">
                <AlertTitle>
                  {onlyBranches
                    ? `${high} branch or stash tip${high === 1 ? " carries" : "s carry"} the worm's trigger or payload.`
                    : `${high} high finding${high === 1 ? "" : "s"}. Treat this machine as infected.`}
                </AlertTitle>
                <AlertDescription>
                  {onlyBranches
                    ? "Nothing was found on disk or running. Checking one of these branches out puts those files on disk, and pushing one puts them back on the remote. Do neither. Some of these branches may hold unpushed work: open each one before deleting it in Clean."
                    : "Push nothing from any branch. Run nothing from the flagged checkouts and do not open them in an editor. Read each finding, then remove them in Clean before you rotate any key."}
                </AlertDescription>
              </div>
              <Button onClick={props.onGoClean} size="sm" variant="outline">
                Go to Clean
              </Button>
            </Alert>
          ) : (
            <Alert className="mt-4" variant={medium > 0 || kept > 0 ? "warning" : "success"}>
              {medium > 0 || kept > 0 ? <ShieldAlert /> : <ShieldCheck />}
              <div className="flex-1">
                <AlertTitle>
                  {medium > 0
                    ? `No payload found. ${medium} thing${medium === 1 ? "" : "s"} to review.`
                    : kept > 0
                      ? `Nothing open. ${kept} finding${kept === 1 ? " is" : "s are"} still present but marked as not a problem.`
                      : "No worm indicators found."}
                </AlertTitle>
                <AlertDescription>
                  {kept > 0 ? "They are listed under Handled, where you can reopen them. " : ""}
                  This covers what the scan can see on {scan.host}, as of {formatTime(scan.finishedAt)}. It does not
                  clear the machine: see what was not checked below. A person makes that call.
                </AlertDescription>
              </div>
              {fixable > 0 ? (
                <Button onClick={props.onGoClean} size="sm" variant="outline">
                  Go to Clean
                </Button>
              ) : null}
            </Alert>
          )}

          <div className="mt-6 flex items-center gap-1 border-b">
            {(["open", "handled"] as const).map((id) => (
              <button
                className={cn(
                  "-mb-px cursor-pointer border-b-2 px-2.5 py-1.5 text-sm outline-none",
                  filter === id ? "border-primary font-medium" : "border-transparent text-muted-foreground hover:text-foreground",
                )}
                key={id}
                onClick={() => setFilter(id)}
                type="button"
              >
                {id === "open" ? "Open" : "Handled"}{" "}
                <span className="text-muted-foreground tabular-nums">{id === "open" ? open.length : handled.length}</span>
              </button>
            ))}
          </div>

          {shown.length === 0 ? (
            <p className="mt-4 text-muted-foreground">{filter === "open" ? "Nothing open." : "Nothing handled yet."}</p>
          ) : null}
          {CATEGORY_ORDER.map((category) => {
            const list = shown.filter((f) => f.category === category);
            if (list.length === 0) return null;
            return (
              <section key={category}>
                <SectionTitle count={list.length}>{CATEGORY_LABEL[category]}</SectionTitle>
                <div className="flex flex-col gap-2">
                  {list.map((finding) => (
                    <FindingCard busy={busy} finding={finding} home={home} key={finding.id} mode="find" onAction={props.onAction} />
                  ))}
                </div>
              </section>
            );
          })}

          <SectionTitle>What was not checked</SectionTitle>
          <ul className="selectable list-disc space-y-1 pl-5 text-muted-foreground">
            {scan.notes.map((note) => (
              <li key={note}>{tildify(note, home)}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
