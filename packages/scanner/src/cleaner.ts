// Applies one action to one finding. Every action re-checks what it is about to touch,
// records path, size, mtime and SHA-256 first (the incident's "note before deleting"
// rule), and moves things into quarantine instead of deleting them.
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { appendFile, chmod, copyFile, lstat, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";

import type { FindingActionId, QuarantineEntry, StepResult } from "@worm-fixer/contracts";

import { git, run, type Context } from "./exec.ts";
import { isSuspectProcessLine, setAutomaticTasksOff } from "./matchers.ts";
import type { Target } from "./scanRepo.ts";

const manifestFile = (ctx: Context) => path.join(ctx.dataDir, "quarantine", "manifest.jsonl");

function sha256(file: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    createReadStream(file)
      .on("data", (chunk) => hash.update(chunk))
      .on("error", reject)
      .on("end", () => resolve(hash.digest("hex")));
  });
}

async function record(ctx: Context, entry: QuarantineEntry): Promise<void> {
  await mkdir(path.dirname(manifestFile(ctx)), { recursive: true, mode: 0o700 });
  await appendFile(manifestFile(ctx), `${JSON.stringify(entry)}\n`, { mode: 0o600 });
}

/** Everything quarantined so far, newest first. Later lines for the same id win. */
export async function listQuarantine(ctx: Context): Promise<QuarantineEntry[]> {
  const content = await readFile(manifestFile(ctx), "utf8").catch(() => "");
  const byId = new Map<string, QuarantineEntry>();
  for (const line of content.split("\n")) {
    if (!line.trim()) continue;
    try {
      const entry = JSON.parse(line) as QuarantineEntry;
      byId.set(entry.id, entry);
    } catch {
      // A torn line: skip it rather than lose the rest.
    }
  }
  return [...byId.values()].sort((a, b) => b.time.localeCompare(a.time));
}

const newId = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

async function moveFile(from: string, to: string): Promise<void> {
  try {
    await rename(from, to);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EXDEV") throw err;
    await copyFile(from, to);
    await rm(from);
  }
}

/** Moves a file into quarantine, renamed and read-only so nothing can run it by its old path. */
export async function quarantineFile(ctx: Context, file: string, reason: string): Promise<StepResult<QuarantineEntry>> {
  const info = await lstat(file).catch(() => null);
  if (!info) return { ok: false, message: "The file is no longer there." };
  if (info.isDirectory()) return { ok: false, message: "That is a folder. Only single files are quarantined." };

  const isLink = info.isSymbolicLink();
  const digest = isLink ? null : await sha256(file);
  const id = newId();
  const dir = path.join(ctx.dataDir, "quarantine", new Date().toISOString().slice(0, 10));
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const stored = path.join(dir, `${id}-${path.basename(file).replace(/[^\w.-]/g, "_")}.quarantined`);
  await moveFile(file, stored);
  if (!isLink) await chmod(stored, 0o400);

  const entry: QuarantineEntry = {
    id,
    kind: "file",
    time: new Date().toISOString(),
    original: file,
    stored,
    sha256: digest,
    size: info.size,
    mtime: info.mtime.toISOString(),
    reason,
    restored: false,
  };
  await record(ctx, entry);
  return { ok: true, message: `Moved to quarantine: ${stored}`, value: entry };
}

/** Deletes a local branch only if it still points at the commit that was scanned. */
export async function deleteBranch(
  ctx: Context,
  target: Extract<Target, { type: "branch" }>,
  reason: string,
): Promise<StepResult<QuarantineEntry>> {
  const ref = `refs/heads/${target.branch}`;
  const now = await git(ctx, target.repo, ["rev-parse", "--verify", "-q", ref]);
  if (now.code !== 0) return { ok: false, message: "The branch is already gone." };
  if (now.stdout.trim() !== target.commit) {
    return { ok: false, message: "The branch moved since the scan. Scan again before deleting it." };
  }
  const worktrees = await git(ctx, target.repo, ["worktree", "list", "--porcelain"]);
  if (worktrees.stdout.split("\n").includes(`branch ${ref}`)) {
    return { ok: false, message: "The branch is checked out. Switch to another branch first." };
  }
  // Compare-and-delete: fails if the ref changed in between. Runs no hooks.
  const del = await git(ctx, target.repo, ["update-ref", "-d", ref, target.commit]);
  if (del.code !== 0) return { ok: false, message: del.stderr.trim().slice(0, 200) || "git could not delete the branch." };

  const entry: QuarantineEntry = {
    id: newId(),
    kind: "branch",
    time: new Date().toISOString(),
    original: target.branch,
    stored: null,
    sha256: null,
    size: null,
    mtime: null,
    reason,
    restored: false,
    repo: target.repo,
    commit: target.commit,
  };
  await record(ctx, entry);
  return { ok: true, message: `Deleted branch ${target.branch} (was ${target.commit.slice(0, 10)}).`, value: entry };
}

/** Kills a process only if its command line still matches what was scanned. */
export async function killProcess(ctx: Context, target: Extract<Target, { type: "process" }>): Promise<StepResult> {
  const ps = await run(ctx.bins.ps, ["-o", "pid=,command=", "-p", String(target.pid)], { env: ctx.env });
  const line = ps.stdout.split("\n").find((l) => l.trim().startsWith(String(target.pid)));
  if (ps.code !== 0 || !line) return { ok: true, message: "The process has already exited." };
  if (!isSuspectProcessLine(line)) {
    return { ok: false, message: "That PID now belongs to a different program. Scan again." };
  }
  try {
    process.kill(target.pid, "SIGKILL");
  } catch (err) {
    return { ok: false, message: `Could not kill it: ${(err as Error).message}` };
  }
  return { ok: true, message: `Killed process ${target.pid}.` };
}

/** Stops a user launch agent, then quarantines its plist so it cannot start again. */
export async function unloadAgent(
  ctx: Context,
  target: Extract<Target, { type: "agent" }>,
  reason: string,
): Promise<StepResult<QuarantineEntry>> {
  if (path.dirname(target.plist) !== path.join(ctx.home, "Library", "LaunchAgents")) {
    return { ok: false, message: "Only agents in your own LaunchAgents folder are changed." };
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  // Fails when the agent is not loaded; the quarantine below is what matters.
  await run(ctx.bins.launchctl, ["bootout", `gui/${uid}/${target.label}`], { env: ctx.env });
  return quarantineFile(ctx, target.plist, reason);
}

/** Sets task.allowAutomaticTasks to "off" in an editor settings file, keeping a backup. */
export async function setSettingOff(ctx: Context, file: string, reason: string): Promise<StepResult> {
  const before = await readFile(file, "utf8").catch(() => null);
  if (before === null) return { ok: false, message: "The settings file is no longer there." };
  const after = setAutomaticTasksOff(before);
  if (after === before) return { ok: true, message: "Automatic tasks were already off." };

  const id = newId();
  const dir = path.join(ctx.dataDir, "quarantine", new Date().toISOString().slice(0, 10));
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const stored = path.join(dir, `${id}-${path.basename(file)}.backup`);
  await copyFile(file, stored);
  const info = await stat(file);
  await writeFile(file, after);
  await record(ctx, {
    id,
    kind: "backup",
    time: new Date().toISOString(),
    original: file,
    stored,
    sha256: null,
    size: info.size,
    mtime: info.mtime.toISOString(),
    reason,
    restored: false,
  });
  return { ok: true, message: `Set task.allowAutomaticTasks to "off". The old file is kept at ${stored}.` };
}

/** Puts a quarantined file back, recreates a deleted branch, or restores a settings backup. */
export async function restoreEntry(ctx: Context, entryId: string): Promise<StepResult> {
  const entry = (await listQuarantine(ctx)).find((e) => e.id === entryId);
  if (!entry) return { ok: false, message: "No such quarantine entry." };
  if (entry.restored) return { ok: false, message: "Already restored." };

  if (entry.kind === "branch") {
    if (!entry.repo || !entry.commit) return { ok: false, message: "The entry has no commit recorded." };
    const ref = `refs/heads/${entry.original}`;
    // An empty old value means "create only": an existing branch is left alone.
    const res = await git(ctx, entry.repo, ["update-ref", ref, entry.commit, ""]);
    if (res.code !== 0) {
      return { ok: false, message: res.stderr.trim().slice(0, 200) || "git could not recreate the branch." };
    }
  } else {
    if (!entry.stored) return { ok: false, message: "The entry has no stored file." };
    if (!(await lstat(entry.stored).catch(() => null))) {
      return { ok: false, message: "The quarantined file is no longer there." };
    }
    if (entry.kind === "file" && (await lstat(entry.original).catch(() => null))) {
      return { ok: false, message: "A file already exists at the original path. Move it away first." };
    }
    try {
      if (entry.kind === "file") {
        await chmod(entry.stored, 0o600).catch(() => {});
        await mkdir(path.dirname(entry.original), { recursive: true });
        await moveFile(entry.stored, entry.original);
      } else {
        await copyFile(entry.stored, entry.original);
      }
    } catch (err) {
      return { ok: false, message: `Could not restore the file: ${(err as Error).message}` };
    }
  }
  await record(ctx, { ...entry, restored: true, time: new Date().toISOString() });
  return { ok: true, message: `Restored ${entry.original}.` };
}

/** Human-readable preview of what an action will do, shown before the user confirms. */
export function describeAction(actionId: FindingActionId, target: Target, ctx: Context): string {
  const store = path.join(ctx.dataDir, "quarantine");
  switch (actionId) {
    case "quarantine":
      return target.type === "file"
        ? `Move this file into ${store} and make it read-only:\n\n${target.file}\n\nIts size, date and SHA-256 are recorded first. You can restore it from the Quarantine tab. If git tracks the file, the repo will show it as deleted.`
        : "";
    case "delete-branch":
      return target.type === "branch"
        ? `Delete the local branch "${target.branch}" in:\n\n${target.repo}\n\nIt points at ${target.commit.slice(0, 10)}. The commit is recorded, so the branch can be recreated from the Quarantine tab until git prunes it. Nothing is pushed.`
        : "";
    case "kill":
      return target.type === "process"
        ? `Force-quit process ${target.pid}:\n\n${target.command.slice(0, 300)}\n\nThis does not remove what started it.`
        : "";
    case "unload-agent":
      return target.type === "agent"
        ? `Stop the launch agent "${target.label}" and move its file into ${store}:\n\n${target.plist}`
        : "";
    case "set-setting-off":
      return target.type === "setting"
        ? `Set "task.allowAutomaticTasks" to "off" in:\n\n${target.file}\n\nA copy of the current file is kept in ${store}.`
        : "";
    default:
      return "";
  }
}

/** Runs a state-changing action against a finding's target. */
export async function applyAction(ctx: Context, actionId: FindingActionId, target: Target, reason: string): Promise<StepResult<unknown>> {
  if (actionId === "quarantine" && target.type === "file") return quarantineFile(ctx, target.file, reason);
  if (actionId === "delete-branch" && target.type === "branch") return deleteBranch(ctx, target, reason);
  if (actionId === "kill" && target.type === "process") return killProcess(ctx, target);
  if (actionId === "unload-agent" && target.type === "agent") return unloadAgent(ctx, target, reason);
  if (actionId === "set-setting-off" && target.type === "setting") return setSettingOff(ctx, target.file, reason);
  return { ok: false, message: "That action does not apply to this finding." };
}
