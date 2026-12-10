// Runs a whole scan: find the repos, scan each, then the machine-level checks.
import { readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import type { EnvFileEntry, Finding, RepoSummary, ScanProgress, ScanResult } from "@worm-fixer/contracts";

import { discoverRepos } from "./discover.ts";
import { DEFAULT_BINS, type Context } from "./exec.ts";
import { listSshKeys } from "./rotator.ts";
import { scanMachine } from "./scanMachine.ts";
import { ACTIONS, scanRepo, type FindingDraft, type Target } from "./scanRepo.ts";
import { severityRank } from "./snapshot.ts";

/**
 * Strict owners come from WORM_FIXER_STRICT_OWNERS (comma separated) and from
 * `strictOwners` in ~/.worm-fixer/config.json. None by default.
 */
function readStrictOwners(dataDir: string, env: NodeJS.ProcessEnv): string[] {
  const names = (env.WORM_FIXER_STRICT_OWNERS ?? "").split(",");
  try {
    const parsed: unknown = JSON.parse(readFileSync(path.join(dataDir, "config.json"), "utf8"));
    const list = (parsed as { strictOwners?: unknown } | null)?.strictOwners;
    if (Array.isArray(list)) names.push(...list.filter((n): n is string => typeof n === "string"));
  } catch {
    // No config file, or not valid JSON: no strict owners from it.
  }
  return [...new Set(names.map((n) => n.trim().toLowerCase()).filter((n) => /^[a-z0-9][a-z0-9._-]*$/.test(n)))];
}

export function defaultContext(): Context {
  const home = os.homedir();
  const dataDir = path.join(home, ".worm-fixer");
  return {
    home,
    dataDir,
    strictOwners: readStrictOwners(dataDir, process.env),
    bins: DEFAULT_BINS,
    env: process.env,
    platform: process.platform,
  };
}

export interface ScanOutput {
  result: ScanResult;
  /** What each finding's actions operate on. Kept out of the result sent to the UI. */
  targets: Map<string, Target>;
}

const CATEGORY_ORDER = ["process", "persistence", "worktree", "branch", "credentials", "config", "editor"];

async function credentialFindings(ctx: Context): Promise<FindingDraft[]> {
  const out: FindingDraft[] = [];
  for (const key of await listSshKeys(ctx)) {
    if (key.hasPassphrase !== false) continue;
    out.push({
      severity: "medium",
      category: "credentials",
      title: `SSH key without a passphrase: ${path.basename(key.file)}`,
      detail:
        "Any program running as you can copy this key and push as you from anywhere. That is how the forged pushes kept coming after tokens were revoked. Replace it in the Rotate keys tab.",
      path: key.file,
      repo: null,
      evidence: [
        ["Type", key.type],
        ["Fingerprint", key.fingerprint ?? "unknown"],
        ["Created or changed", key.modified.slice(0, 10)],
      ],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "file", file: key.file },
    });
  }
  return out;
}

export async function runScan(
  ctx: Context,
  roots: ReadonlyArray<string>,
  onProgress: (progress: ScanProgress) => void = () => {},
): Promise<ScanOutput> {
  const startedAt = new Date().toISOString();
  const notes: string[] = [];
  const drafts: Array<FindingDraft & { repoIndex: number | null }> = [];

  onProgress({ phase: "discover", message: "Looking for git repositories", done: 0, total: 0 });
  const queue = await discoverRepos(ctx, roots, {
    onRepo: (dir, count) => onProgress({ phase: "discover", message: dir, done: count, total: 0 }),
  });

  const seenDirs = new Set(queue);
  const seenCommonDirs = new Set<string>();
  const repos: Array<RepoSummary & { hasFindings: boolean }> = [];
  const envByRepo: Array<{ repo: string; files: string[] }> = [];
  let done = 0;
  const partial: string[] = [];

  const worker = async () => {
    for (;;) {
      const dir = queue.shift();
      if (!dir) return;
      onProgress({ phase: "repos", message: dir, done, total: done + queue.length + 1 });
      try {
        const scan = await scanRepo(ctx, dir, seenCommonDirs);
        const index = repos.length;
        repos.push({
          dir,
          remote: scan.remote,
          strict: scan.strict,
          branches: scan.branches,
          treesScanned: scan.treesScanned,
          findingIds: [],
          // A branch that is not checked out exposes nothing on disk, so it does not mark .env files.
          hasFindings: scan.findings.some((f) => f.category !== "branch" && severityRank(f.severity) >= 2),
        });
        for (const f of scan.findings) drafts.push({ ...f, repoIndex: index });
        envByRepo.push({ repo: dir, files: scan.envFiles });
        notes.push(...scan.notes);
        if (scan.unreadableTips > 0) partial.push(dir);
        // Worktrees kept outside the searched folders (agent tools park them in dot folders).
        for (const wt of scan.worktrees) {
          if (!seenDirs.has(wt)) {
            seenDirs.add(wt);
            queue.push(wt);
          }
        }
      } catch (err) {
        notes.push(`${dir}: scan failed (${(err as Error).message}).`);
      }
      done += 1;
    }
  };
  // Repos sharing a git dir must not race on the once-per-repo branch scan; the set
  // is updated synchronously before the first await inside that block.
  await Promise.all(Array.from({ length: 4 }, worker));

  onProgress({ phase: "machine", message: "Checking processes, startup items and editor settings", done, total: done });
  const machine = await scanMachine(ctx);
  notes.push(...machine.notes);
  for (const f of machine.findings) drafts.push({ ...f, repoIndex: null });
  for (const f of await credentialFindings(ctx)) drafts.push({ ...f, repoIndex: null });

  drafts.sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      CATEGORY_ORDER.indexOf(a.category) - CATEGORY_ORDER.indexOf(b.category) ||
      (a.repo ?? "").localeCompare(b.repo ?? "") ||
      a.title.localeCompare(b.title),
  );

  const targets = new Map<string, Target>();
  const idsByRepo = new Map<number, string[]>();
  const findings: Finding[] = drafts.map((draft, i) => {
    const { target, repoIndex, ...rest } = draft;
    const id = `f${i + 1}`;
    targets.set(id, target);
    if (repoIndex !== null) idsByRepo.set(repoIndex, [...(idsByRepo.get(repoIndex) ?? []), id]);
    return { ...rest, id, status: "open", resolution: null };
  });

  const envFiles: EnvFileEntry[] = [];
  const flagged = new Set(repos.filter((r) => r.hasFindings).map((r) => r.dir));
  for (const { repo, files } of envByRepo) {
    for (const file of files) envFiles.push({ path: file, repo, inFlaggedRepo: flagged.has(repo) });
  }

  if (partial.length > 0) {
    notes.push(
      `${partial.length} checkout${partial.length === 1 ? " is a partial clone" : "s are partial clones"} whose branch tips are not stored locally, so only the files on disk were checked there (nothing was fetched): ${partial.slice(0, 4).join(", ")}${partial.length > 4 ? ", ..." : ""}`,
    );
  }
  notes.push(
    "Not checked: the contents of .env files, commit history below branch tips, tags, older stash entries, the live state of remotes on GitHub (remote-tracking branches are read as of the last fetch), browser sessions, and other machines.",
  );

  const result: ScanResult = {
    startedAt,
    finishedAt: new Date().toISOString(),
    host: os.hostname(),
    user: os.userInfo().username,
    roots: [...roots],
    repos: repos
      .map(({ hasFindings: _drop, ...r }, i) => ({ ...r, findingIds: idsByRepo.get(i) ?? [] }))
      .sort((a, b) => a.dir.localeCompare(b.dir)),
    findings,
    envFiles: envFiles.sort((a, b) => a.path.localeCompare(b.path)),
    notes,
  };
  onProgress({ phase: "done", message: "Scan finished", done, total: done });
  return { result, targets };
}
