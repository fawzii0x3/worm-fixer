// Scans one checkout: files on disk, git hooks and config, and every local branch tip.
// Read-only. Uses git plumbing only (no log, status, fetch or anything that runs a
// pager, a signature check or a hook).
import { access, readdir, readFile, realpath } from "node:fs/promises";
import path from "node:path";

import type { FindingAction, FindingCategory, Severity } from "@worm-fixer/contracts";

import { git, type Context } from "./exec.ts";
import { hasAutomatedForcePush, isStrictRemote, runsPayload } from "./matchers.ts";
import { analyzeSnapshot, maxSeverity, severityRank, type Indicator } from "./snapshot.ts";
import { GitObjects, listTree, treeSource, workingTreeSource, type TreeCache } from "./sources.ts";

export type Target =
  | { type: "none" }
  | { type: "file"; file: string }
  | { type: "branch"; repo: string; branch: string; commit: string }
  | { type: "process"; pid: number; command: string }
  | { type: "agent"; plist: string; label: string }
  | { type: "setting"; file: string };

export interface FindingDraft {
  severity: Severity;
  category: FindingCategory;
  title: string;
  detail: string;
  path: string | null;
  repo: string | null;
  evidence: Array<readonly [string, string]>;
  actions: FindingAction[];
  target: Target;
}

export const ACTIONS = {
  quarantine: { id: "quarantine", label: "Quarantine file", destructive: true },
  deleteBranch: { id: "delete-branch", label: "Delete branch", destructive: true },
  kill: { id: "kill", label: "Kill process", destructive: true },
  unloadAgent: { id: "unload-agent", label: "Unload and quarantine", destructive: true },
  settingOff: { id: "set-setting-off", label: "Turn automatic tasks off", destructive: true },
  reveal: { id: "reveal", label: "Show in Finder", destructive: false },
  dismiss: { id: "dismiss", label: "Not a problem", destructive: false },
} as const satisfies Record<string, FindingAction>;

/** Removes credentials embedded in a remote URL before it is shown or reported. */
export const sanitizeUrl = (url: string): string => url.replace(/:\/\/[^@/\s]+@/, "://");

export interface RepoScan {
  dir: string;
  remote: string | null;
  strict: boolean;
  branches: number;
  treesScanned: number;
  findings: FindingDraft[];
  envFiles: string[];
  /** Other worktrees of the same repo, so they get scanned even outside the search folders. */
  worktrees: string[];
  /** Branch tips whose tree is not stored locally (a partial clone). Never fetched. */
  unreadableTips: number;
  notes: string[];
}

/**
 * How many commits would be left with nothing pointing at them if `branch` were deleted:
 * those reachable from `commit` and from no other branch, tag or remote-tracking branch.
 * Null when git cannot say.
 */
export async function commitsOnlyOn(ctx: Context, repo: string, branch: string | null, commit: string): Promise<number | null> {
  const others = branch === null ? ["--branches"] : [`--exclude=${branch}`, "--branches"];
  const res = await git(ctx, repo, ["rev-list", "--count", commit, "--not", "--remotes", "--tags", ...others]);
  const count = Number.parseInt(res.stdout.trim(), 10);
  return res.code === 0 && Number.isFinite(count) ? count : null;
}

/** Most distinct trees read per repository. An object so tests can lower it. */
export const limits = { maxTrees: 5000 };
/** Local branches, a detached HEAD and the stash are always read before any remote-tracking tip. */
const isLocalTip = (ref: string) => !ref.startsWith("refs/remotes/");
/** Indicators that are the payload itself, as opposed to the task and setting that trigger it. */
const PAYLOAD_KINDS = new Set(["payload-file", "fake-font", "hidden-code", "package-script", "agent-hook"]);

function indicatorFinding(dir: string, ind: Indicator): FindingDraft {
  const file = path.join(dir, ind.path);
  const actions: FindingAction[] = [];
  let target: Target = { type: "file", file };
  if (ind.kind === "editor-setting") {
    actions.push(ACTIONS.settingOff);
    target = { type: "setting", file };
  } else if (ind.kind !== "package-script" && ind.kind !== "agent-hook" && ind.kind !== "fonts-dir") {
    actions.push(ACTIONS.quarantine);
  }
  actions.push(ACTIONS.reveal, ACTIONS.dismiss);
  return {
    severity: ind.severity,
    category: "worktree",
    title: ind.title,
    detail: ind.detail,
    path: file,
    repo: dir,
    evidence: [["File", ind.path]],
    actions,
    target,
  };
}

interface CommitInfo {
  author: string;
  date: string;
  subject: string;
}

/** Parses `git cat-file commit`. Plumbing: no signature check, no pager. */
async function commitInfo(ctx: Context, dir: string, commit: string): Promise<CommitInfo | null> {
  const res = await git(ctx, dir, ["cat-file", "commit", commit], { maxBuffer: 1024 * 1024 });
  if (res.code !== 0) return null;
  const split = res.stdout.indexOf("\n\n");
  const head = split === -1 ? res.stdout : res.stdout.slice(0, split);
  const body = split === -1 ? "" : res.stdout.slice(split + 2);
  const m = /^author (.*?) <[^>]*> (\d+) [+-]\d{4}$/m.exec(head);
  return {
    author: m ? m[1]!.slice(0, 80) : "unknown",
    date: m ? new Date(Number(m[2]) * 1000).toISOString().slice(0, 10) : "unknown",
    subject: (body.split("\n")[0] ?? "").slice(0, 120),
  };
}

async function scanHooks(ctx: Context, dir: string, commonDir: string | null, out: FindingDraft[]): Promise<void> {
  const dirs = new Set<string>();
  if (commonDir) dirs.add(path.join(commonDir, "hooks"));
  const local = await git(ctx, dir, ["config", "--local", "--get", "core.hooksPath"]);
  const configured = local.stdout.trim();
  if (local.code === 0 && configured) {
    dirs.add(path.resolve(dir, configured.replace(/^~(?=\/)/, ctx.home)));
  }
  for (const hookDir of dirs) {
    let names: string[];
    try {
      names = await readdir(hookDir);
    } catch {
      continue;
    }
    for (const name of names) {
      if (name.endsWith(".sample")) continue;
      const file = path.join(hookDir, name);
      let content: string;
      try {
        content = (await readFile(file)).subarray(0, 256 * 1024).toString("utf8");
      } catch {
        continue;
      }
      const payload = runsPayload(content);
      const force = hasAutomatedForcePush(content);
      if (!payload && !force) continue;
      out.push({
        severity: payload ? "high" : "medium",
        category: "persistence",
        title: payload ? `Git hook runs a payload: ${name}` : `Git hook force-pushes: ${name}`,
        detail: payload
          ? "This hook runs on git commands in this repo and matches the worm's command patterns."
          : "This hook contains a force push that runs by itself. Check that you wrote it.",
        path: file,
        repo: dir,
        evidence: [["Hook", name]],
        actions: [ACTIONS.quarantine, ACTIONS.reveal, ACTIONS.dismiss],
        target: { type: "file", file },
      });
    }
  }
}

const BOOLISH = new Set(["", "true", "false", "0", "1", "yes", "no", "on", "off"]);

async function scanGitConfig(ctx: Context, dir: string, commonDir: string | null, out: FindingDraft[]): Promise<void> {
  const res = await git(ctx, dir, ["config", "--local", "--list", "-z"]);
  if (res.code !== 0) return;
  const configFile = commonDir ? path.join(commonDir, "config") : null;
  for (const item of res.stdout.split("\0")) {
    if (!item) continue;
    const nl = item.indexOf("\n");
    const key = (nl === -1 ? item : item.slice(0, nl)).toLowerCase();
    const value = nl === -1 ? "" : item.slice(nl + 1);
    let why: string | null = null;
    if (key === "core.fsmonitor" && !BOOLISH.has(value.toLowerCase())) {
      why = "runs a program every time git looks at the working tree";
    } else if (key === "core.sshcommand") {
      why = "replaces the ssh command used for every fetch and push";
    } else if (/^remote\..*\.pushurl$/.test(key)) {
      why = "sends pushes to a different address than fetches";
    } else if (/^url\..*\.(?:push)?insteadof$/.test(key)) {
      why = "rewrites remote addresses";
    } else if (key.startsWith("alias.") && hasAutomatedForcePush(value)) {
      why = "is an alias that force-pushes";
    }
    if (!why) continue;
    out.push({
      severity: "medium",
      category: "config",
      title: `Git config \`${key}\` ${why}`,
      detail: "Set in this repo's own git config. Fine if you set it; a sign of tampering if you did not.",
      path: configFile,
      repo: dir,
      evidence: [
        ["Key", key],
        ["Value", sanitizeUrl(value).slice(0, 200)],
      ],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: configFile ? { type: "file", file: configFile } : { type: "none" },
    });
  }
}

interface RefTip {
  ref: string;
  commit: string;
  tree: string;
  time: number;
}

/**
 * Scans a checkout. `seenCommonDirs` makes sure the branches of a repo are scanned
 * once even when it has several worktrees.
 */
export async function scanRepo(ctx: Context, dir: string, seenCommonDirs: Set<string>): Promise<RepoScan> {
  const findings: FindingDraft[] = [];
  const notes: string[] = [];
  const worktreeDirs: string[] = [];
  let unreadableTips = 0;

  let remote: string | null = null;
  const origin = await git(ctx, dir, ["config", "--local", "--get", "remote.origin.url"]);
  if (origin.code === 0 && origin.stdout.trim()) remote = origin.stdout.trim();
  else {
    const any = await git(ctx, dir, ["config", "--local", "--get-regexp", "^remote\\..*\\.url$"]);
    const first = any.stdout.split("\n")[0]?.split(" ")[1];
    if (any.code === 0 && first) remote = first;
  }
  const strict = isStrictRemote(remote, ctx.strictOwners);
  const opts = { strict };

  // 1. Files on disk.
  const tree = await workingTreeSource(dir);
  const disk = await analyzeSnapshot(tree.source, opts);
  for (const ind of disk.indicators) findings.push(indicatorFinding(dir, ind));

  // 2. A real .env that git would happily commit (wave 6 removed .env from .gitignore).
  const gitignorePath = path.join(dir, ".gitignore");
  const hasGitignore = await access(gitignorePath).then(() => true, () => false);
  for (const env of tree.envFiles.filter((f) => !f.includes("/"))) {
    const res = await git(ctx, dir, ["check-ignore", "-q", "--no-index", "--", env]);
    if (res.code !== 1) continue;
    findings.push({
      severity: "medium",
      category: "worktree",
      title: `\`${env}\` is not ignored by git`,
      detail: "A later wave of the worm removed .env files from .gitignore so they would be committed. Check .gitignore.",
      path: hasGitignore ? gitignorePath : dir,
      repo: dir,
      evidence: [["File", env]],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: hasGitignore ? { type: "file", file: gitignorePath } : { type: "none" },
    });
  }

  // 3. Hooks and repo-level git config.
  const common = await git(ctx, dir, ["rev-parse", "--path-format=absolute", "--git-common-dir"]);
  let commonDir: string | null = null;
  if (common.code === 0 && common.stdout.trim()) {
    commonDir = await realpath(common.stdout.trim()).catch(() => common.stdout.trim());
  }
  await scanHooks(ctx, dir, commonDir, findings);

  // 4. Branch tips and config, once per repository.
  let branches = 0;
  let treesScanned = 0;
  if (commonDir && !seenCommonDirs.has(commonDir)) {
    seenCommonDirs.add(commonDir);
    await scanGitConfig(ctx, dir, commonDir, findings);

    const checkedOut = new Map<string, string>();
    // Branches belong to the repository, not to whichever worktree was scanned first.
    let mainWorktree = dir;
    let sawWorktree = false;
    const worktrees = await git(ctx, dir, ["worktree", "list", "--porcelain"]);
    let current = "";
    for (const line of worktrees.stdout.split("\n")) {
      if (line.startsWith("worktree ")) {
        current = line.slice(9);
        if (!sawWorktree) mainWorktree = current;
        sawWorktree = true;
        if (current !== dir) worktreeDirs.push(current);
      }
      else if (line.startsWith("branch ")) checkedOut.set(line.slice(7), current);
    }

    const refs = await git(ctx, dir, [
      "for-each-ref",
      "--format=%(refname)%00%(objectname)%00%(tree)%00%(committerdate:unix)",
      "refs/heads",
      "refs/remotes",
      "refs/stash",
    ]);
    const tips: RefTip[] = [];
    for (const line of refs.stdout.split("\n")) {
      const [ref, commit, treeId, time] = line.split("\0");
      // origin/HEAD only repeats another remote branch.
      if (ref && commit && treeId && !/^refs\/remotes\/[^/]+\/HEAD$/.test(ref)) tips.push({ ref, commit, tree: treeId, time: Number(time) || 0 });
    }
    // `git stash -u` keeps untracked files, which is what a freshly dropped payload is,
    // in a third parent rather than in the stash commit's own tree.
    const stashTip = tips.find((t) => t.ref === "refs/stash");
    if (stashTip) {
      const untracked = await git(ctx, dir, ["rev-parse", "--verify", "-q", "refs/stash^3^{tree}"]);
      const untrackedTree = untracked.stdout.trim();
      if (untracked.code === 0 && untrackedTree) tips.push({ ...stashTip, tree: untrackedTree });
    }
    // A detached HEAD is a tip no branch names.
    const head = await git(ctx, dir, ["rev-parse", "--verify", "-q", "HEAD", "HEAD^{tree}"]);
    const symbolic = await git(ctx, dir, ["symbolic-ref", "-q", "HEAD"]);
    const [headCommit, headTree] = head.stdout.trim().split("\n");
    if (head.code === 0 && symbolic.code !== 0 && headCommit && headTree) {
      tips.push({ ref: "HEAD", commit: headCommit, tree: headTree, time: Date.now() / 1000 });
    }
    branches = tips.filter((t) => t.ref.startsWith("refs/heads/")).length;
    const remoteHits: Array<{ ref: string; commit: string; payload: boolean }> = [];

    const byTree = new Map<string, RefTip[]>();
    // Local tips first, newest first, so the cap can only ever drop remote-tracking tips
    // until a repository has more local trees than the cap itself.
    tips.sort((a, b) => Number(isLocalTip(b.ref)) - Number(isLocalTip(a.ref)) || b.time - a.time);
    for (const tip of tips) {
      const list = byTree.get(tip.tree) ?? [];
      list.push(tip);
      byTree.set(tip.tree, list);
    }
    const trees = [...byTree.keys()];
    if (trees.length > limits.maxTrees) {
      const skipped = trees.slice(limits.maxTrees).map((t) => byTree.get(t) ?? []);
      const skippedLocal = skipped.filter((list) => list.some((t) => isLocalTip(t.ref))).length;
      notes.push(
        skippedLocal > 0
          ? `${dir}: read the ${limits.maxTrees} most recent of ${trees.length} distinct branch tips. ${skippedLocal} older LOCAL branch tips were not read.`
          : `${dir}: read every local branch tip and the most recent remote-tracking tips, ${limits.maxTrees} distinct trees in all. ${skipped.length} older remote-tracking tips were not read.`,
      );
    }

    const objects = new GitObjects(ctx, dir);
    const treeCache: TreeCache = new Map();
    const bySignature = new Map<string, Indicator[]>();
    let unreadable = 0;
    for (const treeId of trees.slice(0, limits.maxTrees)) {
      const listing = await listTree(objects, treeId, treeCache);
      if (!listing) {
        unreadable += 1;
        continue;
      }
      treesScanned += 1;
      let indicators = bySignature.get(listing.signature);
      if (!indicators) {
        const analysis = await analyzeSnapshot(treeSource(objects, treeId, listing), opts);
        indicators = analysis.indicators.filter((i) => severityRank(i.severity) >= 2);
        // Reuse the verdict only when it depended on nothing but the listed files.
        if (!analysis.readOutsideEntries) bySignature.set(listing.signature, indicators);
      }
      if (indicators.length === 0) continue;

      const carriesPayload = indicators.some((i) => PAYLOAD_KINDS.has(i.kind));
      for (const tip of byTree.get(treeId) ?? []) {
        if (tip.ref.startsWith("refs/remotes/") || tip.ref === "refs/stash") {
          remoteHits.push({ ref: tip.ref, commit: tip.commit, payload: carriesPayload });
          continue;
        }
        const isHead = tip.ref === "HEAD";
        const name = isHead ? "HEAD (detached)" : tip.ref.replace(/^refs\/heads\//, "");
        const worktree = isHead ? dir : checkedOut.get(tip.ref);
        const info = await commitInfo(ctx, dir, tip.commit);
        const onRemote = await git(ctx, dir, [
          "for-each-ref", "--count=3", "--format=%(refname:short)", "--contains", tip.commit, "refs/remotes",
        ]);
        const remoteRefs = onRemote.code === 0 ? onRemote.stdout.trim().split("\n").filter(Boolean) : null;
        const onlyHere = await commitsOnlyOn(ctx, dir, isHead ? null : tip.ref.slice("refs/heads/".length), tip.commit);

        const evidence: Array<readonly [string, string]> = [
          ["Commit", tip.commit.slice(0, 10)],
          ["Carries", indicators.map((i) => i.path).join(", ").slice(0, 400)],
        ];
        if (info) evidence.push(["Author shown", `${info.author}, ${info.date}`], ["Subject", info.subject]);
        evidence.push([
          "Also on a remote-tracking branch",
          remoteRefs === null ? "unknown" : remoteRefs.length ? `yes (${remoteRefs.join(", ")})` : "no",
        ]);
        if (onlyHere !== null) {
          evidence.push(["Commits on no other branch or remote", onlyHere === 0 ? "none" : `${onlyHere} (deleting the branch drops them)`]);
        }
        if (worktree) evidence.push(["Checked out in", worktree]);

        // The task and setting alone are the trigger; the payload is a file they run.
        const hasPayload = carriesPayload;
        const what = hasPayload ? "the payload" : "the worm's trigger";
        const repoDir = isHead ? dir : mainWorktree;
        const actions: FindingAction[] = [];
        if (!isHead && !worktree) actions.push(ACTIONS.deleteBranch);
        actions.push(ACTIONS.dismiss);
        findings.push({
          severity: maxSeverity(indicators),
          category: "branch",
          title: `Local branch \`${name}\` carries ${what}`,
          detail:
            (hasPayload
              ? ""
              : "This tip has the folderOpen task and the setting that lets it run unprompted, but not the payload file the task names, so by itself it runs nothing. ") +
            (worktree
              ? "It is checked out, so the files are on disk. Run nothing here, switch to a clean branch, then deal with this one."
              : "Checking it out puts these files on disk, and pushing it puts them back on the remote. Delete it if it is only a stale pointer; if it holds work you need, move that work onto a clean branch first."),
          path: null,
          repo: repoDir,
          evidence,
          actions,
          target: isHead || worktree ? { type: "none" } : { type: "branch", repo: repoDir, branch: name, commit: tip.commit },
        });
      }
    }
    objects.close();
    unreadableTips = unreadable;

    // What the remote looked like at the last fetch. The scan never fetches, so these can
    // be stale; they still say where the worm was pushed and what not to check out.
    const remotes = remoteHits.filter((h) => h.ref !== "refs/stash").sort((a, b) => (a.ref < b.ref ? -1 : 1));
    if (remotes.length > 0) {
      const withPayload = remotes.filter((h) => h.payload).length;
      const short = (h: { ref: string; commit: string }) => `${h.ref.replace(/^refs\/remotes\//, "")} (${h.commit.slice(0, 8)})`;
      findings.push({
        severity: "medium",
        category: "branch",
        title: `${remotes.length} remote-tracking branch${remotes.length === 1 ? "" : "es"} carried the worm at the last fetch`,
        detail:
          "These are this clone's record of branches on the remote, as of its last fetch. Nothing was fetched, so the remote may have been repaired since. Do not check them out or branch from them. Compare with GitHub; if a branch there still carries it, the remote needs repairing by whoever owns the incident.",
        path: null,
        repo: mainWorktree,
        evidence: [
          ["With the payload itself", String(withPayload)],
          ["With the trigger only", String(remotes.length - withPayload)],
          ["Branches", remotes.slice(0, 25).map(short).join(", ") + (remotes.length > 25 ? `, and ${remotes.length - 25} more` : "")],
        ],
        actions: [ACTIONS.dismiss],
        target: { type: "none" },
      });
    }
    const stashHits = remoteHits.filter((h) => h.ref === "refs/stash");
    const stash = stashHits.find((h) => h.payload) ?? stashHits[0];
    if (stash) {
      findings.push({
        severity: stash.payload ? "high" : "medium",
        category: "branch",
        title: `The newest stash carries ${stash.payload ? "the payload" : "the worm's trigger"}`,
        detail: "Applying this stash puts those files on disk. Only the newest stash entry is read; older entries are not checked.",
        path: null,
        repo: mainWorktree,
        evidence: [["Commit", stash.commit.slice(0, 10)]],
        actions: [ACTIONS.dismiss],
        target: { type: "none" },
      });
    }
  }

  return {
    dir,
    unreadableTips,
    remote: remote ? sanitizeUrl(remote) : null,
    strict,
    branches,
    treesScanned,
    findings,
    envFiles: tree.envFiles.map((f) => path.join(dir, f)),
    worktrees: worktreeDirs,
    notes,
  };
}
