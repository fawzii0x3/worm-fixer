// One analyser for two views of a repo: the files on disk and the tree of a commit.
// It reads file contents as data only. Nothing from a scanned repo is ever executed,
// imported or parsed as code.
import type { Severity } from "@worm-fixer/contracts";

import {
  FONT_EXT_RE,
  analyzeEditorSettings,
  analyzeTasksJson,
  hookCommands,
  isFakeFont,
  isPayloadTargetName,
  isSuspectPersistence,
  normalizeTarget,
  obfuscationReasons,
  packageScriptTargets,
} from "./matchers.ts";

export interface SnapshotEntry {
  path: string;
  size: number;
}

/** A read-only view of a set of files. */
export interface SnapshotSource {
  /** Only the entries for which isInteresting(path) is true. */
  entries: SnapshotEntry[];
  /** File contents, at most `max` bytes; null when missing, a directory or unreadable. */
  read(path: string, max: number): Promise<Buffer | null>;
}

export type IndicatorKind =
  | "payload-file"
  | "fake-font"
  | "fonts-dir"
  | "autorun-task"
  | "editor-setting"
  | "hidden-code"
  | "package-script"
  | "agent-hook";

export interface Indicator {
  kind: IndicatorKind;
  severity: Severity;
  /** Repo-relative path of the file that carries it. */
  path: string;
  title: string;
  detail: string;
}

const CONFIG_BASENAME_RE = /(?:^|\.)config\.[cm]?[jt]s$|^\.(?:eslintrc|prettierrc|babelrc)(?:\.[cm]?js)?$/;
const depth = (p: string) => p.split("/").length;

/** Paths the analyser wants listed. Everything else is skipped while walking. */
export function isInteresting(path: string): boolean {
  if (path === "init" || path === "api.js") return true;
  if (/(^|\/)\.vscode\/(?:ini|ink|tasks\.json|settings\.json)$/.test(path)) return depth(path) <= 5;
  if (/(^|\/)public\/fonts\/[^/]+$/.test(path)) return true;
  const base = path.slice(path.lastIndexOf("/") + 1);
  if (base === "package.json") return depth(path) <= 4;
  if (CONFIG_BASENAME_RE.test(base)) return depth(path) <= 4;
  return path === ".claude/settings.json" || path === ".claude/settings.local.json";
}

const READ_TEXT = 512 * 1024;
const text = (buf: Buffer | null) => (buf ? buf.toString("utf8") : "");

export interface AnalyzeOptions {
  /** The repo belongs to a strict owner (see Context.strictOwners): the names alone are enough. */
  strict: boolean;
}

export interface Analysis {
  indicators: Indicator[];
  /** The analysis read files outside `entries`, so it cannot be reused for another tree. */
  readOutsideEntries: boolean;
}

export async function analyzeSnapshot(source: SnapshotSource, opts: AnalyzeOptions): Promise<Analysis> {
  const indicators: Indicator[] = [];
  let readOutsideEntries = false;
  const listed = new Set(source.entries.map((e) => e.path));
  const hiddenCodeCache = new Map<string, string[]>();

  /** Why a file handed to node looks like a payload; empty when it does not. */
  const payloadReasons = async (path: string): Promise<string[]> => {
    const cached = hiddenCodeCache.get(path);
    if (cached) return cached;
    if (!listed.has(path)) readOutsideEntries = true;
    const buf = await source.read(path, READ_TEXT);
    let reasons: string[] = [];
    if (buf) {
      if (isFakeFont(buf.subarray(0, 4096), path)) reasons = ["a text file named like a font"];
      else reasons = obfuscationReasons(buf.toString("utf8"));
    }
    hiddenCodeCache.set(path, reasons);
    return reasons;
  };

  let autorunSeverity: Severity | null = null;
  const fontDirs = new Map<string, number>();

  for (const entry of source.entries) {
    const path = entry.path;
    const base = path.slice(path.lastIndexOf("/") + 1);

    if (path === "init" || path === "api.js") {
      const reasons = await payloadReasons(path);
      if (reasons.length > 0 || opts.strict) {
        indicators.push({
          kind: "payload-file",
          severity: "high",
          path,
          title: `Payload file at the repo root: ${path}`,
          detail: reasons.length
            ? `A root \`${path}\` with ${reasons.join(", ")}. The worm ran it from the dev and build scripts.`
            : `Repos from this owner keep no root \`${path}\`. The worm ran it from the dev and build scripts.`,
        });
      }
      continue;
    }

    if (/(^|\/)\.vscode\/in[ik]$/.test(path)) {
      indicators.push({
        kind: "payload-file",
        severity: "high",
        path,
        title: `Payload file in .vscode: ${path}`,
        detail: "VS Code has no such file. The worm kept its code here and ran it with node when the folder opened.",
      });
      continue;
    }

    if (/(^|\/)public\/fonts\/[^/]+$/.test(path)) {
      if (FONT_EXT_RE.test(base)) {
        const head = await source.read(path, 4096);
        if (head && isFakeFont(head, base)) {
          indicators.push({
            kind: "fake-font",
            severity: "high",
            path,
            title: `Fake font: ${path}`,
            detail: `A ${entry.size.toLocaleString("en")} byte text file named like a font. The worm hid JavaScript in files like this and ran them with node.`,
          });
          continue;
        }
      }
      if (opts.strict) {
        const dir = path.slice(0, path.lastIndexOf("/"));
        fontDirs.set(dir, (fontDirs.get(dir) ?? 0) + 1);
      }
      continue;
    }

    if (base === "tasks.json") {
      const tasks = analyzeTasksJson(text(await source.read(path, READ_TEXT)));
      const root = path.replace(/\.vscode\/tasks\.json$/, "");
      const bad = [...tasks.payloadTargets];
      for (const target of tasks.autoTargets) {
        if (bad.includes(target)) continue;
        const reasons = await payloadReasons(root + normalizeTarget(target));
        if (reasons.length) bad.push(target);
      }
      if (bad.length > 0) {
        autorunSeverity = "high";
        indicators.push({
          kind: "autorun-task",
          severity: "high",
          path,
          title: tasks.folderOpen ? "Editor task runs a payload when the folder opens" : "Editor task runs a payload",
          detail: `A task runs ${bad.map((t) => `\`${t}\``).join(", ")} with a JavaScript runtime${
            tasks.folderOpen ? " as soon as the folder is opened in VS Code or Cursor" : ""
          }.`,
        });
      } else if (tasks.folderOpen) {
        const severity: Severity = opts.strict ? "high" : "low";
        autorunSeverity ??= severity;
        indicators.push({
          kind: "autorun-task",
          severity,
          path,
          title: "Editor task runs when the folder opens",
          detail: `Runs by itself on folder open: ${tasks.autoCommands.map((c) => `\`${c.slice(0, 160)}\``).join(", ") || "a task"}. ${
            opts.strict ? "Repos from this owner have no legitimate one." : "Check that you wrote it."
          }`,
        });
      }
      continue;
    }

    if (base === "settings.json" && path.includes(".vscode/")) {
      const settings = analyzeEditorSettings(text(await source.read(path, READ_TEXT)));
      if (settings.automaticTasksOn) {
        indicators.push({
          kind: "editor-setting",
          severity: "medium",
          path,
          title: "Workspace turns automatic tasks on",
          detail: `\`task.allowAutomaticTasks\` is on${
            settings.hidesTerminal ? " and the terminal is hidden on startup" : ""
          }, so folderOpen tasks run without asking.`,
        });
      }
      continue;
    }

    if (base === "package.json") {
      const root = path.slice(0, path.length - "package.json".length);
      const badScripts: string[] = [];
      const badTargets = new Set<string>();
      for (const hit of packageScriptTargets(text(await source.read(path, READ_TEXT)))) {
        const bad = [...hit.targets];
        for (const target of hit.allTargets) {
          if (bad.includes(target)) continue;
          const rel = normalizeTarget(target);
          if (rel.startsWith("/") || rel.includes("..")) continue;
          if ((await payloadReasons(root + rel)).length) bad.push(target);
        }
        if (bad.length === 0) continue;
        badScripts.push(hit.name);
        bad.forEach((t) => badTargets.add(t));
      }
      if (badScripts.length > 0) {
        const names = badScripts.map((n) => `\`${n}\``).join(", ");
        indicators.push({
          kind: "package-script",
          severity: "high",
          path,
          title: `Package script runs a payload: ${path}`,
          detail: `${badScripts.length === 1 ? "The script" : "The scripts"} ${names} run ${[...badTargets].map((t) => `\`${t}\``).join(", ")} with a JavaScript runtime. The worm prefixed dev and build scripts like this.`,
        });
      }
      continue;
    }

    if (path === ".claude/settings.json" || path === ".claude/settings.local.json") {
      const commands = hookCommands(text(await source.read(path, READ_TEXT)));
      const suspect = commands.filter((c) => isSuspectPersistence(c) || isPayloadTargetName(c.trim()));
      const foreign = commands.filter((c) => !/\.claude\/hooks\/guard-commands\.ts"?$/.test(c.trim()));
      if (suspect.length > 0) {
        indicators.push({
          kind: "agent-hook",
          severity: "high",
          path,
          title: "Claude hook runs a payload",
          detail: "A hook in this file runs on every matching tool call and matches the worm's command patterns.",
        });
      } else if (opts.strict && foreign.length > 0) {
        indicators.push({
          kind: "agent-hook",
          severity: "medium",
          path,
          title: "Claude hook other than guard-commands.ts",
          detail: "Repos from this owner allow one hook, `.claude/hooks/guard-commands.ts`. This file has another.",
        });
      }
      continue;
    }

    // Config files: the worm packed its code onto one line or pushed it off-screen.
    if (entry.size >= 2000 || (opts.strict && /^prettier\.config\./.test(base) && entry.size > 1024)) {
      const reasons = entry.size >= 2000 ? await payloadReasons(path) : [];
      if (reasons.length > 0) {
        indicators.push({
          kind: "hidden-code",
          severity: "high",
          path,
          title: `Hidden code in ${path}`,
          detail: `${entry.size.toLocaleString("en")} bytes with ${reasons.join(", ")}. Running the tool that loads this config runs the code.`,
        });
      } else if (opts.strict && /^prettier\.config\./.test(base) && entry.size > 1024) {
        indicators.push({
          kind: "hidden-code",
          severity: "medium",
          path,
          title: `Oversized ${path}`,
          detail: `${entry.size.toLocaleString("en")} bytes; the clean file is about 136 bytes. A poisoned one was 30 KB.`,
        });
      }
    }
  }

  for (const [dir, count] of fontDirs) {
    indicators.push({
      kind: "fonts-dir",
      severity: "medium",
      path: dir,
      title: `${count} other file${count === 1 ? "" : "s"} under ${dir}`,
      detail: "Repos from this owner keep no files under public/fonts. Every wave of the worm added a font set there to hide its payload among.",
    });
  }

  // An "automatic tasks on" setting next to a payload task is the worm's exact pair.
  if (autorunSeverity === "high") {
    for (const ind of indicators) if (ind.kind === "editor-setting") ind.severity = "high";
  }
  return { indicators, readOutsideEntries };
}

const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1 };
export const maxSeverity = (list: ReadonlyArray<{ severity: Severity }>): Severity =>
  list.reduce<Severity>((acc, i) => (RANK[i.severity] > RANK[acc] ? i.severity : acc), "low");
export const severityRank = (s: Severity): number => RANK[s];
