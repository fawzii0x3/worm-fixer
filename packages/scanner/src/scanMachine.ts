// Machine-level checks: running payloads, things that restart them, editor settings
// that let folderOpen tasks run, and git or agent hooks outside any repo. Read-only.
// Reports paths and reasons, never file contents: rc files and plists can hold secrets.
import { access, readdir, readFile } from "node:fs/promises";
import path from "node:path";

import { git, run, type Context } from "./exec.ts";
import {
  analyzeEditorSettings,
  hasAutomatedForcePush,
  hookCommands,
  isSuspectPersistence,
  isSuspectProcessLine,
  isSuspectShellRc,
  runsPayload,
} from "./matchers.ts";
import { ACTIONS, type FindingDraft } from "./scanRepo.ts";

const exists = (file: string) => access(file).then(() => true, () => false);
const readText = async (file: string, max = 512 * 1024): Promise<string | null> => {
  try {
    return (await readFile(file)).subarray(0, max).toString("utf8");
  } catch {
    return null;
  }
};

export function editorSettingsFiles(ctx: Context): Array<{ editor: string; file: string }> {
  const apps = ["Code", "Code - Insiders", "Cursor", "VSCodium", "Windsurf"];
  const base =
    ctx.platform === "darwin"
      ? path.join(ctx.home, "Library", "Application Support")
      : path.join(ctx.home, ".config");
  return apps.map((editor) => ({ editor, file: path.join(base, editor, "User", "settings.json") }));
}

async function scanProcesses(ctx: Context, out: FindingDraft[], notes: string[]): Promise<void> {
  const ps = await run(ctx.bins.ps, ["-axo", "pid=,command="], { env: ctx.env });
  if (ps.code !== 0) {
    notes.push("Could not list running processes.");
    return;
  }
  for (const line of ps.stdout.split("\n")) {
    if (!isSuspectProcessLine(line)) continue;
    const m = /^ *(\d+) +(.*)$/.exec(line);
    if (!m) continue;
    const pid = Number(m[1]);
    if (pid === process.pid) continue;
    const command = m[2]!;
    const evidence: Array<readonly [string, string]> = [
      ["PID", String(pid)],
      ["Command", command.slice(0, 300)],
    ];
    const cwd = await run(ctx.bins.lsof, ["-a", "-p", String(pid), "-d", "cwd", "-Fn"], { env: ctx.env });
    const cwdLine = cwd.stdout.split("\n").find((l) => l.startsWith("n"));
    if (cwd.code === 0 && cwdLine) evidence.push(["Running in", cwdLine.slice(1)]);
    out.push({
      severity: "high",
      category: "process",
      title: "A payload is running now",
      detail:
        "A JavaScript runtime is running a file the worm uses, or a known dropper is running. Note where it runs from before you kill it; that folder is the entry point.",
      path: null,
      repo: null,
      evidence,
      actions: [ACTIONS.kill, ACTIONS.dismiss],
      target: { type: "process", pid, command },
    });
  }
}

async function plistText(ctx: Context, file: string): Promise<string | null> {
  if (ctx.platform === "darwin") {
    const res = await run(ctx.bins.plutil, ["-convert", "xml1", "-o", "-", "--", file], { env: ctx.env });
    if (res.code === 0) return res.stdout;
  }
  return readText(file);
}

async function scanLaunchAgents(ctx: Context, out: FindingDraft[]): Promise<void> {
  const userDir = path.join(ctx.home, "Library", "LaunchAgents");
  const dirs = ctx.platform === "darwin" ? [userDir, "/Library/LaunchAgents", "/Library/LaunchDaemons"] : [];
  for (const dir of dirs) {
    let names: string[];
    try {
      names = await readdir(dir);
    } catch {
      continue;
    }
    for (const name of names.filter((n) => n.endsWith(".plist"))) {
      const file = path.join(dir, name);
      const content = (await plistText(ctx, file)) ?? "";
      const byName = /VSCodeUpdater/i.test(name);
      const payload = byName || runsPayload(content);
      const force = hasAutomatedForcePush(content);
      if (!payload && !force) continue;
      const label = /<key>Label<\/key>\s*<string>([^<]+)<\/string>/.exec(content)?.[1] ?? name.replace(/\.plist$/, "");
      const mine = dir === userDir;
      out.push({
        severity: payload ? "high" : "medium",
        category: "persistence",
        title: payload ? `Launch agent starts a payload: ${name}` : `Launch agent force-pushes: ${name}`,
        detail: payload
          ? "macOS starts this at login. It matches the worm's command patterns or a known dropper name."
          : "macOS runs this in the background and it contains a force push. Check that you installed it.",
        path: file,
        repo: null,
        evidence: [["Label", label]],
        actions: mine ? [ACTIONS.unloadAgent, ACTIONS.reveal, ACTIONS.dismiss] : [ACTIONS.reveal, ACTIONS.dismiss],
        target: mine ? { type: "agent", plist: file, label } : { type: "file", file },
      });
    }
  }
}

async function scanArtifacts(ctx: Context, out: FindingDraft[]): Promise<void> {
  const candidates = [
    path.join(ctx.home, "0x", "clb"),
    path.join(ctx.home, ".0x", "clb"),
    "/tmp/0x/clb",
    path.join(ctx.home, "VSCodeUpdater"),
    path.join(ctx.home, ".vscode", "VSCodeUpdater"),
    path.join(ctx.home, "Library", "Application Support", "VSCodeUpdater"),
  ];
  for (const file of candidates) {
    if (!(await exists(file))) continue;
    out.push({
      severity: "high",
      category: "persistence",
      title: `Known dropper on disk: ${path.basename(file)}`,
      detail: "This path belongs to the VSCodeUpdater / 0x/clb dropper found on another developer's machine.",
      path: file,
      repo: null,
      evidence: [],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "file", file },
    });
  }
}

async function scanCrontab(ctx: Context, out: FindingDraft[]): Promise<void> {
  const res = await run(ctx.bins.crontab, ["-l"], { env: ctx.env });
  if (res.code !== 0 || !res.stdout.trim()) return;
  const lines = res.stdout.split("\n").filter((l) => !/^\s*#/.test(l));
  const hits = lines.filter((l) => isSuspectPersistence(l)).length;
  if (hits === 0) return;
  out.push({
    severity: "high",
    category: "persistence",
    title: "Crontab runs a payload or a force push",
    detail: `${hits} crontab line${hits === 1 ? "" : "s"} match the worm's patterns. Inspect with \`crontab -l\` and remove with \`crontab -e\`. The lines are not shown here because crontabs can hold secrets.`,
    path: null,
    repo: null,
    evidence: [["Matching lines", String(hits)]],
    actions: [ACTIONS.dismiss],
    target: { type: "none" },
  });
}

async function scanShellRc(ctx: Context, out: FindingDraft[]): Promise<void> {
  for (const name of [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile"]) {
    const file = path.join(ctx.home, name);
    const content = await readText(file);
    if (content === null) continue;
    const lines = content.split("\n");
    const hits = lines.map((l, i) => (!/^\s*#/.test(l) && isSuspectShellRc(l) ? i + 1 : 0)).filter(Boolean);
    if (hits.length === 0) continue;
    out.push({
      severity: "high",
      category: "persistence",
      title: `Shell startup file runs a payload: ${name}`,
      detail: "Every new terminal runs this file. Open it and remove the lines listed. The lines are not shown here because rc files can hold tokens.",
      path: file,
      repo: null,
      evidence: [["Line numbers", hits.slice(0, 20).join(", ")]],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "file", file },
    });
  }
}

async function scanAgentHooks(ctx: Context, out: FindingDraft[]): Promise<void> {
  const files = [
    path.join(ctx.home, ".claude", "settings.json"),
    path.join(ctx.home, ".claude", "settings.local.json"),
    path.join(ctx.home, ".cursor", "hooks.json"),
  ];
  for (const file of files) {
    const content = await readText(file);
    if (content === null) continue;
    const commands = hookCommands(content);
    if (!commands.some((c) => isSuspectPersistence(c))) continue;
    out.push({
      severity: "high",
      category: "persistence",
      title: `Agent hook runs a payload: ${path.basename(file)}`,
      detail: "A user-level Claude or Cursor hook runs on every matching tool call and matches the worm's patterns.",
      path: file,
      repo: null,
      evidence: [],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "file", file },
    });
  }
}

async function scanEditors(ctx: Context, out: FindingDraft[]): Promise<void> {
  for (const { editor, file } of editorSettingsFiles(ctx)) {
    const content = await readText(file);
    if (content === null) continue;
    const settings = analyzeEditorSettings(content);
    if (settings.allowAutomaticTasks === "off" || settings.allowAutomaticTasks === "false") continue;
    out.push({
      severity: settings.automaticTasksOn ? "medium" : "low",
      category: "editor",
      title: settings.automaticTasksOn
        ? `${editor} runs folderOpen tasks without asking`
        : `${editor} does not block folderOpen tasks`,
      detail: settings.automaticTasksOn
        ? "`task.allowAutomaticTasks` is on in your user settings. Opening an infected folder runs its payload at once."
        : "`task.allowAutomaticTasks` is not set to off. Turning it off means no folder can start a task by itself.",
      path: file,
      repo: null,
      evidence: [["Setting now", settings.allowAutomaticTasks ?? "not set"]],
      actions: [ACTIONS.settingOff, ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "setting", file },
    });
  }
  const userTasks = path.join(ctx.home, ".vscode", "tasks.json");
  const tasks = await readText(userTasks);
  if (tasks && /folderOpen|allowAutomaticTasks/.test(tasks)) {
    out.push({
      severity: "medium",
      category: "editor",
      title: "User-level tasks.json has a folderOpen task",
      detail: "A task in ~/.vscode/tasks.json runs by itself. Check that you wrote it.",
      path: userTasks,
      repo: null,
      evidence: [],
      actions: [ACTIONS.quarantine, ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "file", file: userTasks },
    });
  }
}

async function scanGlobalGit(ctx: Context, out: FindingDraft[]): Promise<void> {
  const hooks = await git(ctx, ctx.home, ["config", "--global", "--get", "core.hooksPath"]);
  const hooksPath = hooks.stdout.trim();
  if (hooks.code === 0 && hooksPath) {
    const dir = path.resolve(ctx.home, hooksPath.replace(/^~(?=\/)/, ctx.home));
    let names: string[] = [];
    try {
      names = await readdir(dir);
    } catch {
      // The configured folder is gone: nothing can run from it.
    }
    for (const name of names.filter((n) => !n.endsWith(".sample"))) {
      const file = path.join(dir, name);
      const content = await readText(file, 256 * 1024);
      if (content === null) continue;
      const payload = runsPayload(content);
      if (!payload && !hasAutomatedForcePush(content)) continue;
      out.push({
        severity: payload ? "high" : "medium",
        category: "persistence",
        title: payload ? `Global git hook runs a payload: ${name}` : `Global git hook force-pushes: ${name}`,
        detail: "This hook runs for every repo on the machine through the global `core.hooksPath`.",
        path: file,
        repo: null,
        evidence: [["Hooks folder", dir]],
        actions: [ACTIONS.quarantine, ACTIONS.reveal, ACTIONS.dismiss],
        target: { type: "file", file },
      });
    }
  }
  const aliases = await git(ctx, ctx.home, ["config", "--global", "--get-regexp", "^(alias\\.|url\\..*insteadof$|core\\.sshcommand$)"]);
  if (aliases.code !== 0) return;
  for (const line of aliases.stdout.split("\n")) {
    const space = line.indexOf(" ");
    if (space === -1) continue;
    const key = line.slice(0, space);
    const value = line.slice(space + 1);
    const isAlias = key.startsWith("alias.");
    if (isAlias && !hasAutomatedForcePush(value) && !runsPayload(value)) continue;
    out.push({
      severity: isAlias ? "low" : "medium",
      category: "config",
      title: isAlias ? `Global git alias \`${key.slice(6)}\` force-pushes` : `Global git config \`${key}\` redirects git`,
      detail: "Set in ~/.gitconfig. Fine if you set it; a sign of tampering if you did not.",
      path: path.join(ctx.home, ".gitconfig"),
      repo: null,
      evidence: [["Key", key]],
      actions: [ACTIONS.reveal, ACTIONS.dismiss],
      target: { type: "file", file: path.join(ctx.home, ".gitconfig") },
    });
  }
}

export async function scanMachine(ctx: Context): Promise<{ findings: FindingDraft[]; notes: string[] }> {
  const findings: FindingDraft[] = [];
  const notes: string[] = [];
  await scanProcesses(ctx, findings, notes);
  await scanLaunchAgents(ctx, findings);
  await scanArtifacts(ctx, findings);
  await scanCrontab(ctx, findings);
  await scanShellRc(ctx, findings);
  await scanAgentHooks(ctx, findings);
  await scanEditors(ctx, findings);
  await scanGlobalGit(ctx, findings);
  if (ctx.platform !== "darwin") notes.push("Launch agents are checked on macOS only; systemd units were not checked.");
  return { findings, notes };
}
