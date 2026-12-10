// Process helpers. Everything goes through execFile with argument arrays: no shell,
// so attacker-controlled branch and file names can never become commands.
import { execFile } from "node:child_process";

export interface Bins {
  git: string;
  gh: string;
  ps: string;
  lsof: string;
  plutil: string;
  crontab: string;
  launchctl: string;
  sshKeygen: string;
}

export const DEFAULT_BINS: Bins = {
  git: "git",
  gh: "gh",
  ps: "/bin/ps",
  lsof: "/usr/sbin/lsof",
  plutil: "/usr/bin/plutil",
  crontab: "/usr/bin/crontab",
  launchctl: "/bin/launchctl",
  sshKeygen: "/usr/bin/ssh-keygen",
};

/** Where the scanner looks and what it runs. Tests swap in a temp home and fake tools. */
export interface Context {
  home: string;
  dataDir: string;
  bins: Bins;
  env: NodeJS.ProcessEnv;
  platform: NodeJS.Platform;
  /**
   * Owners (organisations or users on a git host) whose repos follow strict house rules:
   * no root `init` / `api.js`, nothing under public/fonts, one agent hook. In their repos
   * the names alone are findings. Lower case.
   */
  strictOwners: ReadonlyArray<string>;
}

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface RunOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeout?: number;
  maxBuffer?: number;
}

/** Runs a program and always resolves; a failure is a non-zero code. */
export function run(cmd: string, args: ReadonlyArray<string>, opts: RunOptions = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    execFile(
      cmd,
      [...args],
      { timeout: 20000, maxBuffer: 32 * 1024 * 1024, encoding: "utf8", windowsHide: true, ...opts },
      (err, stdout, stderr) => {
        let code = 0;
        if (err) code = typeof err.code === "number" ? err.code : 1;
        resolve({ code, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
      },
    );
  });
}

/** Same, but returns raw bytes (file contents out of git). */
export function runBuffer(
  cmd: string,
  args: ReadonlyArray<string>,
  opts: RunOptions = {},
): Promise<{ code: number; stdout: Buffer }> {
  return new Promise((resolve) => {
    execFile(
      cmd,
      [...args],
      { timeout: 20000, maxBuffer: 4 * 1024 * 1024, encoding: "buffer", windowsHide: true, ...opts },
      (err, stdout) => {
        let code = 0;
        if (err) code = typeof err.code === "number" ? err.code : 1;
        resolve({ code, stdout: Buffer.isBuffer(stdout) ? stdout : Buffer.alloc(0) });
      },
    );
  });
}

// A planted .git/config can run commands through fsmonitor, hooks, a pager or an
// ssh command. Every git call on a scanned repo overrides those, takes no locks,
// never prompts and never talks to a remote (only local plumbing is used).
export const SAFE_GIT_ARGS: ReadonlyArray<string> = [
  "--no-optional-locks",
  "-c", "core.fsmonitor=false",
  "-c", "core.hooksPath=/dev/null",
  "-c", "core.pager=cat",
  "-c", "core.sshCommand=false",
  "-c", "protocol.allow=never",
  "-c", "credential.helper=",
  "-c", "gc.auto=0",
  "-c", "maintenance.auto=false",
];

export function gitEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    ...env,
    GIT_OPTIONAL_LOCKS: "0",
    GIT_TERMINAL_PROMPT: "0",
    GIT_PAGER: "cat",
    GIT_ASKPASS: "false",
    // A partial clone must not download missing objects because of a scan.
    GIT_NO_LAZY_FETCH: "1",
    LC_ALL: "C",
  };
}

export function git(ctx: Context, repoDir: string, args: ReadonlyArray<string>, opts: RunOptions = {}): Promise<RunResult> {
  return run(ctx.bins.git, ["-C", repoDir, ...SAFE_GIT_ARGS, ...args], { ...opts, env: gitEnv(ctx.env) });
}

export function gitBuffer(ctx: Context, repoDir: string, args: ReadonlyArray<string>, opts: RunOptions = {}) {
  return runBuffer(ctx.bins.git, ["-C", repoDir, ...SAFE_GIT_ARGS, ...args], { ...opts, env: gitEnv(ctx.env) });
}
