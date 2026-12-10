// Test fixtures: a throwaway home folder with fake tools, so the scanner, cleaner and
// rotator are exercised without touching the real machine or a real GitHub account.
// The "payloads" written here are inert text that only looks like the worm.
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import type { Context } from "./exec.ts";

export const FAKE_FONT = `${" ".repeat(300)}global['_V']='0-test';/* inert fixture */\n`;
export const REAL_FONT = Buffer.concat([Buffer.from("wOF2"), Buffer.alloc(256, 7)]);
export const WORM_TASKS = JSON.stringify({
  version: "2.0.0",
  tasks: [
    {
      label: "eslint-check",
      type: "shell",
      command: "node ./public/fonts/fa-solid-400.woff2",
      runOptions: { runOn: "folderOpen" },
    },
  ],
});
export const WORM_SETTINGS = '{\n  "task.allowAutomaticTasks": "on",\n  "terminal.integrated.hideOnStartup": "always"\n}\n';

export interface Fixture {
  home: string;
  ctx: Context;
  /** Writes a fake tool; the script body runs under /bin/sh. */
  tool(name: keyof Context["bins"], body: string): void;
  write(file: string, content: string | Buffer): string;
  git(repo: string, ...args: string[]): string;
  /** Creates a repo with one commit holding `files`. */
  repo(name: string, files: Record<string, string | Buffer>, remote?: string): string;
  cleanup(): void;
}

export function makeFixture(): Fixture {
  const home = realpathSync(mkdtempSync(path.join(os.tmpdir(), "worm-fixer-test-")));
  const binDir = path.join(home, ".fake-bin");
  mkdirSync(binDir);
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: home,
    GIT_CONFIG_GLOBAL: path.join(home, ".gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
  };
  writeFileSync(path.join(home, ".gitconfig"), "[user]\n\tname = Test\n\temail = test@example.com\n[init]\n\tdefaultBranch = main\n");

  const ctx: Context = {
    home,
    dataDir: path.join(home, ".worm-fixer"),
    platform: "darwin",
    strictOwners: ["acme-org"],
    env,
    bins: {
      git: "git",
      gh: path.join(binDir, "gh"),
      ps: path.join(binDir, "ps"),
      lsof: path.join(binDir, "lsof"),
      plutil: path.join(binDir, "plutil"),
      crontab: path.join(binDir, "crontab"),
      launchctl: path.join(binDir, "launchctl"),
      sshKeygen: "/usr/bin/ssh-keygen",
    },
  };

  const fx: Fixture = {
    home,
    ctx,
    tool(name, body) {
      const file = path.join(binDir, name);
      writeFileSync(file, `#!/bin/sh\n${body}\n`);
      chmodSync(file, 0o755);
    },
    write(file, content) {
      const abs = path.isAbsolute(file) ? file : path.join(home, file);
      mkdirSync(path.dirname(abs), { recursive: true });
      writeFileSync(abs, content);
      return abs;
    },
    git(repo, ...args) {
      return execFileSync("git", ["-C", repo, ...args], { env, encoding: "utf8" }).trim();
    },
    repo(name, files, remote) {
      const dir = path.join(home, name);
      mkdirSync(dir, { recursive: true });
      fx.git(dir, "init", "-q");
      if (remote) fx.git(dir, "remote", "add", "origin", remote);
      for (const [file, content] of Object.entries(files)) fx.write(path.join(dir, file), content);
      fx.git(dir, "add", "-A");
      fx.git(dir, "commit", "-q", "-m", "initial");
      return dir;
    },
    cleanup() {
      rmSync(home, { recursive: true, force: true });
    },
  };

  // Quiet defaults: no processes, no crontab, nobody signed in.
  fx.tool("ps", "exit 0");
  fx.tool("lsof", "exit 1");
  fx.tool("plutil", 'for last; do :; done; cat "$last"');
  fx.tool("crontab", "exit 1");
  fx.tool("launchctl", "exit 0");
  fx.tool("gh", 'echo "You are not logged into any GitHub hosts." >&2; exit 1');
  return fx;
}
