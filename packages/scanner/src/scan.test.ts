import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, symlinkSync } from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";

import type { Finding } from "@worm-fixer/contracts";

import { listQuarantine, restoreEntry } from "./cleaner.ts";
import { FAKE_FONT, REAL_FONT, WORM_SETTINGS, WORM_TASKS, makeFixture, type Fixture } from "./fixtures.ts";
import { limits } from "./scanRepo.ts";
import { Session } from "./session.ts";
import { workingTreeSource } from "./sources.ts";

let fx: Fixture;
let session: Session;
let findings: ReadonlyArray<Finding>;
const titled = (re: RegExp, repo?: string) =>
  findings.filter((f) => re.test(f.title) && (!repo || f.repo === path.join(fx.home, repo)));

before(async () => {
  fx = makeFixture();

  // A clean project with a real font and an ordinary build script.
  fx.repo("code/clean", {
    "package.json": JSON.stringify({ scripts: { build: "node scripts/build.mjs", dev: "vite" } }),
    "scripts/build.mjs": "console.log('build');\n",
    "public/fonts/inter.woff2": REAL_FONT,
    "eslint.config.js": "export default [];\n",
    ".vscode/tasks.json": JSON.stringify({ tasks: [{ label: "build", command: "npm run build" }] }),
    ".gitignore": ".env\n",
    ".env": "SECRET=never-read\n",
  });

  // An unrelated project infected on disk: how the worm first arrived.
  fx.repo("code/infected", {
    "public/fonts/fa-solid-400.woff2": FAKE_FONT,
    "public/fonts/real.woff2": REAL_FONT,
    ".vscode/tasks.json": WORM_TASKS,
    ".vscode/settings.json": WORM_SETTINGS,
    "eslint.config.js": `export default [];\n${"global['a']=require('b');".repeat(400)}\n`,
    ".env": "SECRET=never-read\n",
  });

  // A strict-owner checkout that is clean on disk but has a stale forged branch,
  // plus a second branch with work that exists nowhere else.
  const apps = fx.repo("code/acme-apps", { "README.md": "apps\n", ".gitignore": ".env\n" }, "https://x-token:abc123@github.com/Acme-Org/acme-apps.git");
  fx.git(apps, "update-ref", "refs/remotes/origin/main", "HEAD");
  fx.git(apps, "checkout", "-q", "-b", "feat/stale");
  fx.write(path.join(apps, "init"), "require('x')\n");
  fx.write(path.join(apps, "package.json"), JSON.stringify({ scripts: { dev: "node init && vite" } }));
  fx.git(apps, "add", "-A");
  fx.git(apps, "commit", "-q", "-m", "chore: update coverage badge [skip ci]");
  fx.git(apps, "checkout", "-q", "main");
  // A worktree parked in a dot folder, outside anything the walk would reach.
  fx.git(apps, "worktree", "add", "-q", "-b", "wt-branch", path.join(fx.home, ".tool", "deep", "a", "b", "c", "d", "e", "f", "wt"));
  fx.write(path.join(fx.home, ".tool", "deep", "a", "b", "c", "d", "e", "f", "wt", ".vscode", "ink"), "x\n");

  // A clean checkout whose record of the remote, and whose stash, still carry the worm.
  const stale = fx.repo("code/stale-remote", { "README.md": "ok\n" }, "https://github.com/example/stale.git");
  fx.write(path.join(stale, ".vscode/tasks.json"), WORM_TASKS);
  fx.write(path.join(stale, ".vscode/settings.json"), WORM_SETTINGS);
  fx.git(stale, "add", "-A");
  fx.git(stale, "commit", "-q", "-m", "trigger");
  fx.git(stale, "update-ref", "refs/remotes/origin/feat/a", "HEAD");
  fx.git(stale, "update-ref", "refs/remotes/origin/HEAD", "HEAD");
  fx.write(path.join(stale, "public/fonts/fa-solid-400.woff2"), FAKE_FONT);
  fx.git(stale, "add", "-A");
  fx.git(stale, "commit", "-q", "-m", "payload");
  fx.git(stale, "update-ref", "refs/remotes/origin/feat/b", "HEAD");
  fx.git(stale, "reset", "-q", "--hard", "HEAD~2");
  fx.write(path.join(stale, "public/fonts/fa-solid-500.ttf"), FAKE_FONT);
  fx.git(stale, "stash", "push", "-q", "-u");

  // Machine-level plants.
  fx.tool(
    "ps",
    [
      "echo '  101 /bin/zsh -c grep node init package.json'",
      "echo '  202 /usr/local/bin/node ./public/fonts/fa-solid-400.woff2'",
      "echo '  303 node server.js'",
    ].join("\n"),
  );
  fx.tool("crontab", "echo '*/5 * * * * cd ~/code/x && git push --force origin main'");
  fx.write("Library/LaunchAgents/com.example.VSCodeUpdater.plist", "<plist><dict><key>Label</key><string>com.example.updater</string></dict></plist>");
  fx.write("Library/LaunchAgents/com.example.fine.plist", "<plist><dict><key>Label</key><string>com.example.fine</string><string>/usr/bin/true</string></dict></plist>");
  fx.write(".zshrc", "export PATH=$PATH\nalias gpf='git push -f'\nnode ~/.cache/.vscode/ini &\n");
  fx.write("Library/Application Support/Code/User/settings.json", '{\n  // keep me\n  "task.allowAutomaticTasks": "on"\n}\n');
  fx.write("Library/Application Support/Cursor/User/settings.json", '{ "task.allowAutomaticTasks": "off" }\n');

  session = new Session(fx.ctx);
  findings = (await session.scan([path.join(fx.home, "code")])).findings;
});

after(() => fx.cleanup());

test("a clean project raises nothing", () => {
  assert.deepEqual(findings.filter((f) => f.repo === path.join(fx.home, "code/clean")).map((f) => f.title), []);
});

test("an infected checkout: fake font, folderOpen task, settings, hidden config code", () => {
  const repo = "code/infected";
  assert.equal(titled(/^Fake font/, repo).length, 1);
  assert.equal(titled(/real\.woff2/, repo).length, 0);
  assert.equal(titled(/Editor task runs a payload when the folder opens/, repo)[0]?.severity, "high");
  assert.equal(titled(/Workspace turns automatic tasks on/, repo)[0]?.severity, "high");
  assert.equal(titled(/Hidden code in eslint\.config\.js/, repo).length, 1);
  assert.equal(titled(/`\.env` is not ignored/, repo).length, 1);
  // The checked-out branch carries it too, so it cannot be deleted from here.
  const branch = titled(/Local branch `main` carries the payload/, repo)[0];
  assert.ok(branch);
  assert.equal(branch.actions.some((a) => a.id === "delete-branch"), false);
});

test("a strict-owner checkout: stale forged branch found though the disk is clean", () => {
  const stale = titled(/Local branch `feat\/stale`/, "code/acme-apps")[0];
  assert.ok(stale);
  assert.equal(stale.severity, "high");
  const evidence = Object.fromEntries(stale.evidence);
  assert.match(evidence["Carries"]!, /init/);
  assert.match(evidence["Carries"]!, /package\.json/);
  assert.equal(evidence["Also on a remote-tracking branch"], "no");
  assert.match(evidence["Commits on no other branch or remote"]!, /^1 /);
  assert.equal(evidence["Subject"], "chore: update coverage badge [skip ci]");
  assert.ok(stale.actions.some((a) => a.id === "delete-branch"));
});

test("a worktree outside the searched folders is still scanned", () => {
  assert.equal(findings.filter((f) => /Payload file in \.vscode: \.vscode\/ink/.test(f.title)).length, 1);
});

test("credentials in a remote URL never reach the result", () => {
  const json = JSON.stringify(session.lastScan);
  assert.equal(json.includes("abc123"), false);
  assert.equal(json.includes("never-read"), false);
  assert.match(json, /https:\/\/github\.com\/Acme-Org\/acme-apps\.git/);
});

test("machine checks: process, launch agent, crontab, shell rc, editor", () => {
  const procs = findings.filter((f) => f.category === "process");
  assert.equal(procs.length, 1);
  assert.match(Object.fromEntries(procs[0]!.evidence)["PID"]!, /^202$/);
  assert.equal(titled(/Launch agent starts a payload: com\.example\.VSCodeUpdater\.plist/).length, 1);
  assert.equal(titled(/com\.example\.fine/).length, 0);
  assert.equal(titled(/Crontab runs/).length, 1);
  const rc = titled(/Shell startup file runs a payload: \.zshrc/)[0];
  assert.ok(rc);
  assert.equal(Object.fromEntries(rc.evidence)["Line numbers"], "3");
  assert.equal(titled(/^Code runs folderOpen tasks without asking/).length, 1);
  assert.equal(titled(/^Cursor/).length, 0);
});

test(".env files are listed by path and marked when their repo is flagged", () => {
  const env = session.lastScan!.envFiles;
  assert.deepEqual(env.map((e) => [path.relative(fx.home, e.path), e.inFlaggedRepo]), [
    ["code/clean/.env", false],
    ["code/infected/.env", true],
  ]);
});

test("rotation is blocked while the worm can still run", async () => {
  assert.equal(session.gate().ok, false);
  const res = await session.generateKey("a long enough passphrase");
  assert.equal(res.ok, false);
  assert.equal(existsSync(path.join(fx.home, ".ssh")), false);
});

test("quarantine moves the file, records it, and restore puts it back", async () => {
  const font = titled(/^Fake font/, "code/infected")[0]!;
  const original = font.path!;
  assert.match((await session.preview(font.id, "quarantine"))!, /fa-solid-400\.woff2/);
  const res = await session.act(font.id, "quarantine");
  assert.equal(res.ok, true);
  assert.equal(res.finding?.status, "resolved");
  assert.equal(existsSync(original), false);

  const [entry] = await listQuarantine(fx.ctx);
  assert.equal(entry!.original, original);
  assert.equal(entry!.size, Buffer.byteLength(FAKE_FONT));
  assert.match(entry!.sha256!, /^[0-9a-f]{64}$/);
  assert.equal(statSync(entry!.stored!).mode & 0o777, 0o400);
  assert.match(entry!.stored!, /\.quarantined$/);

  // A finding cannot be acted on twice.
  assert.equal((await session.act(font.id, "quarantine")).ok, false);

  assert.equal((await restoreEntry(fx.ctx, entry!.id)).ok, true);
  assert.equal(readFileSync(original, "utf8"), FAKE_FONT);
  assert.equal((await restoreEntry(fx.ctx, entry!.id)).ok, false);
});

test("delete-branch only deletes the commit that was scanned, and can be undone", async () => {
  const apps = path.join(fx.home, "code/acme-apps");
  const stale = titled(/Local branch `feat\/stale`/, "code/acme-apps")[0]!;
  const commit = fx.git(apps, "rev-parse", "feat/stale");
  // The confirmation text says the branch holds work that exists nowhere else.
  assert.match((await session.preview(stale.id, "delete-branch"))!, /WARNING: 1 commit on this branch exists on no other branch, tag or remote-tracking branch/);

  // The branch moves after the scan: refuse.
  fx.git(apps, "update-ref", "refs/heads/feat/stale", "main");
  assert.match((await session.act(stale.id, "delete-branch")).message, /moved since the scan/);
  fx.git(apps, "update-ref", "refs/heads/feat/stale", commit);

  const res = await session.act(stale.id, "delete-branch");
  assert.equal(res.ok, true);
  assert.throws(() => fx.git(apps, "rev-parse", "--verify", "-q", "refs/heads/feat/stale"));

  const entry = (await listQuarantine(fx.ctx)).find((e) => e.kind === "branch")!;
  assert.equal(entry.commit, commit);
  assert.equal((await restoreEntry(fx.ctx, entry.id)).ok, true);
  assert.equal(fx.git(apps, "rev-parse", "feat/stale"), commit);
});

test("kill refuses a PID that now belongs to another program", async () => {
  const proc = findings.find((f) => f.category === "process")!;
  fx.tool("ps", "echo '  202 /usr/bin/vim notes.txt'");
  const res = await session.act(proc.id, "kill");
  assert.equal(res.ok, false);
  assert.match(res.message, /different program/);
  // Gone entirely: nothing to kill, and the finding closes.
  fx.tool("ps", "exit 1");
  assert.equal((await session.act(proc.id, "kill")).ok, true);
});

test("editor setting is switched off in place with a backup", async () => {
  const code = titled(/^Code runs folderOpen tasks/)[0]!;
  assert.equal((await session.act(code.id, "set-setting-off")).ok, true);
  const text = readFileSync(code.path!, "utf8");
  assert.match(text, /"task\.allowAutomaticTasks": "off"/);
  assert.match(text, /\/\/ keep me/);
  const backup = (await listQuarantine(fx.ctx)).find((e) => e.kind === "backup")!;
  assert.match(readFileSync(backup.stored!, "utf8"), /"on"/);
});

test("the gate opens once live findings are handled, and the report never says clean", async () => {
  for (const f of findings) {
    if (f.status === "open" && f.severity === "high" && f.category === "persistence") {
      const action = f.actions.some((a) => a.id === "unload-agent") ? "unload-agent" : "dismiss";
      assert.equal((await session.act(f.id, action)).ok, true, f.title);
    }
  }
  assert.equal(existsSync(path.join(fx.home, "Library/LaunchAgents/com.example.VSCodeUpdater.plist")), false);
  assert.equal(session.gate().ok, true);

  const report = session.report();
  assert.match(report, /does not call the machine clean/);
  assert.match(report, /Removed or changed/);
  assert.match(report, /Reviewed and kept/);
  assert.equal(/abc123|never-read/.test(report), false);
});

test("dismissed findings can be reopened", async () => {
  const dismissed = findings.find((f) => f.status === "dismissed")!;
  assert.equal((await session.act(dismissed.id, "reopen")).ok, true);
  assert.equal(dismissed.status, "open");
});

test("remote-tracking branches and the newest stash are read, and cannot be deleted from here", () => {
  const repo = "code/stale-remote";
  assert.equal(findings.filter((f) => f.repo === path.join(fx.home, repo) && f.category !== "branch").length, 0);
  const [remote] = titled(/remote-tracking branch/, repo);
  assert.ok(remote);
  assert.match(remote.title, /^2 remote-tracking branches/);
  assert.equal(remote.severity, "medium");
  assert.deepEqual(remote.actions.map((a) => a.id), ["dismiss"]);
  const ev = Object.fromEntries(remote.evidence);
  assert.equal(ev["With the payload itself"], "1");
  assert.equal(ev["With the trigger only"], "1");
  assert.match(ev["Branches"] ?? "", /origin\/feat\/a .*origin\/feat\/b/);
  assert.doesNotMatch(ev["Branches"] ?? "", /origin\/HEAD/);
  const [stash] = titled(/newest stash/, repo);
  assert.ok(stash);
  assert.equal(stash.severity, "high");
  assert.match(stash.title, /carries the payload/);
  assert.deepEqual(stash.actions.map((a) => a.id), ["dismiss"]);
  const summary = session.lastScan?.repos.find((r) => r.dir === path.join(fx.home, repo));
  assert.equal(summary?.branches, 1);
});

test("a dismissal is remembered by the next scan, until it is reopened or the finding changes", async () => {
  const roots = [path.join(fx.home, "code")];
  const pick = (s: Session, re: RegExp) => s.lastScan?.findings.find((f) => re.test(f.title) && f.repo === path.join(fx.home, "code/stale-remote"));
  const first = pick(session, /newest stash/);
  assert.ok(first);
  assert.equal((await session.act(first.id, "dismiss")).ok, true);
  assert.equal(statSync(path.join(fx.ctx.dataDir, "dismissed.json")).mode & 0o777, 0o600);

  const second = new Session(fx.ctx);
  await second.scan(roots);
  const again = pick(second, /newest stash/);
  assert.equal(again?.status, "dismissed");
  assert.match(again?.resolution ?? "", /Marked as not a problem by the user on \d{4}-/);
  // Nothing else was silenced along with it.
  assert.equal(pick(second, /remote-tracking branch/)?.status, "open");

  assert.equal((await second.act(again!.id, "reopen")).ok, true);
  const third = new Session(fx.ctx);
  await third.scan(roots);
  assert.equal(pick(third, /newest stash/)?.status, "open");

  // A running payload is shown again every time, whatever was decided before.
  fx.tool("ps", "echo '  202 /usr/local/bin/node ./public/fonts/fa-solid-400.woff2'");
  await third.scan(roots);
  const live = third.lastScan?.findings.find((f) => f.category === "process" && f.severity === "high" && f.status === "open");
  assert.ok(live);
  assert.equal((await third.act(live.id, "dismiss")).ok, true);
  const fourth = new Session(fx.ctx);
  await fourth.scan(roots);
  assert.equal(fourth.lastScan?.findings.find((f) => f.category === "process" && f.title === live.title)?.status, "open");
});

test("the delete warning is counted when asked, so the last of two branches on one commit is warned about", async () => {
  const own = makeFixture();
  try {
    const repo = own.repo("code/twins", { "README.md": "ok\n" });
    own.git(repo, "checkout", "-q", "-b", "feat/a");
    own.write(path.join(repo, "public/fonts/fa-solid-400.woff2"), FAKE_FONT);
    own.git(repo, "add", "-A");
    own.git(repo, "commit", "-q", "-m", "forged");
    own.git(repo, "branch", "feat/b");
    own.git(repo, "checkout", "-q", "main");
    const s = new Session(own.ctx);
    const found = (await s.scan([path.join(own.home, "code")])).findings;
    const a = found.find((f) => /feat\/a/.test(f.title));
    const b = found.find((f) => /feat\/b/.test(f.title));
    assert.ok(a && b);
    assert.match((await s.preview(a.id, "delete-branch"))!, /no work is lost/);
    assert.equal((await s.act(a.id, "delete-branch")).ok, true);
    assert.match((await s.preview(b.id, "delete-branch"))!, /WARNING: 1 commit on this branch exists on no other branch/);
  } finally {
    own.cleanup();
  }
});

test("a remembered dismissal ends when the file it was about changes", async () => {
  const own = makeFixture();
  try {
    const repo = own.repo("code/tasks", { ".vscode/tasks.json": WORM_TASKS, "README.md": "x\n" });
    const roots = [path.join(own.home, "code")];
    const task = (s: Session) => s.lastScan?.findings.find((f) => f.path === path.join(repo, ".vscode/tasks.json"));
    const s1 = new Session(own.ctx);
    await s1.scan(roots);
    assert.equal(task(s1)?.status, "open");
    assert.equal((await s1.act(task(s1)!.id, "dismiss")).ok, true);

    const s2 = new Session(own.ctx);
    await s2.scan(roots);
    assert.equal(task(s2)?.status, "dismissed");

    // Same task label, same title, different bytes.
    own.write(path.join(repo, ".vscode/tasks.json"), WORM_TASKS.replace("}]}", "}],\"x\":1}"));
    const s3 = new Session(own.ctx);
    await s3.scan(roots);
    assert.equal(task(s3)?.status, "open");
  } finally {
    own.cleanup();
  }
});

test("when a repository has more tips than the cap, local branches are read before remote-tracking ones", async () => {
  const own = makeFixture();
  const before = limits.maxTrees;
  try {
    const repo = own.repo("code/many", { "README.md": "x\n" }, "https://github.com/example/many.git");
    // An old local branch with the payload, then several newer remote-tracking tips.
    own.git(repo, "checkout", "-q", "-b", "old-local");
    own.write(path.join(repo, "public/fonts/fa-solid-400.woff2"), FAKE_FONT);
    own.git(repo, "add", "-A");
    execFileSync("git", ["-C", repo, "commit", "-q", "-m", "forged"], { env: { ...own.ctx.env, GIT_COMMITTER_DATE: "2020-01-01T00:00:00Z" } });
    own.git(repo, "checkout", "-q", "main");
    for (let i = 0; i < 4; i += 1) {
      own.write(path.join(repo, "n.txt"), `${i}\n`);
      own.git(repo, "add", "-A");
      own.git(repo, "commit", "-q", "-m", `c${i}`);
      own.git(repo, "update-ref", `refs/remotes/origin/r${i}`, "HEAD");
    }
    limits.maxTrees = 2;
    const s = new Session(own.ctx);
    const result = await s.scan([path.join(own.home, "code")]);
    assert.ok(result.findings.some((f) => /old-local/.test(f.title)));
    assert.ok(result.notes.some((n) => /read every local branch tip .* 3 older remote-tracking tips were not read/.test(n)), result.notes.join("\n"));
  } finally {
    limits.maxTrees = before;
    own.cleanup();
  }
});

test("workingTreeSource refuses symlinks that point outside the checkout", async () => {
  const own = makeFixture();
  try {
    const secret = own.write("outside-secret.txt", "global['_V']='secret';");
    const repo = own.repo("code/linky", { "README.md": "ok\n" });
    mkdirSync(path.join(repo, "public/fonts"), { recursive: true });
    symlinkSync(secret, path.join(repo, "public/fonts/fa.woff2"));
    const tree = await workingTreeSource(repo);
    assert.equal(await tree.source.read("public/fonts/fa.woff2", 4096), null);
  } finally {
    own.cleanup();
  }
});

test("restoreEntry returns an error cleanly when the quarantined file is missing", async () => {
  const own = makeFixture();
  try {
    const repo = own.repo("code/gone", { "public/fonts/fa.woff2": FAKE_FONT });
    const s = new Session(own.ctx);
    await s.scan([path.join(own.home, "code")]);
    const font = s.lastScan!.findings.find((f) => f.path === path.join(repo, "public/fonts/fa.woff2"))!;
    assert.equal((await s.act(font.id, "quarantine")).ok, true);
    const entry = (await listQuarantine(own.ctx))[0]!;
    rmSync(entry.stored!);
    const res = await restoreEntry(own.ctx, entry.id);
    assert.equal(res.ok, false);
    assert.match(res.message, /no longer there/);
  } finally {
    own.cleanup();
  }
});
