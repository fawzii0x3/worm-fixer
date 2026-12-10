import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";

import { makeFixture, type Fixture } from "./fixtures.ts";
import * as rotator from "./rotator.ts";
import { Session } from "./session.ts";

let fx: Fixture;
let session: Session;
const ssh = () => path.join(fx.home, ".ssh");
const ghLog = () => (existsSync(path.join(fx.home, "gh.log")) ? readFileSync(path.join(fx.home, "gh.log"), "utf8") : "");

/** A fake gh that keeps the account's keys in a file and logs every call. */
function installGh(scopes: string) {
  const keys = path.join(fx.home, "gh-keys.json");
  const log = path.join(fx.home, "gh.log");
  fx.tool(
    "gh",
    `
echo "$*" >> "${log}"
case "$1 $2" in
  "auth status")
    echo "github.com"
    echo "  ✓ Logged in to github.com account octo-dev (keyring)"
    echo "  - Active account: true"
    echo "  - Git operations protocol: ssh"
    echo "  - Token: gho_SHOULD_NEVER_BE_READ"
    echo "  - Token scopes: ${scopes}"
    ;;
  "api --paginate") cat "${keys}" ;;
  "ssh-key add")
    case "${scopes}" in
      *admin:public_key*) printf '[{"id":7,"key":"%s","title":"new"}]' "$(cut -d' ' -f1,2 "$3")" > "${keys}" ;;
      *) echo "HTTP 404: needs the admin:public_key scope" >&2; exit 1 ;;
    esac ;;
  "api -X") echo "[]" > "${keys}" ;;
  *) exit 1 ;;
esac`,
  );
}

before(async () => {
  fx = makeFixture();
  execFileSync("/usr/bin/ssh-keygen", ["-t", "ed25519", "-N", "", "-C", "old@laptop", "-f", path.join(ssh(), "id_ed25519"), "-q"], {
    env: { ...fx.ctx.env },
    stdio: ["ignore", "ignore", "ignore"],
    // ssh-keygen needs the folder to exist.
    cwd: (fx.write(".ssh/known_hosts", ""), fx.home),
  });
  const oldPub = readFileSync(path.join(ssh(), "id_ed25519.pub"), "utf8").trim();
  fx.write("gh-keys.json", JSON.stringify([{ id: 3, key: oldPub.split(" ").slice(0, 2).join(" "), title: "old laptop", created_at: "2026-08-05T10:00:00Z" }]));
  installGh("'admin:public_key', 'repo'");
  session = new Session(fx.ctx);
  await session.scan([path.join(fx.home, "nothing-here")]);
});

after(() => fx.cleanup());

test("an unprotected key is a finding and is matched to the account", async () => {
  const finding = session.lastScan!.findings.find((f) => f.category === "credentials");
  assert.match(finding!.title, /SSH key without a passphrase: id_ed25519/);

  const inv = await session.rotationInventory();
  assert.equal(inv.gate.ok, true);
  assert.equal(inv.login, "octo-dev");
  assert.equal(inv.canManageKeys, true);
  assert.deepEqual(inv.accounts[0]!.scopes, ["admin:public_key", "repo"]);
  assert.equal(inv.sshKeys.length, 1);
  assert.equal(inv.sshKeys[0]!.hasPassphrase, false);
  assert.equal(inv.sshKeys[0]!.onGitHub, true);
  assert.equal(inv.sshKeys[0]!.githubKeyId, 3);
  assert.equal(inv.githubKeys[0]!.localFile, path.join(ssh(), "id_ed25519"));
  assert.equal(JSON.stringify(inv).includes("gho_"), false);
});

test("a weak passphrase is refused before anything is written", async () => {
  const before = readdirSync(ssh()).length;
  assert.equal((await session.generateKey("short")).ok, false);
  assert.equal(readdirSync(ssh()).length, before);
});

test("rotate: generate with a passphrase, add, verify, remove the old key, retire it", async () => {
  const made = await session.generateKey("correct horse battery staple");
  assert.equal(made.ok, true, made.message);
  const key = made.value!;
  assert.match(key.publicKey, /^ssh-ed25519 /);
  // The passphrase took: an empty one no longer opens the key.
  assert.throws(() => execFileSync("/usr/bin/ssh-keygen", ["-y", "-P", "", "-f", key.file], { stdio: "ignore" }));
  assert.equal(execFileSync("/usr/bin/ssh-keygen", ["-y", "-P", "correct horse battery staple", "-f", key.file], { encoding: "utf8" }).split(" ")[1], key.publicKey.split(" ")[1]);

  assert.equal((await session.verifyKeyOnGitHub(key.pubFile)).ok, false);
  assert.equal(session.hasVerifiedReplacement, false);
  assert.equal((await session.addKeyToGitHub(key.pubFile)).ok, true);
  assert.equal((await session.verifyKeyOnGitHub(key.pubFile)).ok, true);
  assert.equal(session.hasVerifiedReplacement, true);

  // The replacement is tracked by the session and can never be removed as an "old" key.
  const inv = await session.rotationInventory();
  assert.equal(inv.newKey?.file, key.file);
  assert.equal(inv.newKeyVerified, true);
  assert.equal(inv.githubKeys.find((k) => k.id === 7)?.isNew, true);
  assert.equal(inv.sshKeys.find((k) => k.file === key.file)?.isNew, true);
  const guarded = await session.removeGitHubKey(7);
  assert.equal(guarded.ok, false);
  assert.match(guarded.message, /replacement key/);
  assert.equal(/DELETE user\/keys\/7/.test(ghLog()), false);

  // Removing the old one leaves the fake account with the new key only.
  fx.write("gh-keys.json", JSON.stringify([{ id: 3, key: "ssh-ed25519 OLD" }, { id: 7, key: key.publicKey.split(" ").slice(0, 2).join(" ") }]));
  assert.equal((await session.removeGitHubKey(3)).ok, true);
  assert.match(ghLog(), /api -X DELETE user\/keys\/3/);
  assert.equal((await session.removeGitHubKey(Number.NaN)).ok, false);

  // The new key cannot be retired by mistake; the old one moves out of ~/.ssh.
  assert.equal((await session.retireLocalKey(key.file)).ok, false);
  const old = path.join(ssh(), "id_ed25519");
  assert.equal((await session.retireLocalKey(old)).ok, true);
  assert.equal(existsSync(old), false);
  assert.equal(existsSync(`${old}.pub`), false);
  const retired = path.join(fx.ctx.dataDir, "retired-keys");
  assert.deepEqual(readdirSync(path.join(retired, readdirSync(retired)[0]!)).sort(), ["id_ed25519", "id_ed25519.pub"]);

  assert.equal((await session.appendSshConfig(key.file)).ok, true);
  assert.match(readFileSync(path.join(ssh(), "config"), "utf8"), /Host github\.com\n  IdentityFile .*id_ed25519_github_/);
  assert.equal((await session.appendSshConfig(key.file)).ok, false);

  // The passphrase and the token never reach argv, the log or the report.
  assert.equal(/correct horse|gho_/.test(ghLog() + session.report()), false);
  assert.match(session.report(), /Created id_ed25519_github_/);
});

test("paths outside ~/.ssh are refused", async () => {
  const stray = fx.write("elsewhere/key.pub", "ssh-ed25519 AAAA x");
  assert.equal((await rotator.addKeyToGitHub(fx.ctx, stray, "t")).ok, false);
  assert.equal((await rotator.retireLocalKey(fx.ctx, fx.write("elsewhere/id", "-----BEGIN OPENSSH PRIVATE KEY-----\n"))).ok, false);
});

test("a token without the key scope gets a way forward, not a dead end", async () => {
  installGh("'repo'");
  const inv = await session.rotationInventory();
  assert.equal(inv.canManageKeys, false);
  const pub = readdirSync(ssh()).find((n) => n.endsWith(".pub"))!;
  const res = await session.addKeyToGitHub(path.join(ssh(), pub));
  assert.equal(res.ok, false);
  assert.match(res.message, /gh auth refresh -h github\.com -s admin:public_key/);
});

test("sshConfigSnippet omits macOS-only UseKeychain on linux and quotes spaces", () => {
  assert.match(rotator.sshConfigSnippet("/Users/a/.ssh/id_ed25519", "darwin"), /UseKeychain yes/);
  assert.doesNotMatch(rotator.sshConfigSnippet("/home/a/.ssh/id_ed25519", "linux"), /UseKeychain/);
  assert.match(rotator.sshConfigSnippet("/Users/my user/.ssh/id_ed25519", "darwin"), /IdentityFile "\/Users\/my user\/\.ssh\/id_ed25519"/);
});
