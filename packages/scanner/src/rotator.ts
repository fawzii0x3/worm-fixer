// SSH key and GitHub credential rotation. The order matters: add the new key and
// check it is on the account before the old one is removed, or the account is locked
// out of git. Tokens are never read: `gh` holds them and is only asked to act.
import { spawn } from "node:child_process";
import { appendFile, chmod, copyFile, mkdir, mkdtemp, open, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import type { GeneratedKey, GhAccount, GitHubKeyInfo, SshKeyInfo, StepResult } from "@worm-fixer/contracts";

import { run, type Context } from "./exec.ts";

const sshDir = (ctx: Context) => path.join(ctx.home, ".ssh");
const stamp = () => new Date().toISOString().replace(/[-:]/g, "").slice(0, 15);

/** The base64 blob of a public key line: what identifies a key on GitHub. */
export const keyBlob = (publicKey: string): string | null => publicKey.trim().split(/\s+/)[1] ?? null;

async function isPrivateKey(file: string): Promise<boolean> {
  let handle;
  try {
    handle = await open(file, "r");
    const buf = Buffer.alloc(64);
    const { bytesRead } = await handle.read(buf, 0, 64, 0);
    return /^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(buf.toString("latin1", 0, bytesRead));
  } catch {
    return false;
  } finally {
    await handle?.close().catch(() => {});
  }
}

/** Private keys in ~/.ssh. Reads the public half and the fingerprint, never the key itself. */
export async function listSshKeys(ctx: Context): Promise<Array<SshKeyInfo & { blob: string | null }>> {
  let names: string[];
  try {
    names = await readdir(sshDir(ctx));
  } catch {
    return [];
  }
  const keys: Array<SshKeyInfo & { blob: string | null }> = [];
  for (const name of names.sort()) {
    if (name.endsWith(".pub") || /^(known_hosts|config|authorized_keys)/.test(name)) continue;
    const file = path.join(sshDir(ctx), name);
    const info = await stat(file).catch(() => null);
    if (!info?.isFile() || info.size > 64 * 1024 || !(await isPrivateKey(file))) continue;

    // An empty passphrase that works means the key is unprotected on disk.
    const probe = await run(ctx.bins.sshKeygen, ["-y", "-P", "", "-f", file], { env: ctx.env });
    const hasPassphrase = probe.code === 0 ? false : /incorrect passphrase|passphrase/i.test(probe.stderr) ? true : null;

    const pubFile = `${file}.pub`;
    let publicKey = await readFile(pubFile, "utf8").catch(() => null);
    const hasPub = publicKey !== null;
    if (publicKey === null && probe.code === 0) publicKey = probe.stdout;

    let fingerprint: string | null = null;
    let type = "unknown";
    let comment = "";
    const print = await run(ctx.bins.sshKeygen, ["-l", "-f", hasPub ? pubFile : file], { env: ctx.env });
    const m = /^(\d+) (\S+) (.*) \(([^)]+)\)\s*$/.exec(print.stdout.trim());
    if (print.code === 0 && m) {
      fingerprint = m[2]!;
      comment = m[3]!;
      type = m[4]!;
    }
    keys.push({
      file,
      pubFile: hasPub ? pubFile : null,
      type,
      fingerprint,
      comment,
      hasPassphrase,
      modified: info.mtime.toISOString(),
      onGitHub: null,
      githubKeyId: null,
      isNew: false,
      blob: publicKey ? keyBlob(publicKey) : null,
    });
  }
  return keys;
}

/** Signed-in gh accounts and scopes, parsed from `gh auth status`. The token line is dropped unread. */
export async function ghAccounts(ctx: Context): Promise<{ installed: boolean; accounts: GhAccount[] }> {
  const res = await run(ctx.bins.gh, ["auth", "status"], { env: ctx.env });
  const out = `${res.stdout}\n${res.stderr}`;
  if (res.code !== 0 && !/Logged in to/.test(out)) {
    return { installed: !/ENOENT|not found/i.test(res.stderr) && res.code !== 127, accounts: [] };
  }
  const accounts: GhAccount[] = [];
  let current: { host: string; login: string; active: boolean; protocol: string | null; scopes: string[] } | null = null;
  for (const line of out.split("\n")) {
    if (/Token:/.test(line)) continue;
    const login = /Logged in to (\S+) account (\S+)/.exec(line);
    if (login) {
      current = { host: login[1]!, login: login[2]!, active: false, protocol: null, scopes: [] };
      accounts.push(current);
      continue;
    }
    if (!current) continue;
    if (/Active account: true/.test(line)) current.active = true;
    const protocol = /Git operations protocol: (\S+)/.exec(line);
    if (protocol) current.protocol = protocol[1]!;
    const scopes = /Token scopes: (.*)$/.exec(line);
    if (scopes) current.scopes = scopes[1]!.split(",").map((s) => s.trim().replace(/^'|'$/g, "")).filter(Boolean);
  }
  return { installed: true, accounts };
}

interface RawGitHubKey {
  id: number;
  key: string;
  title?: string;
  created_at?: string;
}

/**
 * SSH keys on the account. `user/keys` needs a key scope and gives titles and dates;
 * the public `users/<login>/keys` needs none and gives ids and keys only.
 */
export async function githubKeys(ctx: Context, login: string | null): Promise<{ keys: RawGitHubKey[]; detailed: boolean; error: string | null }> {
  const full = await run(ctx.bins.gh, ["api", "--paginate", "user/keys"], { env: ctx.env });
  if (full.code === 0) {
    try {
      return { keys: JSON.parse(full.stdout) as RawGitHubKey[], detailed: true, error: null };
    } catch {
      // Fall through to the public endpoint.
    }
  }
  if (!login || !/^[A-Za-z0-9-]+$/.test(login)) return { keys: [], detailed: false, error: "Not signed in to gh." };
  const pub = await run(ctx.bins.gh, ["api", "--paginate", `users/${login}/keys`], { env: ctx.env });
  if (pub.code !== 0) return { keys: [], detailed: false, error: pub.stderr.trim().slice(0, 200) || "gh api failed." };
  try {
    return { keys: JSON.parse(pub.stdout) as RawGitHubKey[], detailed: false, error: null };
  } catch {
    return { keys: [], detailed: false, error: "Could not read the key list." };
  }
}

export function matchKeys(
  local: Array<SshKeyInfo & { blob: string | null }>,
  remote: RawGitHubKey[],
): { sshKeys: SshKeyInfo[]; githubKeys: GitHubKeyInfo[] } {
  const remoteByBlob = new Map(remote.map((k) => [keyBlob(k.key), k]));
  const localByBlob = new Map(local.filter((k) => k.blob).map((k) => [k.blob, k]));
  return {
    sshKeys: local.map(({ blob, ...key }) => {
      const hit = blob ? remoteByBlob.get(blob) : undefined;
      return { ...key, onGitHub: Boolean(hit), githubKeyId: hit?.id ?? null, isNew: false };
    }),
    githubKeys: remote.map((k) => {
      const mine = localByBlob.get(keyBlob(k.key));
      return {
        id: k.id,
        title: k.title ?? null,
        createdAt: k.created_at ?? null,
        fingerprint: mine?.fingerprint ?? null,
        localFile: mine?.file ?? null,
        isNew: false,
      };
    }),
  };
}

/**
 * Creates an ed25519 key protected by a passphrase. The passphrase reaches ssh-keygen
 * through an askpass helper and the child's environment, never through argv (which
 * every local process can read) and never through a file.
 */
export async function generateKey(ctx: Context, passphrase: string, comment: string): Promise<StepResult<GeneratedKey>> {
  if (passphrase.length < 12) return { ok: false, message: "Use a passphrase of at least 12 characters." };
  if (/[\r\n]/.test(passphrase)) return { ok: false, message: "The passphrase cannot contain line breaks." };
  await mkdir(sshDir(ctx), { recursive: true, mode: 0o700 });

  let file = path.join(sshDir(ctx), `id_ed25519_github_${stamp().slice(0, 8)}`);
  for (let n = 2; await stat(file).then(() => true, () => false); n += 1) {
    file = path.join(sshDir(ctx), `id_ed25519_github_${stamp().slice(0, 8)}_${n}`);
  }

  const helperDir = await mkdtemp(path.join(os.tmpdir(), "worm-fixer-askpass-"));
  const helper = path.join(helperDir, "askpass.sh");
  try {
    await writeFile(helper, '#!/bin/sh\nprintf "%s\\n" "$WORM_FIXER_PASSPHRASE"\n', { mode: 0o700 });
    const code = await new Promise<number>((resolve) => {
      const child = spawn(ctx.bins.sshKeygen, ["-t", "ed25519", "-a", "100", "-C", comment, "-f", file, "-q"], {
        // Detached: no controlling terminal, so ssh-keygen must use the helper.
        detached: true,
        stdio: "ignore",
        env: {
          PATH: "/usr/bin:/bin",
          HOME: ctx.home,
          SSH_ASKPASS: helper,
          SSH_ASKPASS_REQUIRE: "force",
          DISPLAY: ":0",
          WORM_FIXER_PASSPHRASE: passphrase,
        },
      });
      child.on("error", () => resolve(1));
      child.on("close", (c) => resolve(c ?? 1));
    });
    if (code !== 0) return { ok: false, message: "ssh-keygen could not create the key." };
  } finally {
    await rm(helperDir, { recursive: true, force: true });
  }

  // Prove the passphrase took: an empty one must now fail.
  const probe = await run(ctx.bins.sshKeygen, ["-y", "-P", "", "-f", file], { env: ctx.env });
  if (probe.code === 0) {
    await rm(file, { force: true });
    await rm(`${file}.pub`, { force: true });
    return { ok: false, message: "The new key came out without a passphrase, so it was deleted. Nothing changed." };
  }
  const publicKey = (await readFile(`${file}.pub`, "utf8")).trim();
  const print = await run(ctx.bins.sshKeygen, ["-l", "-f", `${file}.pub`], { env: ctx.env });
  return {
    ok: true,
    message: `Created ${file}.`,
    value: { file, pubFile: `${file}.pub`, publicKey, fingerprint: print.stdout.trim().split(" ")[1] ?? null },
  };
}

const insideSsh = (ctx: Context, file: string) => path.dirname(path.resolve(file)) === sshDir(ctx);

export async function addKeyToGitHub(ctx: Context, pubFile: string, title: string): Promise<StepResult> {
  if (!insideSsh(ctx, pubFile) || !pubFile.endsWith(".pub")) return { ok: false, message: "Not a public key in ~/.ssh." };
  const res = await run(ctx.bins.gh, ["ssh-key", "add", pubFile, "--title", title, "--type", "authentication"], { env: ctx.env });
  if (res.code === 0) return { ok: true, message: "Added to your GitHub account." };
  const err = res.stderr.trim();
  if (/admin:public_key|scope/i.test(err)) {
    return {
      ok: false,
      message:
        "Your gh token may not add SSH keys. Either run `gh auth refresh -h github.com -s admin:public_key` in a terminal and try again, or paste the public key on GitHub.",
    };
  }
  return { ok: false, message: err.slice(0, 300) || "gh could not add the key." };
}

export async function verifyKeyOnGitHub(ctx: Context, pubFile: string, login: string | null): Promise<StepResult> {
  if (!insideSsh(ctx, pubFile)) return { ok: false, message: "Not a public key in ~/.ssh." };
  const blob = keyBlob(await readFile(pubFile, "utf8").catch(() => ""));
  if (!blob) return { ok: false, message: "Could not read the public key." };
  const remote = await githubKeys(ctx, login);
  if (remote.error) return { ok: false, message: remote.error };
  return remote.keys.some((k) => keyBlob(k.key) === blob)
    ? { ok: true, message: "GitHub lists the new key on your account." }
    : { ok: false, message: "GitHub does not list this key on your account yet." };
}

export async function removeGitHubKey(ctx: Context, keyId: number): Promise<StepResult> {
  if (!Number.isSafeInteger(keyId) || keyId <= 0) return { ok: false, message: "Not a key id." };
  const res = await run(ctx.bins.gh, ["api", "-X", "DELETE", `user/keys/${keyId}`], { env: ctx.env });
  if (res.code === 0) return { ok: true, message: "Removed from your GitHub account." };
  const err = res.stderr.trim();
  return {
    ok: false,
    message: /admin:public_key|scope|404/i.test(err)
      ? "Your gh token may not delete SSH keys. Run `gh auth refresh -h github.com -s admin:public_key`, or remove it on github.com/settings/keys."
      : err.slice(0, 300) || "gh could not remove the key.",
  };
}

/** Moves a replaced private key (and its .pub) out of ~/.ssh so nothing offers it again. */
export async function retireLocalKey(ctx: Context, file: string): Promise<StepResult> {
  if (!insideSsh(ctx, file) || !(await isPrivateKey(file))) return { ok: false, message: "Not a private key in ~/.ssh." };
  const dest = path.join(ctx.dataDir, "retired-keys", stamp());
  await mkdir(dest, { recursive: true, mode: 0o700 });
  const move = async (from: string) => {
    const to = path.join(dest, path.basename(from));
    try {
      await rename(from, to);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EXDEV") throw err;
      await copyFile(from, to);
      await rm(from);
    }
    await chmod(to, 0o600);
  };
  await move(file);
  if (await stat(`${file}.pub`).then(() => true, () => false)) await move(`${file}.pub`);
  return { ok: true, message: `Moved to ${dest}. Delete that folder once nothing else needs the old key.` };
}

export const sshConfigSnippet = (file: string, platform: NodeJS.Platform = process.platform): string => {
  const identity = /\s/.test(file) ? `"${file}"` : file;
  const lines = ["", "Host github.com", `  IdentityFile ${identity}`, "  IdentitiesOnly yes", "  AddKeysToAgent yes"];
  if (platform === "darwin") lines.push("  UseKeychain yes");
  lines.push("");
  return lines.join("\n");
};

export async function sshConfigHasGitHub(ctx: Context): Promise<boolean> {
  const content = await readFile(path.join(sshDir(ctx), "config"), "utf8").catch(() => "");
  return /^\s*Host\s+(?:.*\s)?github\.com(?:\s|$)/im.test(content);
}

/** Points ssh at the new key for github.com. Refuses when a github.com block already exists. */
export async function appendSshConfig(ctx: Context, file: string): Promise<StepResult> {
  if (!insideSsh(ctx, file)) return { ok: false, message: "Not a key in ~/.ssh." };
  if (await sshConfigHasGitHub(ctx)) {
    return { ok: false, message: "~/.ssh/config already has a github.com block. Change its IdentityFile line by hand." };
  }
  const config = path.join(sshDir(ctx), "config");
  if (await stat(config).then(() => true, () => false)) await copyFile(config, `${config}.before-worm-fixer`);
  await appendFile(config, sshConfigSnippet(file, ctx.platform), { mode: 0o600 });
  return { ok: true, message: "Added a github.com block to ~/.ssh/config." };
}
