// One app session: the last scan, what each finding points at, and the rules that tie
// the three jobs together (find, clean, rotate). The Electron shell stays a thin caller.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import type {
  ActionResult,
  Finding,
  FindingActionId,
  GeneratedKey,
  RotationGate,
  RotationInventory,
  ScanProgress,
  ScanResult,
  StepResult,
} from "@worm-fixer/contracts";

import { applyAction, describeAction } from "./cleaner.ts";
import type { Context } from "./exec.ts";
import { buildReport } from "./report.ts";
import * as rotator from "./rotator.ts";
import { runScan } from "./scanner.ts";
import { commitsOnlyOn, type Target } from "./scanRepo.ts";

export interface ActionLogEntry {
  time: string;
  findingTitle: string;
  path: string | null;
  action: string;
  message: string;
}

/**
 * Identity of a finding across scans: what it is, where, every piece of evidence shown
 * and the bytes of the file it is about. Any change makes it a new finding, so an old
 * "not a problem" never covers something the user did not look at.
 */
export function dismissalKey(f: Finding, target?: Target): string {
  // For a finding about a file, the file's bytes are part of what was judged.
  let content = "";
  if (target && (target.type === "file" || target.type === "setting" || target.type === "agent")) {
    try {
      content = createHash("sha256").update(readFileSync(target.type === "agent" ? target.plist : target.file)).digest("hex");
    } catch {
      content = "unreadable";
    }
  }
  return createHash("sha256")
    .update(JSON.stringify([f.category, f.severity, f.title, f.path ?? "", f.repo ?? "", f.evidence, content]))
    .digest("hex")
    .slice(0, 32);
}

/** A running payload or a startup item is never silenced by an old decision. */
const neverRemembered = (f: Finding) => f.severity === "high" && (f.category === "process" || f.category === "persistence");

export class Session {
  readonly ctx: Context;
  private result: ScanResult | null = null;
  private targets = new Map<string, Target>();
  private scanning = false;
  readonly log: ActionLogEntry[] = [];
  /** Keys this session created: only these skip the "old key" warnings. */
  private newKeys = new Set<string>();
  private verifiedKeys = new Set<string>();
  private lastNewKey: GeneratedKey | null = null;

  constructor(ctx: Context) {
    this.ctx = ctx;
  }

  private get dismissedFile(): string {
    return path.join(this.ctx.dataDir, "dismissed.json");
  }

  private readDismissed(): Record<string, { title: string; time: string }> {
    try {
      const parsed: unknown = JSON.parse(readFileSync(this.dismissedFile, "utf8"));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, { title: string; time: string }>) : {};
    } catch {
      return {};
    }
  }

  /** Best effort: a dismissal that cannot be saved still holds for this session. */
  private rememberDismissal(f: Finding, dismissed: boolean): void {
    if (neverRemembered(f)) return;
    try {
      const all = this.readDismissed();
      const key = dismissalKey(f, this.targets.get(f.id));
      if (dismissed) all[key] = { title: f.title, time: new Date().toISOString() };
      else delete all[key];
      mkdirSync(this.ctx.dataDir, { recursive: true, mode: 0o700 });
      const tmp = `${this.dismissedFile}.${process.pid}.tmp`;
      writeFileSync(tmp, `${JSON.stringify(all, null, 2)}\n`, { mode: 0o600 });
      renameSync(tmp, this.dismissedFile);
    } catch {
      // Nothing to do: the next scan will simply show the finding again.
    }
  }

  get lastScan(): ScanResult | null {
    return this.result;
  }

  async scan(roots: ReadonlyArray<string>, onProgress?: (p: ScanProgress) => void): Promise<ScanResult> {
    if (this.scanning) throw new Error("A scan is already running.");
    this.scanning = true;
    try {
      const out = await runScan(this.ctx, roots, onProgress);
      const dismissed = this.readDismissed();
      for (const f of out.result.findings) {
        const earlier = neverRemembered(f) ? undefined : dismissed[dismissalKey(f, out.targets.get(f.id))];
        if (!earlier) continue;
        f.status = "dismissed";
        f.resolution = `Marked as not a problem by the user on ${String(earlier.time).slice(0, 10)}.`;
      }
      this.result = out.result;
      this.targets = out.targets;
      return out.result;
    } finally {
      this.scanning = false;
    }
  }

  finding(id: string): Finding | null {
    return this.result?.findings.find((f) => f.id === id) ?? null;
  }

  /** Path to show in the file manager for a finding. */
  revealPath(id: string): string | null {
    const target = this.targets.get(id);
    if (!target) return null;
    if (target.type === "file" || target.type === "setting") return target.file;
    if (target.type === "agent") return target.plist;
    if (target.type === "branch") return target.repo;
    return this.finding(id)?.repo ?? null;
  }

  /** What a destructive action will do, for the confirmation dialog. Null when it does not apply. */
  async preview(id: string, actionId: FindingActionId): Promise<string | null> {
    const finding = this.finding(id);
    const target = this.targets.get(id);
    if (!finding || !target || finding.status !== "open") return null;
    if (!finding.actions.some((a) => a.id === actionId && a.destructive)) return null;
    const text = describeAction(actionId, target, this.ctx);
    if (!text) return null;
    if (actionId !== "delete-branch") return text;
    // Say plainly when the branch holds work that exists nowhere else.
    // Counted now, not at scan time: deleting another branch since then can have made
    // this one the last holder of the same commits.
    if (target.type !== "branch") return text;
    const count = await commitsOnlyOn(this.ctx, target.repo, target.branch, target.commit);
    if (count === null) return `${text}\n\nCould not work out whether this branch holds commits that exist nowhere else. Check before deleting.`;
    if (count > 0) {
      return `${text}\n\nWARNING: ${count} commit${count === 1 ? "" : "s"} on this branch exist${count === 1 ? "s" : ""} on no other branch, tag or remote-tracking branch. Deleting the branch drops ${count === 1 ? "it" : "them"} once git prunes. If any of it is real work, save it first (for example, cherry-pick onto a clean branch).`;
    }
    return `${text}\n\nEvery commit on it is also on another branch, tag or remote-tracking branch, so no work is lost.`;
  }

  /** Applies an action the user has confirmed (or a non-destructive status change). */
  async act(id: string, actionId: FindingActionId): Promise<ActionResult> {
    const finding = this.finding(id);
    const target = this.targets.get(id);
    if (!finding || !target) return { ok: false, message: "That finding is not in the last scan.", finding: null };

    if (actionId === "reopen") {
      if (finding.status !== "dismissed") return { ok: false, message: "Only dismissed findings reopen.", finding };
      finding.status = "open";
      finding.resolution = null;
      this.rememberDismissal(finding, false);
      return { ok: true, message: "Reopened.", finding };
    }
    if (finding.status !== "open") return { ok: false, message: "That finding is already handled.", finding };
    if (!finding.actions.some((a) => a.id === actionId)) {
      return { ok: false, message: "That action does not apply to this finding.", finding };
    }

    let res: StepResult<unknown>;
    if (actionId === "dismiss") {
      res = { ok: true, message: "Marked as not a problem by the user." };
      finding.status = "dismissed";
      this.rememberDismissal(finding, true);
    } else {
      res = await applyAction(this.ctx, actionId, target, finding.title);
      if (res.ok) finding.status = "resolved";
    }
    if (res.ok) finding.resolution = res.message;
    this.log.push({
      time: new Date().toISOString(),
      findingTitle: finding.title,
      path: finding.path,
      action: actionId,
      message: res.message,
    });
    return { ok: res.ok, message: res.message, finding };
  }

  /**
   * Keys are only worth rotating on a machine that is not still running the worm:
   * anything created while it runs is stolen the moment it exists.
   */
  gate(): RotationGate {
    if (!this.result) return { ok: false, reason: "Run a scan first. New keys made on an infected machine are stolen at once." };
    const live = this.result.findings.filter(
      (f) => f.status === "open" && f.severity === "high" && (f.category === "process" || f.category === "persistence"),
    );
    if (live.length > 0) {
      return {
        ok: false,
        reason: `${live.length} open finding${live.length === 1 ? "" : "s"} show the worm running or able to restart. Resolve ${live.length === 1 ? "it" : "them"} first, then scan again.`,
      };
    }
    return { ok: true, reason: "No running payload or startup item was found in the last scan." };
  }

  async rotationInventory(): Promise<RotationInventory> {
    const notes: string[] = [];
    const gh = await rotator.ghAccounts(this.ctx);
    const account = gh.accounts.find((a) => a.host === "github.com" && a.active) ?? gh.accounts.find((a) => a.host === "github.com") ?? null;
    const login = account?.login ?? null;
    const local = await rotator.listSshKeys(this.ctx);
    const remote = login ? await rotator.githubKeys(this.ctx, login) : { keys: [], detailed: false, error: null };
    if (!gh.installed) notes.push("The GitHub CLI (gh) is not installed, so keys on your account cannot be listed or changed from here.");
    else if (!login) notes.push("gh is not signed in to github.com. Run `gh auth login` in a terminal.");
    if (remote.error) notes.push(`Could not list the keys on your account: ${remote.error}`);
    const matched = rotator.matchKeys(local, remote.keys);
    const canManageKeys = Boolean(account?.scopes.includes("admin:public_key"));
    if (login && !canManageKeys) {
      notes.push("Your gh token cannot add or delete SSH keys (it lacks admin:public_key). You can grant it, or use the GitHub pages linked below.");
    }
    return {
      gate: this.gate(),
      ghInstalled: gh.installed,
      accounts: gh.accounts,
      login,
      canManageKeys,
      sshKeys: matched.sshKeys.map((k) => ({ ...k, isNew: this.newKeys.has(`${k.file}.pub`) })),
      githubKeys: matched.githubKeys.map((k) => ({ ...k, isNew: k.localFile !== null && this.newKeys.has(`${k.localFile}.pub`) })),
      sshConfigHasGitHub: await rotator.sshConfigHasGitHub(this.ctx),
      newKey: this.lastNewKey,
      newKeyVerified: this.lastNewKey !== null && this.verifiedKeys.has(this.lastNewKey.pubFile),
      notes,
    };
  }

  private async login(): Promise<string | null> {
    const gh = await rotator.ghAccounts(this.ctx);
    return (gh.accounts.find((a) => a.host === "github.com" && a.active) ?? gh.accounts.find((a) => a.host === "github.com"))?.login ?? null;
  }

  private note(action: string, message: string, file: string | null): void {
    this.log.push({ time: new Date().toISOString(), findingTitle: "Key rotation", path: file, action, message });
  }

  async generateKey(passphrase: string): Promise<StepResult<GeneratedKey>> {
    const gate = this.gate();
    if (!gate.ok) return { ok: false, message: gate.reason };
    const login = (await this.login()) ?? os.userInfo().username;
    const comment = `${login}@${os.hostname()} ${new Date().toISOString().slice(0, 10)}`;
    const res = await rotator.generateKey(this.ctx, passphrase, comment);
    if (res.ok && res.value) {
      this.newKeys.add(res.value.pubFile);
      this.lastNewKey = res.value;
      this.note("generate-key", `Created ${path.basename(res.value.file)} (ed25519, passphrase set).`, res.value.file);
    }
    return res;
  }

  async addKeyToGitHub(pubFile: string): Promise<StepResult> {
    const gate = this.gate();
    if (!gate.ok) return { ok: false, message: gate.reason };
    const title = `${os.hostname()} ${new Date().toISOString().slice(0, 10)}`;
    const res = await rotator.addKeyToGitHub(this.ctx, pubFile, title);
    if (res.ok) this.note("add-key", `Added ${path.basename(pubFile)} to the GitHub account.`, pubFile);
    return res;
  }

  async verifyKeyOnGitHub(pubFile: string): Promise<StepResult> {
    const res = await rotator.verifyKeyOnGitHub(this.ctx, pubFile, await this.login());
    if (res.ok) this.verifiedKeys.add(pubFile);
    return res;
  }

  /** A replacement key made in this session is on the account, so old ones can go. */
  get hasVerifiedReplacement(): boolean {
    return this.verifiedKeys.size > 0;
  }

  async removeGitHubKey(keyId: number): Promise<StepResult> {
    const inventory = await this.rotationInventory();
    if (inventory.githubKeys.some((k) => k.id === keyId && k.isNew)) {
      return { ok: false, message: "That is the replacement key you just added. It stays." };
    }
    const res = await rotator.removeGitHubKey(this.ctx, keyId);
    if (res.ok) this.note("remove-github-key", `Removed SSH key ${keyId} from the GitHub account.`, null);
    return res;
  }

  async retireLocalKey(file: string): Promise<StepResult> {
    if (this.newKeys.has(`${file}.pub`)) return { ok: false, message: "That is the key you just created." };
    const res = await rotator.retireLocalKey(this.ctx, file);
    if (res.ok) this.note("retire-key", `Moved ${path.basename(file)} out of ~/.ssh.`, file);
    return res;
  }

  appendSshConfig(file: string): Promise<StepResult> {
    return rotator.appendSshConfig(this.ctx, file);
  }

  report(): string {
    return buildReport(this.result, this.log, this.gate());
  }
}
