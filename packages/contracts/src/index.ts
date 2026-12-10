// Wire contracts shared by the scanner, the Electron shell and the web UI.
// Types only: no runtime logic lives here.

export type Severity = "high" | "medium" | "low";

export type FindingCategory =
  | "process" // a payload or dropper is running now
  | "persistence" // something will start it again (LaunchAgent, cron, shell rc, hook)
  | "worktree" // payload or trigger files on disk in a checkout
  | "branch" // a local branch tip carries the payload
  | "editor" // editor setting that lets folderOpen tasks run unprompted
  | "config" // git config that can run commands or redirect pushes
  | "credentials"; // weakly protected credentials the worm could have copied

export type FindingActionId =
  | "quarantine"
  | "delete-branch"
  | "kill"
  | "unload-agent"
  | "set-setting-off"
  | "reveal"
  | "dismiss"
  | "reopen";

export interface FindingAction {
  readonly id: FindingActionId;
  readonly label: string;
  /** Changes something on disk or kills a process. Confirmed in a native dialog. */
  readonly destructive: boolean;
}

export type FindingStatus = "open" | "resolved" | "dismissed";

export interface Finding {
  readonly id: string;
  readonly severity: Severity;
  readonly category: FindingCategory;
  readonly title: string;
  readonly detail: string;
  /** Path shown to the user. Attacker-controlled text: render as text only. */
  readonly path: string | null;
  readonly repo: string | null;
  readonly evidence: ReadonlyArray<readonly [label: string, value: string]>;
  readonly actions: ReadonlyArray<FindingAction>;
  status: FindingStatus;
  /** What was done, once resolved or dismissed. */
  resolution: string | null;
}

export interface RepoSummary {
  readonly dir: string;
  readonly remote: string | null;
  readonly strict: boolean;
  readonly branches: number;
  readonly treesScanned: number;
  readonly findingIds: ReadonlyArray<string>;
}

export interface EnvFileEntry {
  readonly path: string;
  readonly repo: string;
  /** The repo had a finding, so this file's secrets count as exposed. */
  readonly inFlaggedRepo: boolean;
}

export interface ScanResult {
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly host: string;
  readonly user: string;
  readonly roots: ReadonlyArray<string>;
  readonly repos: ReadonlyArray<RepoSummary>;
  readonly findings: ReadonlyArray<Finding>;
  readonly envFiles: ReadonlyArray<EnvFileEntry>;
  /** Things the scan could not look at. Shown so "nothing found" is never overstated. */
  readonly notes: ReadonlyArray<string>;
}

export interface ScanProgress {
  readonly phase: "discover" | "repos" | "machine" | "done";
  readonly message: string;
  readonly done: number;
  readonly total: number;
}

export interface ActionResult {
  readonly ok: boolean;
  readonly message: string;
  readonly finding: Finding | null;
}

export interface QuarantineEntry {
  readonly id: string;
  readonly kind: "file" | "branch" | "backup";
  readonly time: string;
  readonly original: string;
  readonly stored: string | null;
  readonly sha256: string | null;
  readonly size: number | null;
  readonly mtime: string | null;
  readonly reason: string;
  readonly restored: boolean;
  /** For a branch: the repo and commit, so it can be recreated. */
  readonly repo?: string;
  readonly commit?: string;
}

// ---- key rotation --------------------------------------------------------------

export interface SshKeyInfo {
  readonly file: string;
  readonly pubFile: string | null;
  readonly type: string;
  readonly fingerprint: string | null;
  readonly comment: string;
  /** null when it could not be determined. */
  readonly hasPassphrase: boolean | null;
  readonly modified: string;
  /** Listed on the signed-in GitHub account. null when unknown. */
  readonly onGitHub: boolean | null;
  readonly githubKeyId: number | null;
  /** Created by the app in this session: the replacement, never an old key. */
  readonly isNew: boolean;
}

export interface GitHubKeyInfo {
  readonly id: number;
  readonly title: string | null;
  readonly createdAt: string | null;
  readonly fingerprint: string | null;
  /** Matches a private key in ~/.ssh on this machine. */
  readonly localFile: string | null;
  /** The replacement key made in this session. It is never offered for removal. */
  readonly isNew: boolean;
}

export interface GhAccount {
  readonly host: string;
  readonly login: string;
  readonly active: boolean;
  readonly protocol: string | null;
  readonly scopes: ReadonlyArray<string>;
}

export interface RotationGate {
  readonly ok: boolean;
  readonly reason: string;
}

export interface RotationInventory {
  readonly gate: RotationGate;
  readonly ghInstalled: boolean;
  readonly accounts: ReadonlyArray<GhAccount>;
  readonly login: string | null;
  /** The gh token may add and delete SSH keys (admin:public_key). */
  readonly canManageKeys: boolean;
  readonly sshKeys: ReadonlyArray<SshKeyInfo>;
  readonly githubKeys: ReadonlyArray<GitHubKeyInfo>;
  /** ~/.ssh/config already has a github.com Host block. */
  readonly sshConfigHasGitHub: boolean;
  /** The replacement key made in this session, if any. Kept by the main process, not the page. */
  readonly newKey: GeneratedKey | null;
  /** GitHub was seen listing the replacement key. */
  readonly newKeyVerified: boolean;
  readonly notes: ReadonlyArray<string>;
}

export interface GeneratedKey {
  readonly file: string;
  readonly pubFile: string;
  readonly publicKey: string;
  readonly fingerprint: string | null;
}

export interface StepResult<T = undefined> {
  readonly ok: boolean;
  readonly message: string;
  readonly value?: T;
}

export type ExternalLinkId =
  | "ssh-keys"
  | "ssh-new"
  | "tokens-classic"
  | "tokens-fine"
  | "oauth-apps"
  | "github-apps"
  | "sessions"
  | "security-log"
  | "security";

export interface ChecklistState {
  readonly [itemId: string]: boolean;
}

// ---- the bridge the preload exposes as window.wormFixer ---------------------------

export interface DesktopBridge {
  readonly platform: string;
  readonly appVersion: string;
  scan(roots: ReadonlyArray<string>): Promise<ScanResult>;
  lastScan(): Promise<ScanResult | null>;
  onScanProgress(listener: (progress: ScanProgress) => void): () => void;
  pickFolder(): Promise<string | null>;
  defaultRoots(): Promise<ReadonlyArray<string>>;
  runAction(findingId: string, actionId: FindingActionId): Promise<ActionResult>;
  quarantineList(): Promise<ReadonlyArray<QuarantineEntry>>;
  quarantineRestore(entryId: string): Promise<StepResult>;
  rotationInventory(): Promise<RotationInventory>;
  generateKey(passphrase: string): Promise<StepResult<GeneratedKey>>;
  addKeyToGitHub(pubFile: string): Promise<StepResult>;
  verifyKeyOnGitHub(pubFile: string): Promise<StepResult>;
  removeGitHubKey(keyId: number): Promise<StepResult>;
  retireLocalKey(file: string): Promise<StepResult>;
  appendSshConfig(file: string): Promise<StepResult>;
  copyText(kind: "public-key" | "report" | "refresh-scope" | "gh-logout" | "ssh-test", arg?: string): Promise<StepResult>;
  report(): Promise<string>;
  saveReport(): Promise<StepResult>;
  openLink(id: ExternalLinkId): Promise<void>;
  checklist(): Promise<ChecklistState>;
  setChecklistItem(itemId: string, done: boolean): Promise<ChecklistState>;
}
