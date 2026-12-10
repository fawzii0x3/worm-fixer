// IPC handlers. The web UI is treated as untrusted: every argument is validated, findings
// are addressed by the ids the last scan issued (never by a path), and anything that
// changes the machine or the GitHub account is confirmed in a native dialog first.
import { readFile, realpath, writeFile, mkdir, stat } from "node:fs/promises";
import path from "node:path";

import type {
  ActionResult,
  ChecklistState,
  ExternalLinkId,
  FindingActionId,
  ScanProgress,
  StepResult,
} from "@worm-fixer/contracts";
import { defaultRoots, listQuarantine, restoreEntry, type Session } from "@worm-fixer/scanner";
import { BrowserWindow, clipboard, dialog, ipcMain, shell, type IpcMainInvokeEvent } from "electron";

import * as Channels from "./channels.ts";

const LINKS: Record<ExternalLinkId, string> = {
  "ssh-keys": "https://github.com/settings/keys",
  "ssh-new": "https://github.com/settings/ssh/new",
  "tokens-classic": "https://github.com/settings/tokens",
  "tokens-fine": "https://github.com/settings/personal-access-tokens",
  "oauth-apps": "https://github.com/settings/applications",
  "github-apps": "https://github.com/settings/apps/authorizations",
  sessions: "https://github.com/settings/sessions",
  "security-log": "https://github.com/settings/security-log",
  security: "https://github.com/settings/security",
};

const ACTION_IDS = new Set<FindingActionId>([
  "quarantine", "delete-branch", "kill", "unload-agent", "set-setting-off", "reveal", "dismiss", "reopen",
]);

const COPY_COMMANDS = {
  "refresh-scope": "gh auth refresh -h github.com -s admin:public_key",
  "gh-logout": "gh auth logout -h github.com && gh auth login -h github.com",
  "ssh-test": "ssh -T git@github.com",
} as const;

const isString = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length < 4096;

export function registerHandlers(
  session: Session,
  getWindow: () => BrowserWindow | null,
  trustedUrl: string,
  /** Development smoke runs on a throwaway home only: answer dialogs without a person. */
  autoConfirm = false,
): void {
  /** Only the app's own page may call in; a stray frame or navigated page may not. */
  const handle = (channel: string, fn: (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown) => {
    ipcMain.handle(channel, (event, ...args) => {
      if (event.senderFrame?.url !== trustedUrl) throw new Error(`Rejected ${channel} from an untrusted sender.`);
      return fn(event, ...args);
    });
  };

  const confirm = async (message: string, detail: string, button: string): Promise<boolean> => {
    if (autoConfirm) {
      console.log(`[smoke] confirmed: ${button} | ${message}\n${detail}`);
      return true;
    }
    const win = getWindow();
    const options = {
      type: "warning" as const,
      message,
      detail,
      buttons: [button, "Cancel"],
      defaultId: 1,
      cancelId: 1,
      noLink: true,
    };
    const res = win ? await dialog.showMessageBox(win, options) : await dialog.showMessageBox(options);
    return res.response === 0;
  };

  const checklistFile = path.join(session.ctx.dataDir, "checklist.json");
  const readChecklist = async (): Promise<Record<string, boolean>> => {
    try {
      const parsed: unknown = JSON.parse(await readFile(checklistFile, "utf8"));
      return parsed && typeof parsed === "object" ? (parsed as Record<string, boolean>) : {};
    } catch {
      return {};
    }
  };

  handle(Channels.SCAN_CHANNEL, async (event, rawRoots) => {
    const roots: string[] = [];
    for (const root of Array.isArray(rawRoots) ? rawRoots : []) {
      if (!isString(root) || !path.isAbsolute(root)) continue;
      if ((await stat(root).catch(() => null))?.isDirectory()) roots.push(path.resolve(root));
    }
    let last = 0;
    return session.scan(roots.length ? roots : defaultRoots(session.ctx), (progress: ScanProgress) => {
      const now = Date.now();
      if (progress.phase !== "done" && progress.phase !== "machine" && now - last < 80) return;
      last = now;
      if (!event.sender.isDestroyed()) event.sender.send(Channels.SCAN_PROGRESS_CHANNEL, progress);
    });
  });

  handle(Channels.LAST_SCAN_CHANNEL, () => session.lastScan);
  handle(Channels.DEFAULT_ROOTS_CHANNEL, () => defaultRoots(session.ctx));

  handle(Channels.PICK_FOLDER_CHANNEL, async () => {
    const win = getWindow();
    const options = { properties: ["openDirectory" as const], title: "Folder to scan" };
    const res = win ? await dialog.showOpenDialog(win, options) : await dialog.showOpenDialog(options);
    return res.canceled ? null : (res.filePaths[0] ?? null);
  });

  handle(Channels.RUN_ACTION_CHANNEL, async (_event, id, actionId): Promise<ActionResult> => {
    if (!isString(id) || !isString(actionId) || !ACTION_IDS.has(actionId as FindingActionId)) {
      return { ok: false, message: "Unknown action.", finding: null };
    }
    const action = actionId as FindingActionId;
    const finding = session.finding(id);
    if (!finding) return { ok: false, message: "That finding is not in the last scan.", finding: null };

    if (action === "reveal") {
      const target = session.revealPath(id);
      if (!target) return { ok: false, message: "Nothing to show for this finding.", finding };
      shell.showItemInFolder(target);
      return { ok: true, message: "", finding };
    }
    if (action !== "dismiss" && action !== "reopen") {
      const preview = await session.preview(id, action);
      if (!preview) return { ok: false, message: "That action does not apply to this finding.", finding };
      const label = finding.actions.find((a) => a.id === action)?.label ?? "Continue";
      if (!(await confirm(finding.title.replace(/`/g, ""), preview, label))) {
        return { ok: false, message: "", finding };
      }
    }
    return session.act(id, action);
  });

  handle(Channels.QUARANTINE_LIST_CHANNEL, () => listQuarantine(session.ctx));

  handle(Channels.QUARANTINE_RESTORE_CHANNEL, async (_event, entryId): Promise<StepResult> => {
    if (!isString(entryId)) return { ok: false, message: "Unknown entry." };
    const entry = (await listQuarantine(session.ctx)).find((e) => e.id === entryId);
    if (!entry) return { ok: false, message: "Unknown entry." };
    const what =
      entry.kind === "branch"
        ? `Recreate the branch "${entry.original}" at ${entry.commit?.slice(0, 10)} in:\n\n${entry.repo}`
        : `Put this back where it was:\n\n${entry.original}`;
    const ok = await confirm(
      "Restore from quarantine?",
      `${what}\n\nIt was removed because: ${entry.reason.replace(/`/g, "")}. Restoring it brings the risk back.`,
      "Restore",
    );
    return ok ? restoreEntry(session.ctx, entryId) : { ok: false, message: "" };
  });

  handle(Channels.ROTATION_INVENTORY_CHANNEL, () => session.rotationInventory());

  handle(Channels.GENERATE_KEY_CHANNEL, (_event, passphrase) =>
    typeof passphrase === "string" ? session.generateKey(passphrase) : { ok: false, message: "No passphrase given." },
  );

  handle(Channels.ADD_KEY_CHANNEL, async (_event, pubFile): Promise<StepResult> => {
    if (!isString(pubFile)) return { ok: false, message: "No key given." };
    const inv = await session.rotationInventory();
    const ok = await confirm(
      "Add this key to GitHub?",
      `The public key ${path.basename(pubFile)} will be added to the GitHub account ${inv.login ?? "(unknown)"} as an authentication key.`,
      "Add key",
    );
    return ok ? session.addKeyToGitHub(pubFile) : { ok: false, message: "" };
  });

  handle(Channels.VERIFY_KEY_CHANNEL, (_event, pubFile) =>
    isString(pubFile) ? session.verifyKeyOnGitHub(pubFile) : { ok: false, message: "No key given." },
  );

  handle(Channels.REMOVE_GITHUB_KEY_CHANNEL, async (_event, keyId): Promise<StepResult> => {
    if (typeof keyId !== "number") return { ok: false, message: "Not a key id." };
    const inv = await session.rotationInventory();
    const key = inv.githubKeys.find((k) => k.id === keyId);
    if (!key) return { ok: false, message: "That key is not on the account." };
    const warning = session.hasVerifiedReplacement
      ? "A replacement key was added and checked in this session."
      : "No replacement key has been added and checked in this session. If you use git over SSH, you will be locked out until you add one.";
    const ok = await confirm(
      "Remove this SSH key from GitHub?",
      `${key.title ?? `Key ${key.id}`}${key.createdAt ? `, added ${key.createdAt.slice(0, 10)}` : ""}, on the account ${inv.login}.\n\n${warning}\n\nAnyone holding a copy of this key loses access the moment it is removed. This cannot be undone.`,
      "Remove key",
    );
    return ok ? session.removeGitHubKey(keyId) : { ok: false, message: "" };
  });

  handle(Channels.RETIRE_LOCAL_KEY_CHANNEL, async (_event, file): Promise<StepResult> => {
    if (!isString(file)) return { ok: false, message: "No key given." };
    const ok = await confirm(
      "Move this key out of ~/.ssh?",
      `${file}\n\nIt moves to ${path.join(session.ctx.dataDir, "retired-keys")}. If servers or other git hosts still trust this key, replace it there first.`,
      "Move key",
    );
    return ok ? session.retireLocalKey(file) : { ok: false, message: "" };
  });

  handle(Channels.APPEND_SSH_CONFIG_CHANNEL, async (_event, file): Promise<StepResult> => {
    if (!isString(file)) return { ok: false, message: "No key given." };
    const ok = await confirm(
      "Use this key for github.com?",
      `A "Host github.com" block naming ${path.basename(file)} is added to ~/.ssh/config. The current file is copied to config.before-worm-fixer first.`,
      "Add to config",
    );
    return ok ? session.appendSshConfig(file) : { ok: false, message: "" };
  });

  handle(Channels.COPY_TEXT_CHANNEL, async (_event, kind, arg): Promise<StepResult> => {
    if (kind === "report") {
      clipboard.writeText(session.report());
      return { ok: true, message: "Report copied." };
    }
    if (kind === "public-key") {
      // Public halves only, and only from ~/.ssh (symlinks outside ~/.ssh are refused).
      const sshDir = path.join(session.ctx.home, ".ssh");
      if (!isString(arg) || !arg.endsWith(".pub") || path.dirname(path.resolve(arg)) !== sshDir) {
        return { ok: false, message: "Not a public key in ~/.ssh." };
      }
      const [realSsh, realArg] = await Promise.all([
        realpath(sshDir).catch(() => null),
        realpath(arg).catch(() => null),
      ]);
      if (!realSsh || !realArg || path.dirname(realArg) !== realSsh) {
        return { ok: false, message: "Not a public key in ~/.ssh." };
      }
      try {
        clipboard.writeText((await readFile(realArg, "utf8")).trim());
      } catch (err) {
        return { ok: false, message: `Could not read public key: ${(err as Error).message}` };
      }
      return { ok: true, message: "Public key copied." };
    }
    if (typeof kind === "string" && kind in COPY_COMMANDS) {
      clipboard.writeText(COPY_COMMANDS[kind as keyof typeof COPY_COMMANDS]);
      return { ok: true, message: "Command copied." };
    }
    return { ok: false, message: "Nothing to copy." };
  });

  handle(Channels.REPORT_CHANNEL, () => session.report());

  handle(Channels.SAVE_REPORT_CHANNEL, async (): Promise<StepResult> => {
    const win = getWindow();
    const options = {
      title: "Save machine report",
      defaultPath: `worm-fixer-report-${new Date().toISOString().slice(0, 10)}.md`,
      filters: [{ name: "Markdown", extensions: ["md"] }],
    };
    const res = win ? await dialog.showSaveDialog(win, options) : await dialog.showSaveDialog(options);
    if (res.canceled || !res.filePath) return { ok: false, message: "" };
    try {
      await writeFile(res.filePath, session.report());
    } catch (err) {
      return { ok: false, message: `Could not save report: ${(err as Error).message}` };
    }
    return { ok: true, message: `Saved to ${res.filePath}.` };
  });

  handle(Channels.OPEN_LINK_CHANNEL, async (_event, id) => {
    // A fixed list: the UI can never make the app open an arbitrary address.
    if (typeof id === "string" && Object.hasOwn(LINKS, id)) await shell.openExternal(LINKS[id as ExternalLinkId]);
  });

  handle(Channels.CHECKLIST_CHANNEL, (): Promise<ChecklistState> => readChecklist());

  handle(Channels.SET_CHECKLIST_ITEM_CHANNEL, async (_event, itemId, done): Promise<ChecklistState> => {
    const state = await readChecklist();
    const validId =
      typeof itemId === "string" && itemId.length > 0 && itemId.length <= 600 && !/[\u0000-\u001f]/.test(itemId) && itemId !== "__proto__";
    if (validId && typeof done === "boolean") {
      if (done) state[itemId as string] = true;
      else delete state[itemId as string];
      await mkdir(session.ctx.dataDir, { recursive: true, mode: 0o700 });
      await writeFile(checklistFile, JSON.stringify(state, null, 2));
    }
    return state;
  });
}
