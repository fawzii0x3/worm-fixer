// The only surface the web UI gets. Each method maps to one channel; the renderer
// never receives ipcRenderer itself.
import type { DesktopBridge, ScanProgress } from "@worm-fixer/contracts";
import { contextBridge, ipcRenderer } from "electron";

import * as Channels from "./ipc/channels.ts";

declare const __APP_VERSION__: string;

const bridge: DesktopBridge = {
  platform: process.platform,
  appVersion: typeof __APP_VERSION__ === "string" ? __APP_VERSION__ : "0.0.0",
  scan: (roots) => ipcRenderer.invoke(Channels.SCAN_CHANNEL, roots),
  lastScan: () => ipcRenderer.invoke(Channels.LAST_SCAN_CHANNEL),
  onScanProgress: (listener) => {
    const handler = (_event: unknown, progress: ScanProgress) => listener(progress);
    ipcRenderer.on(Channels.SCAN_PROGRESS_CHANNEL, handler);
    return () => {
      ipcRenderer.removeListener(Channels.SCAN_PROGRESS_CHANNEL, handler);
    };
  },
  pickFolder: () => ipcRenderer.invoke(Channels.PICK_FOLDER_CHANNEL),
  defaultRoots: () => ipcRenderer.invoke(Channels.DEFAULT_ROOTS_CHANNEL),
  runAction: (findingId, actionId) => ipcRenderer.invoke(Channels.RUN_ACTION_CHANNEL, findingId, actionId),
  quarantineList: () => ipcRenderer.invoke(Channels.QUARANTINE_LIST_CHANNEL),
  quarantineRestore: (entryId) => ipcRenderer.invoke(Channels.QUARANTINE_RESTORE_CHANNEL, entryId),
  rotationInventory: () => ipcRenderer.invoke(Channels.ROTATION_INVENTORY_CHANNEL),
  generateKey: (passphrase) => ipcRenderer.invoke(Channels.GENERATE_KEY_CHANNEL, passphrase),
  addKeyToGitHub: (pubFile) => ipcRenderer.invoke(Channels.ADD_KEY_CHANNEL, pubFile),
  verifyKeyOnGitHub: (pubFile) => ipcRenderer.invoke(Channels.VERIFY_KEY_CHANNEL, pubFile),
  removeGitHubKey: (keyId) => ipcRenderer.invoke(Channels.REMOVE_GITHUB_KEY_CHANNEL, keyId),
  retireLocalKey: (file) => ipcRenderer.invoke(Channels.RETIRE_LOCAL_KEY_CHANNEL, file),
  appendSshConfig: (file) => ipcRenderer.invoke(Channels.APPEND_SSH_CONFIG_CHANNEL, file),
  copyText: (kind, arg) => ipcRenderer.invoke(Channels.COPY_TEXT_CHANNEL, kind, arg),
  report: () => ipcRenderer.invoke(Channels.REPORT_CHANNEL),
  saveReport: () => ipcRenderer.invoke(Channels.SAVE_REPORT_CHANNEL),
  openLink: (id) => ipcRenderer.invoke(Channels.OPEN_LINK_CHANNEL, id),
  checklist: () => ipcRenderer.invoke(Channels.CHECKLIST_CHANNEL),
  setChecklistItem: (itemId, done) => ipcRenderer.invoke(Channels.SET_CHECKLIST_ITEM_CHANNEL, itemId, done),
};

contextBridge.exposeInMainWorld("wormFixer", bridge);
