// Electron shell. All real work lives in @worm-fixer/scanner; this file owns the window
// and locks the renderer down: sandboxed, context-isolated, no navigation, no new
// windows, no permissions, no remote content.
import { realpathSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { Session, defaultContext } from "@worm-fixer/scanner";
import { BrowserWindow, app, nativeTheme, session as electronSession } from "electron";

import { registerHandlers } from "./ipc/handlers.ts";

const indexHtml = path.join(__dirname, "..", "dist-web", "index.html");
const trustedUrl = pathToFileURL(indexHtml).href;
let mainWindow: BrowserWindow | null = null;

function createWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 940,
    minHeight: 620,
    show: false,
    title: "Worm Fixer",
    titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
    trafficLightPosition: { x: 16, y: 18 },
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#000000" : "#fcfcfc",
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
    },
  });

  // The page never leaves its own file and never opens another window.
  win.webContents.on("will-navigate", (event, url) => {
    if (url !== trustedUrl) event.preventDefault();
  });
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-attach-webview", (event) => event.preventDefault());
  win.once("ready-to-show", () => win.show());
  win.on("closed", () => {
    mainWindow = null;
  });
  void win.loadFile(indexHtml);
  return win;
}

/**
 * Development aid: WORM_FIXER_SMOKE=<file.png> scans, optionally switches view, saves a
 * screenshot and quits. Never active in a packaged app.
 */
async function smoke(win: BrowserWindow, out: string): Promise<void> {
  const view = process.env.WORM_FIXER_SMOKE_VIEW ?? "find";
  await new Promise<void>((resolve) => win.webContents.once("did-finish-load", () => resolve()));
  const js = (code: string) => win.webContents.executeJavaScript(code, true);
  await js(`document.querySelector('[data-testid="scan-button"]')?.click()`);
  for (let i = 0; i < 600; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    if (await js(`document.querySelector('[data-testid="scan-summary"]') !== null`)) break;
  }
  await js(`document.querySelector('[data-nav="${view.replace(/[^a-z]/g, "")}"]')?.click()`);
  await new Promise((resolve) => setTimeout(resolve, 2500));
  // Clicks a non-destructive button by its label, to exercise page -> IPC -> session.
  // Several labels are separated by "|" and clicked in turn.
  for (const click of (process.env.WORM_FIXER_SMOKE_CLICK ?? "").split("|").filter(Boolean)) {
    await js(`document.querySelectorAll('[aria-expanded="false"]').forEach((b) => b.click())`);
    await new Promise((resolve) => setTimeout(resolve, 300));
    const hit = await js(`(() => { const b = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === ${JSON.stringify(click)}); b?.click(); return Boolean(b); })()`);
    console.log(`[smoke] click ${JSON.stringify(click)}: ${hit ? "found" : "no such button"}`);
    await new Promise((resolve) => setTimeout(resolve, 1500));
  }
  const scroll = Number(process.env.WORM_FIXER_SMOKE_SCROLL ?? 0);
  if (scroll) {
    await js(`document.querySelector('main')?.scrollTo(0, ${scroll})`);
    await new Promise((resolve) => setTimeout(resolve, 400));
  }
  await writeFile(out, (await win.webContents.capturePage()).toPNG());
  app.quit();
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => {
    mainWindow?.show();
    mainWindow?.focus();
  });

  app.on("web-contents-created", (_event, contents) => {
    contents.on("will-navigate", (event, url) => {
      if (url !== trustedUrl) event.preventDefault();
    });
    contents.setWindowOpenHandler(() => ({ action: "deny" }));
  });

  void app.whenReady().then(() => {
    // Camera, microphone, notifications and the rest: none are needed.
    electronSession.defaultSession.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
    electronSession.defaultSession.setPermissionCheckHandler(() => false);

    const scannerSession = new Session(defaultContext());
    const smokeOut = app.isPackaged ? undefined : process.env.WORM_FIXER_SMOKE;
    // Dialogs answer themselves only in a development smoke run whose home folder is a
    // throwaway under the system temp folder. A real home can never qualify.
    const tmp = realpathSync(os.tmpdir());
    const autoConfirm =
      Boolean(smokeOut) &&
      process.env.WORM_FIXER_SMOKE_CONFIRM === "1" &&
      realpathSync(scannerSession.ctx.home).startsWith(tmp + path.sep);
    if (smokeOut && (process.env.WORM_FIXER_SMOKE_THEME === "light" || process.env.WORM_FIXER_SMOKE_THEME === "dark")) {
      nativeTheme.themeSource = process.env.WORM_FIXER_SMOKE_THEME;
    }
    registerHandlers(scannerSession, () => mainWindow, trustedUrl, autoConfirm);
    mainWindow = createWindow();

    if (smokeOut) void smoke(mainWindow, smokeOut);

    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) mainWindow = createWindow();
    });
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") app.quit();
  });
}
