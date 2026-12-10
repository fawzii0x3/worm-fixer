import type { DesktopBridge } from "@worm-fixer/contracts";

declare global {
  interface Window {
    wormFixer?: DesktopBridge;
  }
}

/** The preload's bridge. The page only works inside the desktop shell. */
export const bridge = window.wormFixer as DesktopBridge;
export const hasBridge = typeof window.wormFixer !== "undefined";
