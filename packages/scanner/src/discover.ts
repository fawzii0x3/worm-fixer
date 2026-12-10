// Finds git checkouts under a set of folders. The worm arrived through unrelated
// projects too, so every repo counts, not just the ones from one organisation.
import { readdir, realpath } from "node:fs/promises";
import path from "node:path";

import type { Context } from "./exec.ts";
import { SKIP_DIRS } from "./sources.ts";

// Home folders that hold no projects and are slow or private to walk.
const HOME_SKIP = new Set([
  "Library", "Applications", "Movies", "Music", "Pictures", "Public", ".Trash", ".npm", ".bun", ".cache",
  ".cargo", ".rustup", ".gradle", ".m2", ".docker", ".local", ".nvm", ".pyenv", ".rbenv", ".cocoapods",
  ".android", ".vscode", ".cursor", ".worm-fixer", "go", ".orbstack", ".colima", ".ollama", ".expo",
]);

export function defaultRoots(ctx: Context): string[] {
  return [ctx.home];
}

export interface DiscoverOptions {
  maxDepth?: number;
  onRepo?: (dir: string, count: number) => void;
  signal?: { cancelled: boolean };
}

/** Returns the directories that contain a `.git` (a repo or a linked worktree). */
export async function discoverRepos(
  ctx: Context,
  roots: ReadonlyArray<string>,
  opts: DiscoverOptions = {},
): Promise<string[]> {
  const maxDepth = opts.maxDepth ?? 7;
  const found = new Set<string>();
  const visited = new Set<string>();

  const walk = async (dir: string, level: number): Promise<void> => {
    if (opts.signal?.cancelled) return;
    let real: string;
    try {
      real = await realpath(dir);
    } catch {
      return;
    }
    if (visited.has(real)) return;
    visited.add(real);
    let items;
    try {
      items = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    if (items.some((i) => i.name === ".git")) {
      found.add(dir);
      opts.onRepo?.(dir, found.size);
    }
    if (level >= maxDepth) return;
    for (const item of items) {
      if (!item.isDirectory()) continue;
      if (SKIP_DIRS.has(item.name)) continue;
      if (dir === ctx.home && HOME_SKIP.has(item.name)) continue;
      // Hidden folders rarely hold projects; .git internals never do.
      if (item.name.startsWith(".") && item.name !== ".config" && level > 0 && item.name !== ".claude") continue;
      await walk(path.join(dir, item.name), level + 1);
    }
  };

  for (const root of roots) await walk(path.resolve(root), 0);
  return [...found].sort();
}
