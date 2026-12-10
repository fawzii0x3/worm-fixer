// The two snapshot sources: a bounded walk of a working tree, and a commit's tree
// read through git plumbing (ls-tree / cat-file).
import { open, readdir, realpath, stat } from "node:fs/promises";
import path from "node:path";

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";

import { SAFE_GIT_ARGS, gitEnv, type Context } from "./exec.ts";
import { isInteresting, type SnapshotEntry, type SnapshotSource } from "./snapshot.ts";

export const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".turbo", ".expo", ".cache",
  "Pods", "vendor", "target", ".venv", "venv", "__pycache__", "coverage", "DerivedData", ".gradle",
  ".pnpm-store", ".yarn", "bower_components", ".terraform", ".dart_tool",
]);

/**
 * Which folders are walked, on disk and in commit trees alike. Everything down to three
 * levels; deeper only along the paths the worm used (`public/fonts`, `.vscode`).
 */
export function shouldDescend(dir: string): boolean {
  const parts = dir.split("/");
  const name = parts[parts.length - 1]!;
  if (SKIP_DIRS.has(name)) return false;
  if (parts.length <= 3) return true;
  if (parts.length > 7) return false;
  return name === "public" || name === ".vscode" || (name === "fonts" && parts[parts.length - 2] === "public");
}

const ENV_NAME_RE = /^\.env(?:\..+)?$/;
const ENV_TEMPLATE_RE = /\.(?:example|sample|template|dist|defaults?)$/i;

export interface WorkingTree {
  source: SnapshotSource;
  /** Repo-relative paths of .env files. Names only: their contents are never read. */
  envFiles: string[];
}

async function readHead(file: string, max: number): Promise<Buffer | null> {
  let handle;
  try {
    handle = await open(file, "r");
    const info = await handle.stat();
    if (!info.isFile()) return null;
    const length = Math.min(info.size, max);
    const buf = Buffer.alloc(length);
    await handle.read(buf, 0, length, 0);
    return buf;
  } catch {
    return null;
  } finally {
    await handle?.close().catch(() => {});
  }
}

/** Walks a checkout a few levels deep, skipping dependency and build folders. */
export async function workingTreeSource(root: string): Promise<WorkingTree> {
  const entries: SnapshotEntry[] = [];
  const envFiles: string[] = [];
  let budget = 40000;

  const walk = async (rel: string, level: number): Promise<void> => {
    let items;
    try {
      items = await readdir(path.join(root, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const item of items) {
      if (budget <= 0) return;
      budget -= 1;
      const child = rel ? `${rel}/${item.name}` : item.name;
      if (item.isDirectory()) {
        if (shouldDescend(child)) await walk(child, level + 1);
      } else if (item.isFile() || item.isSymbolicLink()) {
        if (level <= 3 && ENV_NAME_RE.test(item.name) && !ENV_TEMPLATE_RE.test(item.name)) envFiles.push(child);
        if (!isInteresting(child)) continue;
        try {
          const info = await stat(path.join(root, child));
          if (info.isFile()) entries.push({ path: child, size: info.size });
        } catch {
          // A dangling symlink: nothing to read.
        }
      }
    }
  };
  await walk("", 0);

  const realRoot = await realpath(root).catch(() => path.resolve(root));
  return {
    envFiles,
    source: {
      entries,
      read: async (rel, max) => {
        const abs = path.resolve(root, rel);
        // Stay inside the checkout even when a task names `../../x` or a symlink points outside.
        if (abs !== root && !abs.startsWith(root + path.sep)) return null;
        const real = await realpath(abs).catch(() => null);
        if (!real || (real !== realRoot && !real.startsWith(realRoot + path.sep))) return null;
        return readHead(real, max);
      },
    },
  };
}

interface ObjectReply {
  type: string;
  size: number;
  data: Buffer | null;
}

/**
 * One long-lived `git cat-file --batch-command` per repo. Reading trees and blobs through
 * it is far cheaper than a process per object, and it is pure plumbing: no hooks, no
 * filters, no pager, no network (a partial clone's missing objects stay missing).
 */
export class GitObjects {
  private child: ChildProcessWithoutNullStreams | null;
  private pending: Array<{ wantData: boolean; resolve: (reply: ObjectReply | null) => void }> = [];
  private buf: Buffer = Buffer.alloc(0);
  private timer: NodeJS.Timeout | null = null;

  constructor(ctx: Context, repo: string) {
    this.child = spawn(ctx.bins.git, ["-C", repo, ...SAFE_GIT_ARGS, "cat-file", "--batch-command"], {
      env: gitEnv(ctx.env),
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child.stdout.on("data", (chunk: Buffer) => {
      this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
      this.drain();
    });
    this.child.stderr.resume();
    this.child.stdin.on("error", () => {});
    this.child.on("error", () => this.fail());
    this.child.on("close", () => this.fail());
  }

  private fail(): void {
    this.child = null;
    if (this.timer) clearTimeout(this.timer);
    for (const p of this.pending.splice(0)) p.resolve(null);
  }

  private drain(): void {
    for (;;) {
      const next = this.pending[0];
      if (!next) return;
      const nl = this.buf.indexOf(10);
      if (nl === -1) return;
      const header = this.buf.toString("latin1", 0, nl).split(" ");
      const size = Number(header[header.length - 1]);
      const type = header[header.length - 2] ?? "";
      const known = header.length >= 3 && Number.isFinite(size) && /^(blob|tree|commit|tag)$/.test(type);
      if (!known) {
        // "<name> missing" or "<name> ambiguous".
        this.buf = this.buf.subarray(nl + 1);
        this.pending.shift()!.resolve(null);
        continue;
      }
      if (!next.wantData) {
        this.buf = this.buf.subarray(nl + 1);
        this.pending.shift()!.resolve({ type, size, data: null });
        continue;
      }
      const end = nl + 1 + size;
      if (this.buf.length < end + 1) return;
      const data = Buffer.from(this.buf.subarray(nl + 1, end));
      this.buf = this.buf.subarray(end + 1);
      this.pending.shift()!.resolve({ type, size, data });
    }
  }

  private request(command: "info" | "contents", spec: string): Promise<ObjectReply | null> {
    // The protocol is line-based: a name with a newline cannot be asked for.
    if (!this.child || /[\n\r\0]/.test(spec)) return Promise.resolve(null);
    return new Promise((resolve) => {
      this.pending.push({ wantData: command === "contents", resolve });
      if (this.timer) clearTimeout(this.timer);
      this.timer = setTimeout(() => this.close(), 60000);
      this.timer.unref();
      this.child!.stdin.write(`${command} ${spec}\n`);
    });
  }

  info(spec: string): Promise<ObjectReply | null> {
    return this.request("info", spec);
  }

  contents(spec: string): Promise<ObjectReply | null> {
    return this.request("contents", spec);
  }

  close(): void {
    if (this.timer) clearTimeout(this.timer);
    const child = this.child;
    this.child = null;
    child?.stdin.end();
    child?.kill();
    for (const p of this.pending.splice(0)) p.resolve(null);
  }
}

interface RawTreeEntry {
  name: string;
  oid: string;
  kind: "dir" | "file" | "other";
}

/** Parses a raw tree object: `<mode> <name>\0<binary oid>` repeated. */
function parseTree(data: Buffer, oidBytes: number): RawTreeEntry[] {
  const out: RawTreeEntry[] = [];
  let i = 0;
  while (i < data.length) {
    const space = data.indexOf(32, i);
    const nul = data.indexOf(0, space);
    if (space === -1 || nul === -1) break;
    const mode = data.toString("latin1", i, space);
    const name = data.toString("utf8", space + 1, nul);
    const oid = data.toString("hex", nul + 1, nul + 1 + oidBytes);
    // 40000 is a folder; 120000 a symlink and 160000 a submodule, neither is file content.
    out.push({ name, oid, kind: mode === "40000" ? "dir" : mode === "120000" || mode === "160000" ? "other" : "file" });
    i = nul + 1 + oidBytes;
  }
  return out;
}

export interface TreeListing {
  entries: SnapshotEntry[];
  /** Blob ids by path, for reads. */
  blobs: Map<string, string>;
  /** Stable identity of the interesting part of the tree. */
  signature: string;
}

/** Parsed trees by id. Branch tips share almost all of their folders, so this pays off fast. */
export type TreeCache = Map<string, RawTreeEntry[] | null>;

/** Lists the interesting files of a commit's tree. Null when the root tree is not available locally. */
export async function listTree(objects: GitObjects, tree: string, cache: TreeCache): Promise<TreeListing | null> {
  const oidBytes = tree.length / 2;
  const readTree = async (oid: string): Promise<RawTreeEntry[] | null> => {
    if (cache.has(oid)) return cache.get(oid) ?? null;
    const reply = await objects.contents(oid);
    const parsed = reply?.type === "tree" && reply.data ? parseTree(reply.data, oidBytes) : null;
    if (cache.size > 60000) cache.clear();
    cache.set(oid, parsed);
    return parsed;
  };

  const root = await readTree(tree);
  if (!root) return null;
  const blobs = new Map<string, string>();
  const walk = async (items: RawTreeEntry[], prefix: string): Promise<void> => {
    for (const item of items) {
      const child = prefix ? `${prefix}/${item.name}` : item.name;
      if (item.kind === "dir") {
        if (!shouldDescend(child)) continue;
        const sub = await readTree(item.oid);
        if (sub) await walk(sub, child);
      } else if (item.kind === "file" && isInteresting(child)) {
        blobs.set(child, item.oid);
      }
    }
  };
  await walk(root, "");

  const entries: SnapshotEntry[] = [];
  const sig: string[] = [];
  for (const [file, oid] of blobs) {
    const info = await objects.info(oid);
    entries.push({ path: file, size: info?.size ?? 0 });
    sig.push(`${file}\0${oid}`);
  }
  return { entries, blobs, signature: sig.sort().join("\n") };
}

const MAX_BLOB = 4 * 1024 * 1024;

/** Reads file contents out of a commit's tree. */
export function treeSource(objects: GitObjects, tree: string, listing: TreeListing): SnapshotSource {
  return {
    entries: listing.entries,
    read: async (rel, max) => {
      if (rel.startsWith("/") || rel.split("/").includes("..")) return null;
      const spec = listing.blobs.get(rel) ?? `${tree}:${rel}`;
      // Large real fonts are not worth reading; a payload was about 31 KB.
      const info = await objects.info(spec);
      if (!info || info.type !== "blob" || info.size > MAX_BLOB) return null;
      const reply = await objects.contents(spec);
      return reply?.data ? reply.data.subarray(0, max) : null;
    },
  };
}
