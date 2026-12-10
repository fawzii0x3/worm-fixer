#!/usr/bin/env node
// Unified workspace versioning and release metadata resolver.
// Usage:
//   node scripts/version.ts check [--expect 0.1.0]
//   node scripts/version.ts set 0.2.0
//   node scripts/version.ts resolve --channel stable|nightly|preview [--version 0.2.0] [--tag v0.2.0] [--sha abc1234]
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const RELEASE_PACKAGE_FILES = [
  "package.json",
  "apps/desktop/package.json",
  "apps/web/package.json",
  "packages/contracts/package.json",
  "packages/scanner/package.json",
] as const;

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

export type ReleaseChannel = "stable" | "nightly" | "preview";

export interface ResolvedRelease {
  version: string;
  tag: string;
  channel: ReleaseChannel;
  isPrerelease: boolean;
  makeLatest: boolean;
  releaseName: string;
}

export function isValidSemver(value: string): boolean {
  return SEMVER_RE.test(value);
}

export function stripTagPrefix(tagOrVersion: string): string {
  return tagOrVersion.startsWith("v") ? tagOrVersion.slice(1) : tagOrVersion;
}

export function checkWorkspaceVersions(rootDir: string, expected?: string): { version: string; mismatches: string[] } {
  const seen = new Map<string, string>();
  const mismatches: string[] = [];

  for (const rel of RELEASE_PACKAGE_FILES) {
    const file = path.join(rootDir, rel);
    const pkg = JSON.parse(readFileSync(file, "utf8")) as { version?: unknown };
    const version = typeof pkg.version === "string" ? pkg.version : "";
    if (!isValidSemver(version)) {
      mismatches.push(`${rel}: invalid semver "${version}"`);
    }
    seen.set(rel, version);
  }

  const rootVersion = seen.get("package.json") ?? "";
  const target = expected ? stripTagPrefix(expected) : rootVersion;
  if (expected && !isValidSemver(target)) {
    mismatches.push(`expected version "${expected}" is not valid semver`);
  }
  for (const [rel, version] of seen) {
    if (version !== target) {
      mismatches.push(`${rel}: found "${version}", expected "${target}"`);
    }
  }
  return { version: rootVersion, mismatches };
}

export function updateWorkspaceVersions(rootDir: string, rawVersion: string): { version: string; changed: string[] } {
  const version = stripTagPrefix(rawVersion.trim());
  if (!isValidSemver(version)) {
    throw new Error(`Invalid semver version: "${rawVersion}"`);
  }
  const changed: string[] = [];
  for (const rel of RELEASE_PACKAGE_FILES) {
    const file = path.join(rootDir, rel);
    const before = readFileSync(file, "utf8");
    const pkg = JSON.parse(before) as Record<string, unknown>;
    if (pkg.version === version) continue;
    pkg.version = version;
    const after = `${JSON.stringify(pkg, null, 2)}\n`;
    writeFileSync(file, after, "utf8");
    changed.push(rel);
  }
  return { version, changed };
}

export function resolveRelease(opts: {
  rootDir: string;
  channel: ReleaseChannel;
  versionOverride?: string;
  tag?: string;
  sha?: string;
  date?: Date;
}): ResolvedRelease {
  const pkg = JSON.parse(readFileSync(path.join(opts.rootDir, "package.json"), "utf8")) as { version: string };
  const baseVersion = pkg.version.split("-")[0]!;
  const stamp = (opts.date ?? new Date()).toISOString().slice(0, 10).replace(/-/g, "");
  const shortSha = (opts.sha ?? "local").slice(0, 7);

  let version: string;
  if (opts.versionOverride?.trim()) {
    version = stripTagPrefix(opts.versionOverride.trim());
  } else if (opts.tag?.trim()) {
    version = stripTagPrefix(opts.tag.trim());
  } else if (opts.channel === "stable") {
    version = pkg.version;
  } else {
    version = `${baseVersion}-${opts.channel}.${stamp}.${shortSha}`;
  }

  if (!isValidSemver(version)) {
    throw new Error(`Resolved version "${version}" is not valid semver.`);
  }

  const isPrerelease = opts.channel !== "stable" || version.includes("-");
  const tag = `v${version}`;
  return {
    version,
    tag,
    channel: opts.channel,
    isPrerelease,
    makeLatest: !isPrerelease,
    releaseName: `Worm Fixer ${tag}`,
  };
}

function parseFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function writeGitHubOutputs(values: Record<string, string | boolean>): void {
  const out = process.env.GITHUB_OUTPUT;
  if (!out) return;
  const lines = Object.entries(values).map(([k, v]) => `${k}=${String(v)}`);
  appendFileSync(out, `${lines.join("\n")}\n`, "utf8");
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const [cmd, ...rest] = process.argv.slice(2);

  if (cmd === "check") {
    const expect = parseFlag(rest, "--expect");
    const { version, mismatches } = checkWorkspaceVersions(rootDir, expect);
    if (mismatches.length > 0) {
      console.error("Workspace version mismatch:");
      for (const m of mismatches) console.error(`  - ${m}`);
      process.exit(1);
    }
    console.log(`All ${RELEASE_PACKAGE_FILES.length} workspace manifests match version ${version}.`);
  } else if (cmd === "set") {
    const next = rest[0];
    if (!next) {
      console.error("Usage: node scripts/version.ts set <version>");
      process.exit(1);
    }
    const { version, changed } = updateWorkspaceVersions(rootDir, next);
    writeGitHubOutputs({ version, changed: changed.length > 0 });
    console.log(
      changed.length > 0
        ? `Updated ${changed.length} manifest(s) to ${version}: ${changed.join(", ")}`
        : `All workspace manifests are already at ${version}.`,
    );
  } else if (cmd === "resolve") {
    const channelRaw = parseFlag(rest, "--channel") ?? "stable";
    if (channelRaw !== "stable" && channelRaw !== "nightly" && channelRaw !== "preview") {
      console.error(`Invalid channel: ${channelRaw}`);
      process.exit(1);
    }
    const resolved = resolveRelease({
      rootDir,
      channel: channelRaw,
      versionOverride: parseFlag(rest, "--version"),
      tag: parseFlag(rest, "--tag"),
      sha: parseFlag(rest, "--sha"),
    });
    writeGitHubOutputs({
      version: resolved.version,
      tag: resolved.tag,
      channel: resolved.channel,
      is_prerelease: resolved.isPrerelease,
      make_latest: resolved.makeLatest,
      release_name: resolved.releaseName,
    });
    console.log(JSON.stringify(resolved, null, 2));
  } else {
    console.error("Usage: node scripts/version.ts <check|set|resolve> [options]");
    process.exit(1);
  }
}
