import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import {
  RELEASE_PACKAGE_FILES,
  checkWorkspaceVersions,
  resolveRelease,
  updateWorkspaceVersions,
} from "./version.ts";

function makeWorkspace(version = "0.1.0"): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "worm-fixer-ver-"));
  for (const rel of RELEASE_PACKAGE_FILES) {
    const file = path.join(dir, rel);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify({ name: rel, version }, null, 2)}\n`, "utf8");
  }
  return dir;
}

test("checkWorkspaceVersions passes when aligned and catches drift", () => {
  const dir = makeWorkspace("0.1.0");
  try {
    assert.deepEqual(checkWorkspaceVersions(dir), { version: "0.1.0", mismatches: [] });
    assert.deepEqual(checkWorkspaceVersions(dir, "v0.1.0").mismatches, []);
    assert.equal(checkWorkspaceVersions(dir, "v0.2.0").mismatches.length, RELEASE_PACKAGE_FILES.length);

    writeFileSync(path.join(dir, "apps/web/package.json"), JSON.stringify({ name: "web", version: "0.2.0" }));
    const drift = checkWorkspaceVersions(dir);
    assert.equal(drift.mismatches.length, 1);
    assert.match(drift.mismatches[0]!, /apps\/web\/package\.json/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("updateWorkspaceVersions updates every workspace package in lockstep", () => {
  const dir = makeWorkspace("0.1.0");
  try {
    const res = updateWorkspaceVersions(dir, "v0.2.0-rc.1");
    assert.equal(res.version, "0.2.0-rc.1");
    assert.equal(res.changed.length, RELEASE_PACKAGE_FILES.length);
    for (const rel of RELEASE_PACKAGE_FILES) {
      const pkg = JSON.parse(readFileSync(path.join(dir, rel), "utf8")) as { version: string };
      assert.equal(pkg.version, "0.2.0-rc.1");
    }
    assert.deepEqual(updateWorkspaceVersions(dir, "0.2.0-rc.1").changed, []);
    assert.throws(() => updateWorkspaceVersions(dir, "not-a-version"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("resolveRelease handles stable, prerelease, nightly, and preview channels", () => {
  const dir = makeWorkspace("0.1.0");
  try {
    const stable = resolveRelease({ rootDir: dir, channel: "stable", tag: "v0.1.0" });
    assert.deepEqual(stable, {
      version: "0.1.0",
      tag: "v0.1.0",
      channel: "stable",
      isPrerelease: false,
      makeLatest: true,
      releaseName: "Worm Fixer v0.1.0",
    });

    const rc = resolveRelease({ rootDir: dir, channel: "stable", tag: "v0.2.0-rc.1" });
    assert.equal(rc.isPrerelease, true);
    assert.equal(rc.makeLatest, false);

    const nightly = resolveRelease({
      rootDir: dir,
      channel: "nightly",
      sha: "abcdef1234567",
      date: new Date("2026-12-10T12:00:00Z"),
    });
    assert.equal(nightly.version, "0.1.0-nightly.20261210.abcdef1");
    assert.equal(nightly.tag, "v0.1.0-nightly.20261210.abcdef1");
    assert.equal(nightly.isPrerelease, true);
    assert.equal(nightly.makeLatest, false);

    const preview = resolveRelease({
      rootDir: dir,
      channel: "preview",
      sha: "1234567890",
      date: new Date("2026-12-10T12:00:00Z"),
    });
    assert.equal(preview.version, "0.1.0-preview.20261210.1234567");
    assert.equal(preview.isPrerelease, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
