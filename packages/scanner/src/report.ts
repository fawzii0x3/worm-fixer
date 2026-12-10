// The machine report a human shares with whoever runs the incident. Paths and reasons only: no file contents, no secrets. It never calls the
// machine clean; that is a person's decision.
import type { Finding, RotationGate, ScanResult } from "@worm-fixer/contracts";

import type { ActionLogEntry } from "./session.ts";
import { APP_VERSION } from "./version.ts";

const code = (s: string) => `\`${s.replace(/`/g, "'")}\``;
const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();

function findingLines(f: Finding): string[] {
  const where = f.path ?? f.repo;
  const lines = [`- **${oneLine(f.title.replace(/`/g, ""))}** (${f.severity})${where ? `: ${code(where)}` : ""}`];
  for (const [label, value] of f.evidence) lines.push(`  - ${label}: ${code(oneLine(value))}`);
  if (f.resolution) lines.push(`  - Outcome: ${oneLine(f.resolution)}`);
  return lines;
}

export function buildReport(result: ScanResult | null, log: ReadonlyArray<ActionLogEntry>, gate: RotationGate): string {
  if (!result) return "No scan has been run yet.";
  const open = result.findings.filter((f) => f.status === "open");
  const resolved = result.findings.filter((f) => f.status === "resolved");
  const dismissed = result.findings.filter((f) => f.status === "dismissed");
  const strictRepos = result.repos.filter((r) => r.strict);
  const branches = result.repos.reduce((n, r) => n + r.branches, 0);
  const out: string[] = [];

  out.push(`## Machine report, host ${code(result.host)}`);
  out.push("");
  out.push(
    `Scan by Worm Fixer v${APP_VERSION}, ${result.startedAt.slice(0, 16).replace("T", " ")} UTC, user ${code(result.user)}. ` +
      "The scan is read-only: it runs no repo code, fetches nothing and pushes nothing, and reads no `.env` contents. " +
      "This report does not call the machine clean. That decision, and secret rotation, belong to a human.",
  );
  out.push("");
  out.push("### What was scanned");
  out.push("");
  out.push(
    `- ${result.repos.length} git checkouts under ${result.roots.map(code).join(", ")}${strictRepos.length ? ` (${strictRepos.length} under strict rules)` : ""}, ${branches} local branches.`,
  );
  out.push("- Files on disk, every local branch tip, remote-tracking branches as last fetched, and the newest stash: fake fonts, root `init` / `api.js`, `.vscode/ini` / `ink`, folderOpen tasks, hidden code in config files, payload package scripts, Claude hooks.");
  out.push("- Machine: running processes, launch agents, known dropper paths, crontab, shell startup files, agent hooks, editor user settings, git hooks and config, SSH keys without a passphrase.");
  out.push("");

  out.push(`### Open findings (${open.length})`);
  out.push("");
  if (open.length === 0) out.push("No open indicators.");
  for (const f of open) out.push(...findingLines(f));
  out.push("");

  if (resolved.length > 0) {
    out.push(`### Removed or changed (${resolved.length})`);
    out.push("");
    for (const f of resolved) out.push(...findingLines(f));
    out.push("");
  }
  if (dismissed.length > 0) {
    out.push(`### Reviewed and kept (${dismissed.length})`);
    out.push("");
    for (const f of dismissed) out.push(...findingLines(f));
    out.push("");
  }

  const rotation = log.filter((l) => l.findingTitle === "Key rotation");
  out.push("### Credentials");
  out.push("");
  if (rotation.length === 0) out.push("- No key was rotated in this session.");
  for (const l of rotation) out.push(`- ${l.time.slice(0, 16).replace("T", " ")} UTC: ${oneLine(l.message)}`);
  if (!gate.ok) out.push(`- Rotation is blocked: ${gate.reason}`);
  const exposed = result.envFiles.filter((e) => e.inFlaggedRepo);
  out.push(
    `- ${result.envFiles.length} \`.env\` files found (paths only, contents not read)` +
      (exposed.length ? `; ${exposed.length} sit in checkouts with findings and need their secrets rotated:` : "."),
  );
  for (const e of exposed.slice(0, 40)) out.push(`  - ${code(e.path)}`);
  out.push("");

  out.push("### Not checked");
  out.push("");
  for (const note of result.notes) out.push(`- ${oneLine(note)}`);
  out.push("");
  return out.join("\n");
}
