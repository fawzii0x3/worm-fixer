#!/usr/bin/env node
// Headless, read-only scan:  node packages/scanner/src/cli.ts [--json] [folder ...]
// Exit code 1 when a high or medium indicator is open, 0 otherwise.
import { defaultRoots } from "./discover.ts";
import { defaultContext } from "./scanner.ts";
import { Session } from "./session.ts";
import { APP_VERSION } from "./version.ts";

const args = process.argv.slice(2);
if (args.includes("--version") || args.includes("-v")) {
  console.log(`worm-fixer v${APP_VERSION}`);
  process.exit(0);
}
const json = args.includes("--json");
const roots = args.filter((a) => !a.startsWith("--"));
const session = new Session(defaultContext());

const result = await session.scan(roots.length ? roots : defaultRoots(session.ctx), (p) => {
  if (!json && process.stderr.isTTY) process.stderr.write(`\r\x1b[K${p.phase}: ${p.message.slice(0, 100)}`);
});
if (!json && process.stderr.isTTY) process.stderr.write("\r\x1b[K");

if (json) console.log(JSON.stringify(result, null, 2));
else console.log(session.report());

process.exitCode = result.findings.some((f) => f.status === "open" && f.severity !== "low") ? 1 : 0;
