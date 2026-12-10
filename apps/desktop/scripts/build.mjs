// Bundles the main process and the preload into CommonJS files Electron can load.
// The preload runs sandboxed, so it must be one file with nothing but `electron` external.
import { build } from "esbuild";
import { cpSync, existsSync, readFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
const shared = {
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node22",
  external: ["electron"],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  sourcemap: false,
  logLevel: "info",
};

await build({ ...shared, entryPoints: [path.join(root, "src/main.ts")], outfile: path.join(root, "dist-electron/main.cjs") });
await build({ ...shared, entryPoints: [path.join(root, "src/preload.ts")], outfile: path.join(root, "dist-electron/preload.cjs") });

const webDist = path.join(root, "..", "web", "dist");
const outWeb = path.join(root, "dist-web");
if (existsSync(webDist)) {
  rmSync(outWeb, { recursive: true, force: true });
  cpSync(webDist, outWeb, { recursive: true });
}
