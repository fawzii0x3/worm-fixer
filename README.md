# Worm Fixer

A desktop app that finds, removes and helps recover from the fake-font / `folderOpen` supply-chain worm.

```sh
bun install
bun run start          # build and open the app
bun run scan           # headless read-only scan, prints the machine report (add --json for data)
bun run test
bun run version:check  # verify all workspace package.json versions match
bun run version:set 0.2.0
bun run package        # package desktop binaries (apps/desktop/release/)
```

`bun run start` downloads the Electron runtime on first use (`node apps/desktop/node_modules/electron/install.js`
if your package manager skipped it).

## What it does

- **Find.** Every git checkout under the chosen folders (and their worktrees, wherever they live): files on
  disk, every local branch tip, remote-tracking branches as of the last fetch (nothing is fetched), and the
  newest stash. Looks for text files named like fonts, root `init` / `api.js`,
  `.vscode/ini` / `ink`, tasks that run on `folderOpen`, code hidden in config files, payload package
  scripts and Claude hooks. Then the machine: running payloads, launch agents, crontab, shell startup files,
  editor settings, git hooks and config, SSH keys without a passphrase.
  "Not a problem" is remembered for the next scan (in `~/.worm-fixer/dismissed.json`) until the finding
  changes or you reopen it; a running payload or startup item is always shown again.
- **Clean.** Kill, unload, quarantine, delete a stale branch, switch automatic tasks off. Each action shows
  what it will do and is confirmed in a native dialog. Files move to `~/.worm-fixer/quarantine` with their
  size, date and SHA-256 recorded, and can be restored.
- **Rotate keys.** New passphrase-protected ed25519 key, add it to GitHub, check it is there, then remove
  and retire the old one. Checklists with direct links for tokens, sessions and `.env` secrets.
- **Report.** A machine report to share with whoever runs the incident. You post it; the app posts nothing.

## Rules it keeps

- The scan only reads. It never runs, imports or installs anything from a scanned repo, never fetches and
  never pushes. Git is called through plumbing only, with hooks, fsmonitor, pagers, ssh and lazy fetch off.
- `.env` contents and the `gh` token are never read. Reports hold paths and reasons, not file contents.
- Key rotation is blocked while a payload is running or can restart: a key made then is stolen at once.
- A scan with no findings is "no indicators found", never "clean". A person decides that.

## Strict owners

Some organisations keep house rules that make a bare file name a finding: no root `init` or `api.js`,
nothing under `public/fonts`, one agent hook. To apply those rules to repos whose remote belongs to an
owner, list it in `~/.worm-fixer/config.json`:

```json
{ "strictOwners": ["your-org"] }
```

or set `WORM_FIXER_STRICT_OWNERS=your-org,another-org`. None are set by default; every other check
applies to every repo regardless.

## Layout

- `packages/contracts` - types shared by every part, including the bridge the UI may call.
- `packages/scanner` - all the logic: matchers, repo and machine scans, cleaner, rotator, report, CLI.
  No Electron imports; tests sit next to the code and run against throwaway fixtures.
- `apps/desktop` - Electron shell: sandboxed window, preload bridge, validated IPC, native confirmations.
- `apps/web` - React + Tailwind v4 UI with `components/ui` primitives.
