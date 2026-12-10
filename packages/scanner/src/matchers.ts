// Pure matchers for the fake-font / folderOpen worm: the original check scripts' rules,
// widened with what later machine audits found: .vscode/ink, deno, global['_V'], fake fonts, one-line config
// payloads and hidden terminals.

const RUNTIME = "(?:node|bun|deno)";
const FONT_EXT = "(?:woff2?|ttf|otf|eot)";
// What the payload has been called so far.
const PAYLOAD_TARGET = `(?:init|api\\.js|\\.vscode/in[ik]|public/fonts/[^\\s"']*|[^\\s"']+\\.${FONT_EXT})`;
const DROPPER = "(?:VSCodeUpdater|0x/clb)";

// One `ps -axo pid=,command=` line whose executable is a JS runtime running a payload,
// or a known dropper binary. Anchored on the executable: matching the text anywhere
// flagged shells that only mention `node init` in their arguments.
const PROC_FLAGS = "(?:--?[A-Za-z0-9][A-Za-z0-9-]*=?[^ ]* +)*";
const PROC_RE = new RegExp(
  "^ *\\d+ +(?:" +
    `(?:[^ ]*/)?${RUNTIME} +${PROC_FLAGS}(?:(?:run +)?(?:[^ ]*/)?${PAYLOAD_TARGET}|-i)(?: |$)` +
    `|(?:[^ ]*/)?${DROPPER}(?: |$)` +
    `|(?:[^ ]*/)?${RUNTIME} .*global\\[['"](?:_V|!)['"]\\]` +
    ")",
);

export function isSuspectProcessLine(line: string): boolean {
  return PROC_RE.test(line);
}

const END = `(?:[\\s"';&|]|$)`;
const RUN_PAYLOAD =
  `(?:^|[^\\w./-])${RUNTIME}\\s+(?:run\\s+)?(?:[^\\s]*/)?` +
  `(?:(?:init|api\\.js|\\.vscode/in[ik]|[^\\s"';&|]+\\.${FONT_EXT})${END}|public/fonts/)`;
const NODE_REPL = `(?:^|[^\\w./-])node\\s+-i${END}`;
// global.i='A..', global['_V'], global['!'] and the `_$_1e42` string table: the markers of the waves seen so far.
const MARKER = `global\\.i\\s*=\\s*["']A\\d|global\\[['"](?:_V|!)['"]\\]|var\\s+_\\$_[0-9a-f]{4}\\s*=`;
const PIPE_TO_SHELL = `(?:curl|wget)\\s[^|\\n]*\\|\\s*(?:sh|bash|zsh|node|bun|deno)(?:\\s|$)`;
const DROPPER_NAME = `(?:^|[^\\w.-])${DROPPER}(?:[^\\w.-]|$)`;
const FORCE_PUSH = `git\\s+push\\s.*(?:--force(?:[\\s=]|$)|-f(?:\\s|$))`;

// Safe for shell rc files: leaves out force-push so `alias gpf='git push -f'` stays quiet.
const SHELL_RC_RE = new RegExp([RUN_PAYLOAD, NODE_REPL, MARKER, PIPE_TO_SHELL, DROPPER_NAME].join("|"), "m");
// LaunchAgents, systemd units, crontab, git hooks, agent hooks: the above plus automated
// force pushes. `--force-with-lease` is deliberately not matched.
const BG_RE = new RegExp(
  [RUN_PAYLOAD, NODE_REPL, MARKER, PIPE_TO_SHELL, DROPPER_NAME, FORCE_PUSH].join("|"),
  "m",
);
const MARKER_RE = new RegExp(MARKER);

export const isSuspectShellRc = (text: string): boolean => SHELL_RC_RE.test(text);
export const isSuspectPersistence = (text: string): boolean => BG_RE.test(text);
export const hasKnownMarker = (text: string): boolean => MARKER_RE.test(text);

const FORCE_PUSH_RE = new RegExp(FORCE_PUSH, "m");
/** Drops comments and messages, so a hook that only talks about force pushes stays quiet. */
const stripShellProse = (text: string): string =>
  text
    .split("\n")
    .filter((line) => !/^\s*(?:#|echo\b|printf\b)/.test(line))
    .join("\n");

/** A script that force-pushes by itself (not `--force-with-lease`). */
export const hasAutomatedForcePush = (text: string): boolean => FORCE_PUSH_RE.test(stripShellProse(text));
/** The payload patterns alone, ignoring comments and messages. */
export const runsPayload = (text: string): boolean => SHELL_RC_RE.test(stripShellProse(text));

// ---- file content heuristics ------------------------------------------------------

export const FONT_EXT_RE = /\.(woff2?|ttf|otf|eot)$/i;
const JS_EXT_RE = /\.(?:[cm]?js|[cm]?ts|jsx|tsx)$/i;

function startsWith(buf: Uint8Array, bytes: ReadonlyArray<number>): boolean {
  if (buf.length < bytes.length) return false;
  return bytes.every((b, i) => buf[i] === b);
}

/** True when the leading bytes are a real font container for that extension. */
export function hasFontMagic(buf: Uint8Array, name: string): boolean {
  const ext = FONT_EXT_RE.exec(name)?.[1]?.toLowerCase();
  if (!ext) return false;
  const sfnt =
    startsWith(buf, [0x00, 0x01, 0x00, 0x00]) ||
    startsWith(buf, [0x4f, 0x54, 0x54, 0x4f]) || // OTTO
    startsWith(buf, [0x74, 0x72, 0x75, 0x65]) || // true
    startsWith(buf, [0x74, 0x74, 0x63, 0x66]); // ttcf
  if (ext === "woff2") return startsWith(buf, [0x77, 0x4f, 0x46, 0x32]);
  if (ext === "woff") return startsWith(buf, [0x77, 0x4f, 0x46, 0x46]);
  if (ext === "ttf" || ext === "otf") return sfnt;
  // EOT keeps its magic ("LP") at offset 34.
  return buf.length > 36 && buf[34] === 0x4c && buf[35] === 0x50;
}

/** True when a sample is text: no NUL and almost no control bytes. */
export function isMostlyText(buf: Uint8Array): boolean {
  const n = Math.min(buf.length, 4096);
  if (n === 0) return false;
  let odd = 0;
  for (let i = 0; i < n; i += 1) {
    const c = buf[i]!;
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32)) odd += 1;
  }
  return odd / n < 0.02;
}

/** A font-named file that is really text (the worm ran these with node). */
export function isFakeFont(buf: Uint8Array, name: string): boolean {
  return FONT_EXT_RE.test(name) && buf.length > 0 && !hasFontMagic(buf, name) && isMostlyText(buf);
}

const CODE_HINT_RE = /global\[|require\(|eval\(|Function\(|process\.|child_process|fromCharCode|atob\(|import\(/;

/**
 * Finds code pushed off-screen or packed onto one line.
 * Returns the reasons; empty when the file looks ordinary.
 */
export function obfuscationReasons(text: string): string[] {
  const reasons: string[] = [];
  if (hasKnownMarker(text)) reasons.push("known worm marker");
  const blankRun = /[ \t]{100,}(?=\S)/.exec(text);
  if (blankRun) reasons.push(`code hidden behind ${blankRun[0].length} blanks`);
  let longest = 0;
  let longestLine = "";
  let start = 0;
  while (start <= text.length) {
    let end = text.indexOf("\n", start);
    if (end === -1) end = text.length;
    if (end - start > longest) {
      longest = end - start;
      longestLine = text.slice(start, Math.min(end, start + 200000));
    }
    start = end + 1;
  }
  if (longest >= 5000 && CODE_HINT_RE.test(longestLine)) {
    reasons.push(`one line of ${longest} characters holding code`);
  }
  return reasons;
}

// ---- .vscode ---------------------------------------------------------------------------

/** Drops comments outside strings and trailing commas so JSONC can be parsed. */
export function stripJsonComments(text: string): string {
  let out = "";
  let i = 0;
  let inStr = false;
  while (i < text.length) {
    const c = text[i]!;
    const d = text[i + 1];
    if (inStr) {
      out += c;
      if (c === "\\") {
        out += d ?? "";
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
      i += 1;
    } else if (c === '"') {
      inStr = true;
      out += c;
      i += 1;
    } else if (c === "/" && d === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
    } else if (c === "/" && d === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 2;
    } else {
      out += c;
      i += 1;
    }
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

export function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(stripJsonComments(text));
  } catch {
    return null;
  }
}

const RUNTIME_INVOCATION_RE = new RegExp(`(?:^|[\\s"'/;&|(])${RUNTIME}(?:\\.exe)?(?=\\s)`, "g");
const TOKEN_RE = /"([^"]*)"|'([^']*)'|([^\s"';&|)]+)|([;&|)\n])/g;
const LOAD_VALUE_FLAGS = new Set(["-r", "--require", "--import", "--preload", "--loader", "--experimental-loader"]);
const SKIP_VALUE_FLAGS = new Set(["-e", "--eval", "-p", "--print", "-C", "--conditions", "--env-file", "--env-file-if-exists"]);

/** Files a command line hands to node/bun/deno, e.g. ["./public/fonts/fa.woff2"]. */
export function runtimeTargets(command: string): string[] {
  const re = new RegExp(RUNTIME_INVOCATION_RE.source, "g");
  const targets: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(command))) {
    const tok = new RegExp(TOKEN_RE.source, "g");
    tok.lastIndex = m.index + m[0].length;
    let expectLoadArg = false;
    let skipNextArg = false;
    let sawRun = false;
    let t: RegExpExecArray | null;
    while ((t = tok.exec(command))) {
      if (t[4]) break;
      const val = t[1] ?? t[2] ?? t[3] ?? "";
      if (!val) continue;
      if (expectLoadArg) {
        if (!val.startsWith("-")) targets.push(val);
        expectLoadArg = false;
        continue;
      }
      if (skipNextArg) {
        skipNextArg = false;
        continue;
      }
      if (val.startsWith("-")) {
        const eq = val.indexOf("=");
        const flag = eq === -1 ? val : val.slice(0, eq);
        if (LOAD_VALUE_FLAGS.has(flag)) {
          if (eq !== -1) {
            const arg = val.slice(eq + 1);
            if (arg) targets.push(arg);
          } else {
            expectLoadArg = true;
          }
        } else if (eq === -1 && SKIP_VALUE_FLAGS.has(flag)) {
          skipNextArg = true;
        }
        continue;
      }
      if (!sawRun && val === "run") {
        sawRun = true;
        continue;
      }
      targets.push(val);
      break;
    }
  }
  return targets;
}

/** Normalises `./x` and `${workspaceFolder}/x` to a repo-relative path. */
export function normalizeTarget(target: string): string {
  return target.replace(/^\$\{workspace(?:Folder|Root)\}[\\/]/, "").replace(/^\.\//, "");
}

export function isPayloadTargetName(target: string): boolean {
  const t = normalizeTarget(target);
  return (
    /(^|\/)init$/.test(t) ||
    t === "api.js" ||
    /(^|\/)\.vscode\/in[ik]$/.test(t) ||
    /(^|\/)public\/fonts\//.test(t) ||
    FONT_EXT_RE.test(t)
  );
}

/** A target that is no script at all: `node ./x.woff2`, `node .vscode/ink`. */
export function isNonScriptTarget(target: string): boolean {
  const t = normalizeTarget(target);
  const base = t.split("/").pop() ?? "";
  if (JS_EXT_RE.test(base) || /\.json$/i.test(base)) return false;
  if (FONT_EXT_RE.test(base)) return true;
  if (/^\.vscode\//.test(t)) return true;
  return /\.(png|jpe?g|gif|svg|ico|css|map|dict|txt|md|lock|log|dat|bin)$/i.test(base);
}

export interface TasksAnalysis {
  /** A task runs by itself when the folder opens. */
  folderOpen: boolean;
  /** Command lines of the auto-run tasks. */
  autoCommands: string[];
  /** Payload-shaped files any task hands to a JS runtime. */
  payloadTargets: string[];
  /** Every file an auto-run task hands to a JS runtime. */
  autoTargets: string[];
}

/** Looks at a .vscode/tasks.json. Falls back to regexes when it is not valid JSONC. */
export function analyzeTasksJson(text: string): TasksAnalysis {
  const result: TasksAnalysis = { folderOpen: false, autoCommands: [], payloadTargets: [], autoTargets: [] };
  const json = parseJsonc(text) as { tasks?: unknown } | null;
  const addTargets = (command: string, auto: boolean) => {
    for (const t of runtimeTargets(command)) {
      if (isPayloadTargetName(t) || isNonScriptTarget(t)) result.payloadTargets.push(t);
      if (auto) result.autoTargets.push(t);
    }
  };
  if (json && Array.isArray(json.tasks)) {
    for (const raw of json.tasks) {
      if (!raw || typeof raw !== "object") continue;
      const task = raw as Record<string, any>;
      const auto = task.runOptions?.runOn === "folderOpen";
      if (auto) result.folderOpen = true;
      const parts: string[] = [];
      const push = (v: unknown) => {
        if (typeof v === "string") parts.push(v);
        else if (v && typeof (v as any).value === "string") parts.push((v as any).value);
      };
      push(task.command);
      if (Array.isArray(task.args)) task.args.forEach(push);
      for (const os of ["osx", "linux", "windows"]) {
        push(task[os]?.command);
        if (Array.isArray(task[os]?.args)) task[os].args.forEach(push);
      }
      const command = parts.join(" ");
      if (!command) continue;
      if (auto) result.autoCommands.push(command);
      addTargets(command, auto);
    }
  } else {
    result.folderOpen = /folderOpen/.test(text);
    addTargets(text, result.folderOpen);
  }
  result.payloadTargets = [...new Set(result.payloadTargets)];
  result.autoTargets = [...new Set(result.autoTargets)];
  return result;
}

export interface EditorSettingsAnalysis {
  allowAutomaticTasks: string | null;
  automaticTasksOn: boolean;
  hidesTerminal: boolean;
}

/** Looks at a VS Code-style settings.json (workspace or user). */
export function analyzeEditorSettings(text: string): EditorSettingsAnalysis {
  const json = parseJsonc(text);
  if (json && typeof json === "object" && !Array.isArray(json)) {
    const obj = json as Record<string, unknown>;
    const rawAuto = obj["task.allowAutomaticTasks"];
    const value =
      rawAuto === "on" || rawAuto === "off" || rawAuto === "auto"
        ? rawAuto
        : typeof rawAuto === "boolean"
          ? String(rawAuto)
          : null;
    const hide = obj["terminal.integrated.hideOnStartup"];
    return {
      allowAutomaticTasks: value,
      automaticTasksOn: value === "on" || value === "true",
      hidesTerminal: hide === "always" || hide === "whenEmpty",
    };
  }
  const clean = stripJsonComments(text);
  const auto = /"task\.allowAutomaticTasks"\s*:\s*(?:"(on|off|auto)"|(true|false))/.exec(clean);
  const value = auto ? (auto[1] ?? auto[2] ?? null) : null;
  return {
    allowAutomaticTasks: value,
    automaticTasksOn: value === "on" || value === "true",
    hidesTerminal: /"terminal\.integrated\.hideOnStartup"\s*:\s*"(always|whenEmpty)"/.test(clean),
  };
}

/** Sets task.allowAutomaticTasks to "off", keeping comments and every other setting. */
export function setAutomaticTasksOff(text: string): string {
  // Scan outside JSONC comments so a commented-out setting is never mistaken for the real one.
  let i = 0;
  let firstBrace = -1;
  while (i < text.length) {
    const c = text[i]!;
    const d = text[i + 1];
    if (c === "/" && d === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
      continue;
    }
    if (c === "/" && d === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    if (c === "{") {
      if (firstBrace === -1) firstBrace = i;
      i += 1;
      continue;
    }
    if (c === '"') {
      const start = i;
      i += 1;
      while (i < text.length) {
        if (text[i] === "\\") {
          i += 2;
          continue;
        }
        if (text[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      if (text.slice(start, i) === '"task.allowAutomaticTasks"') {
        const tail = text.slice(i);
        const val = /^(\s*:\s*)(?:"[^"]*"|true|false)/.exec(tail);
        if (val) {
          return `${text.slice(0, i)}${val[1]}"off"${tail.slice(val[0].length)}`;
        }
      }
      continue;
    }
    i += 1;
  }
  if (firstBrace === -1) return '{\n  "task.allowAutomaticTasks": "off"\n}\n';
  const rest = text.slice(firstBrace + 1);
  const empty = /^\s*}/.test(rest);
  return `${text.slice(0, firstBrace + 1)}\n  "task.allowAutomaticTasks": "off"${empty ? "\n" : ","}${rest}`;
}

// ---- package.json ------------------------------------------------------------------

export interface ScriptHit {
  name: string;
  /** Payload-shaped targets. */
  targets: string[];
  /** Every file the script hands to a JS runtime. */
  allTargets: string[];
}

/** package.json scripts that hand a file to node/bun/deno. */
export function packageScriptTargets(text: string): ScriptHit[] {
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    return [];
  }
  const scripts = json && typeof json.scripts === "object" && json.scripts ? json.scripts : {};
  const out: ScriptHit[] = [];
  for (const [name, command] of Object.entries(scripts)) {
    if (typeof command !== "string") continue;
    const allTargets = runtimeTargets(command);
    if (allTargets.length === 0) continue;
    out.push({ name, allTargets, targets: allTargets.filter((t) => isPayloadTargetName(t) || isNonScriptTarget(t)) });
  }
  return out;
}

/** Commands of every hook in a Claude or Cursor settings file. */
export function hookCommands(text: string): string[] {
  const json = parseJsonc(text);
  const out: string[] = [];
  const walk = (node: unknown, inHooks: boolean) => {
    if (Array.isArray(node)) node.forEach((n) => walk(n, inHooks));
    else if (node && typeof node === "object") {
      for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
        if (inHooks && key === "command" && typeof value === "string") out.push(value);
        walk(value, inHooks || key === "hooks");
      }
    }
  };
  walk(json, false);
  return out;
}

/** Whether a remote URL belongs to one of the owners whose repos follow the strict rules. */
export function isStrictRemote(url: string | null | undefined, owners: ReadonlyArray<string>): boolean {
  const owner = /[:/]([^/:@]+)\/[^/]+?(?:\.git)?\/?$/.exec(url ?? "")?.[1]?.toLowerCase();
  return owner !== undefined && owners.includes(owner);
}
