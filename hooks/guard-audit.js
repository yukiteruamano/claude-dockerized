// guard-audit.js - read the claude-guard audit log (see guard-log.sh): what
// the hooks refused or asked about, by rule, so the rules can be tuned.
//
// Usage: node guard-audit.js [OPTIONS]        (or: claude-guarded --audit [OPTIONS])
//   --log FILE        the log to read (default: the file ./audit-log names,
//                     else ~/.local/state/claude-guard/audit.jsonl); the
//                     rotated FILE.1 is read first when it exists
//   --since WHEN      only entries since WHEN: 30m, 12h, 7d or an ISO date
//   --verdict V       deny | ask
//   --hook H          bash | file
//   --mode M          strict | balanced | none
//   --rule ID         list the entries of one rule (L931, policy/sudo, ...)
//   --project DIR     only entries of this project directory
//   --top N           rules shown in the summary (default 25)
//   --json            the selected entries as JSON lines
//   --export-corpus   the distinct Bash commands of the selection as cases in
//                     the format of tests/fixtures/everyday-corpus.json
//                     (group "allow"): review them, keep the false positives
//                     and add them to the corpus before changing a rule
// Without --rule, --json or --export-corpus it prints a summary: verdicts,
// then the rules by number of hits with the source line of each built-in
// rule (read from the hook next to this file, when its version still matches)
// and one example.
// Exit: 0, 1 when the log cannot be read, 2 on a usage error.
// Only Node.js builtins are imported.

const fs = require("node:fs");
const path = require("node:path");

const usage = (msg) => {
  console.error(`guard-audit: ${msg}`);
  console.error("usage: guard-audit.js [--log FILE] [--since 7d] [--verdict deny|ask] [--hook bash|file] [--mode M] [--rule ID] [--project DIR] [--top N] [--json] [--export-corpus]");
  process.exit(2);
};

const opt = { top: 25 };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  const value = () => {
    if (i + 1 >= argv.length) usage(`${a} needs a value`);
    return argv[++i];
  };
  switch (a) {
    case "--log": opt.log = value(); break;
    case "--since": opt.since = value(); break;
    case "--verdict": opt.verdict = value(); break;
    case "--hook": opt.hook = value(); break;
    case "--mode": opt.mode = value(); break;
    case "--rule": opt.rule = value(); break;
    case "--project": opt.project = value(); break;
    case "--top": opt.top = Number.parseInt(value(), 10); break;
    case "--json": opt.json = true; break;
    case "--export-corpus": opt.corpus = true; break;
    case "-h":
    case "--help": usage("read the claude-guard audit log"); break;
    default: usage(`unknown option: ${a}`);
  }
}
if (!Number.isInteger(opt.top) || opt.top < 1) usage("--top needs a positive number");

const sinceTime = (() => {
  if (!opt.since) return null;
  const rel = /^(\d+)([mhd])$/.exec(opt.since);
  if (rel) return Date.now() - Number(rel[1]) * { m: 60e3, h: 3600e3, d: 86400e3 }[rel[2]];
  const t = Date.parse(opt.since);
  if (Number.isNaN(t)) usage(`--since: not a duration (30m, 12h, 7d) or a date: ${opt.since}`);
  return t;
})();

const here = __dirname;
const defaultLog = () => {
  try {
    const named = fs.readFileSync(path.join(here, "audit-log"), "utf8").split("\n")[0];
    if (named.startsWith("/")) return named;
    return null; // the log is turned off
  } catch {
    const home = process.env.HOME ?? "";
    return home.startsWith("/") ? path.join(home, ".local/state/claude-guard/audit.jsonl") : null;
  }
};
const logFile = opt.log ?? defaultLog();
if (!logFile) {
  console.error("guard-audit: the audit log is turned off (./audit-log) or $HOME is not set");
  process.exit(1);
}

const entries = [];
let unreadable = 0;
let found = false;
for (const file of [`${logFile}.1`, logFile]) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    continue;
  }
  found = true;
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const e = JSON.parse(line);
      if (e && typeof e === "object" && typeof e.verdict === "string") entries.push(e);
      else unreadable++;
    } catch {
      unreadable++;
    }
  }
}
if (!found) {
  console.log(`No audit log yet (${logFile}): nothing was refused or asked about.`);
  process.exit(0);
}

const selected = entries.filter(
  (e) =>
    (!sinceTime || Date.parse(e.ts) >= sinceTime) &&
    (!opt.verdict || e.verdict === opt.verdict) &&
    (!opt.hook || e.hook === opt.hook) &&
    (!opt.mode || e.mode === opt.mode) &&
    (!opt.rule || e.rule === opt.rule) &&
    (!opt.project || e.project === opt.project),
);

if (opt.json) {
  for (const e of selected) console.log(JSON.stringify(e));
  process.exit(0);
}

if (opt.corpus) {
  const seen = new Set();
  const cases = [];
  for (const e of selected) {
    if (e.hook !== "bash" || e.truncated || typeof e.input !== "string" || seen.has(e.input)) continue;
    // A redacted command is not the command that ran.
    if (e.input.includes("***")) continue;
    seen.add(e.input);
    const command = e.project ? e.input.split(e.project).join("{PROJECT}") : e.input;
    cases.push({
      group: "allow",
      hook: "bash",
      payload: { tool_name: "Bash", tool_input: { command } },
      expect: { [e.mode || "balanced"]: "allow" },
      _was: `${e.verdict} ${e.hook}-v${e.v}:${e.rule}`,
    });
  }
  console.log(JSON.stringify({ cases }, null, 2));
  process.exit(0);
}

const oneLine = (s, max) => {
  const flat = String(s ?? "").replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
};

if (opt.rule) {
  for (const e of selected) {
    console.log(`${e.ts}  ${e.verdict}  ${e.hook}-v${e.v}  ${e.mode}  ${e.tool || "-"}  ${e.perm || "-"}${e.agent ? `  agent=${e.agent}` : ""}`);
    if (e.reason) console.log(`    reason: ${oneLine(e.reason, 200)}`);
    console.log(`    input:  ${oneLine(e.input, 300)}${e.truncated ? " [truncated]" : ""}`);
  }
  console.log(`${selected.length} entr${selected.length === 1 ? "y" : "ies"} for rule ${opt.rule}`);
  process.exit(0);
}

// The source line of a built-in rule (`L931` of the hook whose
// CLAUDE_GUARD_VERSION still is the logged one).
const sources = {};
const sourceLine = (hook, version, rule) => {
  const m = /^L(\d+)$/.exec(rule ?? "");
  if (!m) return null;
  if (!(hook in sources)) {
    try {
      const text = fs.readFileSync(path.join(here, `claude-guard-${hook}.sh`), "utf8");
      sources[hook] = { lines: text.split("\n"), version: Number(/CLAUDE_GUARD_VERSION=(\d+)/.exec(text)?.[1]) };
    } catch {
      sources[hook] = null;
    }
  }
  const src = sources[hook];
  if (!src) return null;
  if (src.version !== Number(version)) return `(hook is now v${src.version}: line numbers have moved)`;
  return oneLine(src.lines[Number(m[1]) - 1], 150);
};

const byVerdict = {};
const rules = new Map();
for (const e of selected) {
  byVerdict[e.verdict] = (byVerdict[e.verdict] ?? 0) + 1;
  const key = `${e.hook}-v${e.v}:${e.rule}`;
  const r = rules.get(key) ?? { key, hook: e.hook, v: e.v, rule: e.rule, count: 0, verdicts: new Set(), inputs: new Set() };
  r.count++;
  r.verdicts.add(e.verdict);
  r.last = e.ts;
  r.reason = e.reason || r.reason;
  r.inputs.add(e.input);
  r.example = e.input;
  rules.set(key, r);
}

const first = selected[0]?.ts ?? "-";
const last = selected[selected.length - 1]?.ts ?? "-";
console.log(`claude-guard audit log: ${logFile}`);
console.log(`${selected.length} of ${entries.length} entries${unreadable ? ` (${unreadable} unreadable lines skipped)` : ""}, ${first} … ${last}`);
console.log(`verdicts: ${Object.entries(byVerdict).map(([k, n]) => `${k} ${n}`).join(", ") || "none"}`);
console.log("");
const ranked = [...rules.values()].sort((a, b) => b.count - a.count);
for (const r of ranked.slice(0, opt.top)) {
  console.log(`${String(r.count).padStart(5)}  ${[...r.verdicts].join("/")}  ${r.key}  (${r.inputs.size} distinct, last ${r.last})`);
  const src = sourceLine(r.hook, r.v, r.rule);
  if (src) console.log(`       rule:    ${src}`);
  if (r.reason) console.log(`       reason:  ${oneLine(r.reason, 150)}`);
  console.log(`       example: ${oneLine(r.example, 150)}`);
}
if (ranked.length > opt.top) console.log(`… ${ranked.length - opt.top} more rule(s): --top ${ranked.length}`);
if (ranked.length > 0) {
  console.log("");
  console.log("Next: --rule ID lists a rule's entries; --export-corpus turns the selection into test cases.");
}
