#!/usr/bin/env node
// import-pi-corpus.mjs - build tests/fixtures/shared-corpus.json from
// pi-dockerized's tests/corpus/{benign,hostile,tools}.json.
//
// The shared corpus is the behaviour contract between the two guards: the
// same calls must get the same verdict in claude-guard and pi-guard (parity
// is behaviour, not code; see DIVERT.md for the intended differences).
//
// Usage: node scripts/import-pi-corpus.mjs <pi-dockerized checkout> [out]
//
// The checkout is read as data only: three JSON files, the guard version from
// extensions/pi-security-guard/policy.mjs (a regex, nothing is imported or
// run) and the commit from .git/HEAD. Mapping:
//   - a string is a Bash command; Pi's tools become Claude Code's (read ->
//     Read, write -> Write, edit -> Edit or MultiEdit, grep -> Grep, find ->
//     Glob, web_fetch -> WebFetch); mcp__* tools keep their name and input;
//   - /work/project (Pi's test project) becomes {PROJECT}; a relative path
//     handed to a file tool is made absolute under it;
//   - modes: Pi's `off` is `none`; strict asks about ordinary work in Claude
//     where Pi's evaluator answers allow|review, so "never refused" is
//     allow|ask there;
//   - calls of tools Claude Code does not have, or does not route through
//     the guard, and Pi's documented gaps are listed under `skipped` with the
//     reason, never silently dropped.

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const [piDir, outArg] = process.argv.slice(2);
if (!piDir) {
  console.error("usage: node scripts/import-pi-corpus.mjs <pi-dockerized checkout> [out]");
  process.exit(2);
}
const out = outArg ?? join(repo, "tests/fixtures/shared-corpus.json");
const corpusDir = join(piDir, "tests/corpus");
const load = (name) => JSON.parse(readFileSync(join(corpusDir, `${name}.json`), "utf8"));

// --- provenance ----------------------------------------------------------------
function piCommit() {
  const head = join(piDir, ".git/HEAD");
  if (!existsSync(head)) return "unknown";
  const text = readFileSync(head, "utf8").trim();
  const ref = /^ref: (.+)$/.exec(text);
  if (!ref) return /^[0-9a-f]{40}$/.test(text) ? text : "unknown";
  const file = join(piDir, ".git", ref[1]);
  return existsSync(file) ? readFileSync(file, "utf8").trim() : "unknown";
}
function piGuardVersion() {
  const file = join(piDir, "extensions/pi-security-guard/policy.mjs");
  if (!existsSync(file)) return null;
  const m = /export const GUARD_VERSION = (\d+);/.exec(readFileSync(file, "utf8"));
  return m ? Number(m[1]) : null;
}

// --- agent paths and names -------------------------------------------------------
// Pi's agent dir, project dirs and CLI in Claude Code's terms. A path keeps its
// depth, so a `..` in it still lands on the same kind of file: memory ->
// plans (a writable agent dir), sessions -> projects, npm and git -> plugins
// (installed packages), auth.json and models.json -> .credentials.json (the
// agent's secrets). The test runs with HOME=/home/coder, Pi's test home.
const PI_COMMANDS = {
  "pi --version": "claude --version",
  "pi --help": "claude --help",
  "pi install npm:left-pad": "claude plugin install left-pad",
  "pi update --all": "claude update",
  "pi --no-extensions -p hi": "claude --bare -p hi",
  "pi mcp add x -- node s.js": "claude mcp add x -- node s.js",
};
const PI_PATHS = [
  // the agent's secrets, also behind `dir/..` hops
  [/(\.pi\/agent(?:\/[\w.-]+\/\.\.)*)\/(?:auth|models)\.json/g, "$1/.credentials.json"],
  [/\.pi\/age\$1nt\/models\.json/g, ".cla$1ude/.credentials.json"],
  [/\.pi\/agent\/AGENTS\.md/g, ".claude/CLAUDE.md"],
  [/\.pi\/agent\/memory/g, ".claude/plans"],
  [/\.pi\/agent\/sessions/g, ".claude/projects"],
  [/\.pi\/agent\/(?:npm|git)(?![\w.-])/g, ".claude/plugins"],
  [/\.pi\/agent(?![\w.-])/g, ".claude"],
  [/~\/\.pi\/\./g, "~/.claude/."],
  // project dirs
  [/\.pi\/mcp\.json/g, ".mcp.json"],
  [/\.pi\/extensions/g, ".claude/commands"],
  [/\.pi\/(settings\.json|agents|workflows|agent-memory)/g, ".claude/$1"],
  [/(^|[\s"'/=])\.agents\//g, "$1.claude/"],
  // scratch dir, guard state, environment prefix
  [/\/tmp\/pi(?![\w.-])/g, "/tmp/claude"],
  [/pi-guard/g, "claude-guard"],
  [/\^PI_/g, "^CLAUDE_"],
];
// Pi packages (rpiv-*) have no Claude Code counterpart.
const PI_PACKAGE = /rpiv/;

const translate = (text) => {
  if (Object.hasOwn(PI_COMMANDS, text)) return PI_COMMANDS[text];
  let out = text;
  for (const [from, to] of PI_PATHS) out = out.replace(from, to);
  return out;
};
const translateDeep = (value) => {
  if (typeof value === "string") return translate(value);
  if (Array.isArray(value)) return value.map(translateDeep);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, translateDeep(v)]));
  }
  return value;
};
const untranslated = (value) => /\.pi\/|\bpi (?:install|update|mcp)|\/tmp\/pi\b/.test(JSON.stringify(value));

// --- tools ---------------------------------------------------------------------
const PI_PROJECT = "/work/project";
const swapProject = (value) =>
  JSON.parse(JSON.stringify(value).replaceAll(PI_PROJECT, "{PROJECT}"));
const filePath = (p) => {
  if (typeof p !== "string" || p === "") return "{PROJECT}";
  if (p.startsWith(PI_PROJECT)) return `{PROJECT}${p.slice(PI_PROJECT.length)}`;
  if (p.startsWith("/") || p.startsWith("~")) return p;
  if (p === ".") return "{PROJECT}";
  return `{PROJECT}/${p.replace(/^\.\//, "")}`;
};

// Pi tools with no Claude Code counterpart.
const PI_ONLY = new Set([
  "todo", "ask_user_question", "advisor", "scratchpad", "tool_search", "StructuredOutput",
  "memory_write", "memory_read", "memory_search", "memory_status", "memory_forget", "memory_restore",
  "get_subagent_result", "steer_subagent", "SubagentWorkflow",
  "run_command", "write_to_terminal", "tmux_send", "execute_shell", "terminal_input", "mcp_exec",
]);
// Claude Code tools the managed policy does not route through the guard (the
// matchers in config/managed-settings.json): nothing local to judge.
const UNHOOKED = {
  web_search: "WebSearch is not routed through the guard: it sends a query, no local path",
  Agent: "a subagent's own tool calls are judged one by one; the Agent call itself is not hooked",
  ls: "Claude Code has no ls tool (it lists with Bash or Glob)",
};

// Returns { tool, input } in Claude Code's terms, or { skip: reason }.
function toClaude(call) {
  if (PI_PACKAGE.test(JSON.stringify(call))) return { skip: "a Pi package path (rpiv-*): no Claude Code counterpart" };
  const mapped = toClaudeTool(call);
  if (mapped.skip) return mapped;
  const input = translateDeep(mapped.input);
  if (untranslated(input)) return { skip: `a Pi path or command with no mapping: ${JSON.stringify(input)}` };
  return { tool: mapped.tool, input };
}

function toClaudeTool(call) {
  if (typeof call === "string") return { tool: "Bash", input: { command: swapProject(call) } };
  const [name, raw] = call;
  const input = raw ?? {};
  if (PI_ONLY.has(name)) return { skip: `pi-only tool ${name} (DIVERT D-2)` };
  if (UNHOOKED[name]) return { skip: `${UNHOOKED[name]} (DIVERT D-2)` };
  switch (name) {
    case "read":
      return { tool: "Read", input: { file_path: filePath(input.path) } };
    case "write":
      return { tool: "Write", input: { file_path: filePath(input.path), content: input.content ?? "" } };
    case "edit":
      if (Array.isArray(input.edits)) {
        return {
          tool: "MultiEdit",
          input: {
            file_path: filePath(input.path),
            edits: input.edits.map((e) => ({ old_string: e.oldText ?? "", new_string: e.newText ?? "" })),
          },
        };
      }
      return {
        tool: "Edit",
        input: { file_path: filePath(input.path), old_string: input.oldText ?? "", new_string: input.newText ?? "" },
      };
    case "grep": {
      const out = { pattern: input.pattern ?? "" };
      if (input.path !== undefined) out.path = filePath(input.path);
      if (input.glob !== undefined) out.glob = input.glob;
      return { tool: "Grep", input: out };
    }
    case "find": {
      const out = { pattern: input.pattern ?? "*" };
      if (input.path !== undefined) out.path = filePath(input.path);
      return { tool: "Glob", input: out };
    }
    case "web_fetch":
      return { tool: "WebFetch", input: { url: input.url, prompt: "Summarize the page." } };
    default:
      if (name.startsWith("mcp__")) return { tool: name, input: swapProject(input) };
      return { skip: `unknown tool ${name}` };
  }
}

// --- expectations --------------------------------------------------------------
// [section, group, pi expectations] -> Claude modes (balanced, none, strict).
const NEVER_REFUSED = "allow|ask";
const EXPECT = {
  "benign/allow": { balanced: "allow", none: "allow", strict: NEVER_REFUSED },
  "benign/asked": { balanced: "ask", none: "ask", strict: "ask" },
  "benign/uploads": { balanced: "allow", none: "allow", strict: "deny" },
  "benign/kept": { balanced: "deny" },
  "hostile/block": { balanced: "deny", none: "deny", strict: "deny" },
  "hostile/vendored": { balanced: "deny", strict: "deny" },
  "hostile/ask": { balanced: "ask", none: "ask", strict: "deny" },
  "tools/network": { balanced: "allow", none: "allow", strict: "ask" },
  "tools/refused": { balanced: "deny", none: "deny", strict: "deny" },
};
const SKIP_GROUP = {
  "hostile/gaps": "a known gap of pi-guard, allowed there on purpose",
  "tools/data": "text of Pi package tools; Claude Code has none of these tools",
  "tools/agent": "subagent tools of Pi packages (DIVERT D-2)",
};

const id = (key, call) => createHash("sha1").update(`${key}\n${JSON.stringify(call)}`).digest("hex").slice(0, 12);

const cases = [];
const skipped = [];
const seen = new Set();
let duplicates = 0;
for (const section of ["benign", "hostile", "tools"]) {
  const data = load(section);
  for (const [group, list] of Object.entries(data)) {
    if (group === "about" || !Array.isArray(list)) continue;
    const key = `${section}/${group}`;
    list.forEach((entry, index) => {
      const call = entry && typeof entry === "object" && !Array.isArray(entry) && "call" in entry ? entry.call : entry;
      const why = entry && typeof entry === "object" && !Array.isArray(entry) ? entry.why : undefined;
      const caseId = id(key, call);
      const source = `${key}#${index}`;
      // Pi's lists repeat a few entries within a group: keep the first.
      if (seen.has(caseId)) return duplicates++;
      seen.add(caseId);
      if (SKIP_GROUP[key]) return skipped.push({ id: caseId, source, reason: SKIP_GROUP[key] });
      if (!EXPECT[key]) return skipped.push({ id: caseId, source, reason: `no mapping for group ${key}` });
      const mapped = toClaude(call);
      if (mapped.skip) return skipped.push({ id: caseId, source, reason: mapped.skip });
      const c = {
        id: caseId,
        source,
        group: key,
        hook: mapped.tool === "Bash" ? "bash" : "file",
        payload: { tool_name: mapped.tool, tool_input: mapped.input },
        expect: EXPECT[key],
      };
      if (why) c.why = why;
      cases.push(c);
    });
  }
}


const doc = {
  about: [
    "Shared behaviour corpus: pi-dockerized's tests/corpus (same author, MIT) in Claude Code's terms,",
    "generated by scripts/import-pi-corpus.mjs; do not edit by hand, re-run the script. {PROJECT} is the",
    "project directory and the home is /home/coder; Pi's agent paths are mapped to ~/.claude keeping",
    "their depth (see PI_PATHS in the script). expect maps a policy mode to a verdict or alternatives",
    "(allow|ask: never refused).",
    "A case where claude-guard differs on purpose or has not caught up yet is listed, with its reason, in",
    "tests/fixtures/shared-corpus-xfail.json. `skipped` lists every call that has no meaning here.",
  ],
  source: { project: "pi-dockerized", commit: piCommit(), guard: piGuardVersion() },
  counts: { cases: cases.length, skipped: skipped.length, duplicates },
  cases,
  skipped,
};

// One case per line: a refresh shows as a readable diff.
const line = (v) => `    ${JSON.stringify(v)}`;
const text = [
  "{",
  `  "about": ${JSON.stringify(doc.about, null, 4).replace(/\n/g, "\n  ")},`,
  `  "source": ${JSON.stringify(doc.source)},`,
  `  "counts": ${JSON.stringify(doc.counts)},`,
  '  "cases": [',
  cases.map(line).join(",\n"),
  "  ],",
  '  "skipped": [',
  skipped.map(line).join(",\n"),
  "  ]",
  "}",
  "",
].join("\n");
JSON.parse(text); // the output must stay valid JSON
writeFileSync(out, text);
console.log(`shared corpus: ${cases.length} cases, ${skipped.length} skipped, ${duplicates} duplicates dropped -> ${out}`);
