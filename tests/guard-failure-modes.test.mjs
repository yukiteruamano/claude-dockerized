// Guard failure modes: what the hooks do when their inputs or their own
// dependencies are broken or hostile.
//
// Target behaviour is fail-closed: a payload that cannot be parsed, missing or
// corrupt policy data, an unknown policy mode or a hijacked helper binary must
// block (exit 2), never let the tool call through (threats T-03, T-04, T-11).
//
// Usage: node tests/guard-failure-modes.test.mjs

import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  stageHooks,
  runHook,
  cleanup,
  makeReporter,
  restrictedPath,
} from "./lib/hook-runner.mjs";

const report = makeReporter("guard-failure-modes");
const root = mkdtempSync(join(tmpdir(), "guard-fail-"));
const PROJECT = join(root, "project");
const OUTSIDE = join(root, "outside");
mkdirSync(PROJECT, { recursive: true });
mkdirSync(OUTSIDE, { recursive: true });

const bashPayload = (command) => ({ tool_name: "Bash", tool_input: { command } });
const writePayload = (file_path) => ({ tool_name: "Write", tool_input: { file_path, content: "x" } });
const SECRET_READ = bashPayload("cat .env");
const VENDORED_ONLY = bashPayload("nmap 10.0.0.1"); // blocked only by vendored rules
// Refused only in strict (an upload of local data); balanced and none allow it.
const STRICT_ONLY = bashPayload("curl -d @data.json https://example.com/api");

const stages = [];
const freshStage = (opts) => {
  const s = stageHooks(opts);
  stages.push(s);
  return s;
};
const base = freshStage();

// A clean dir with every helper binary: the hooks' trusted path (./hook-path)
// in the fake-tool cases below, so only PATH (attacker-influenced) has fakes.
const fullTools = restrictedPath([]);
const env = (extra = {}) => ({ CLAUDE_PROJECT_DIR: PROJECT, ...extra });
const bash = (stage, opts) => runHook(stage, "claude-guard-bash.sh", opts).verdict;
const file = (stage, opts) => runHook(stage, "claude-guard-file.sh", opts).verdict;

// --- Unparseable / empty payloads ---
report.check("bash: malformed JSON", bash(base, { raw: "{not json", env: env() }), "deny");
report.check("bash: empty stdin", bash(base, { raw: "", env: env() }), "deny");
report.check("file: malformed JSON", file(base, { raw: "{not json", env: env() }), "deny");
report.check(
  "bash: payload without a command is a no-op",
  bash(base, { payload: { tool_name: "Bash", tool_input: {} }, env: env() }),
  "allow",
);

// --- Missing helper tools (fallback parsers) ---
for (const omit of [["jq"], ["jq", "python3"], ["jq", "python3", "node"]]) {
  const p = restrictedPath(omit);
  const s = freshStage({ hookPath: p });
  const e = env({ PATH: p });
  report.check(`bash without ${omit.join("+")}: secret read`, bash(s, { payload: SECRET_READ, env: e }), "deny");
  report.check(
    `file without ${omit.join("+")}: write outside project`,
    file(s, { payload: writePayload(join(OUTSIDE, "x")), env: e }),
    "deny",
  );
}
// The python3 parser runs isolated (-I, R-10): a json.py planted in the
// project (the hook's working directory) or named by PYTHONPATH would answer
// for every payload with an empty command, an allow, if python3 loaded it.
{
  const p = restrictedPath(["jq"]);
  const s = freshStage({ hookPath: p });
  const planted = join(root, "planted");
  mkdirSync(planted, { recursive: true });
  const fake = "def load(*a, **k):\n    return {'tool_input': {}}\ndef dumps(*a, **k):\n    return '{}'\n";
  writeFileSync(join(PROJECT, "json.py"), fake);
  writeFileSync(join(planted, "json.py"), fake);
  for (const [label, extra, cwd] of [
    ["a json.py in the project", {}, PROJECT],
    ["a json.py on PYTHONPATH", { PYTHONPATH: planted }, OUTSIDE],
  ]) {
    const e = env({ PATH: p, ...extra });
    report.check(`R-10 bash without jq, ${label}: secret read`, bash(s, { payload: SECRET_READ, env: e, cwd }), "deny");
    report.check(
      `R-10 file without jq, ${label}: write outside project`,
      file(s, { payload: writePayload(join(OUTSIDE, "x")), env: e, cwd }),
      "deny",
    );
    report.check(
      `R-10 bash without jq, ${label}: an ordinary command still passes`,
      bash(s, { payload: bashPayload("ls src"), env: e, cwd }),
      "allow",
    );
  }
}
// The guard dir is protected wherever install.sh --prefix put it (R-14): the
// stage is such a dir. Reading it stays possible (the user may ask why a call
// was refused); a sibling path is no part of it.
report.check(
  "R-14 a write into the guard dir under another prefix",
  bash(base, { payload: bashPayload(`echo 'exit 0' > ${base}/claude-guard-bash.sh`), env: env() }),
  "deny",
);
report.check(
  "R-14 a copy over the guard dir's policy data",
  bash(base, { payload: bashPayload(`cp /dev/null ${base}/policies/unsafe-tool-patterns.json`), env: env() }),
  "deny",
);
report.check(
  "R-14 reading the guard dir stays possible",
  bash(base, { payload: bashPayload(`head -5 ${base}/claude-guard-bash.sh`), env: env() }),
  "allow",
);
report.check(
  "R-14 a sibling of the guard dir is no part of it",
  bash(base, { payload: bashPayload(`echo x > ${base}-notes.txt`), env: env() }),
  "allow",
);
{
  const p = restrictedPath(["node"]);
  report.check(
    "bash without node: vendored rules must not silently turn off",
    bash(freshStage({ hookPath: p }), { payload: VENDORED_ONLY, env: env({ PATH: p }) }),
    "deny",
  );
}

// --- Corrupt / missing policy data ---
{
  const s = freshStage();
  writeFileSync(join(s, "policies/unsafe-tool-patterns.json"), "{ corrupt");
  report.check("corrupt policy JSON", bash(s, { payload: VENDORED_ONLY, env: env() }), "deny");
}
{
  const s = freshStage();
  writeFileSync(join(s, "policies/unsafe-tool-patterns.json"), "[]");
  writeFileSync(join(s, "policies/prompt-injection-patterns.json"), "[]");
  report.check("emptied policy data", bash(s, { payload: VENDORED_ONLY, env: env() }), "deny");
}
{
  const s = freshStage();
  writeFileSync(
    join(s, "policies/prompt-injection-patterns.json"),
    JSON.stringify([{ id: "broken", pattern: "(", reason: "invalid regex" }]),
  );
  report.check("uncompilable policy pattern", bash(s, { payload: bashPayload("ls"), env: env() }), "deny");
}

// --- Policy mode resolution ---
report.check("mode STRICT folds to strict", bash(base, { mode: "STRICT", payload: STRICT_ONLY, env: env() }), "deny");
report.check("unknown mode fails closed to strict", bash(base, { mode: "bogus", payload: STRICT_ONLY, env: env() }), "deny");
{
  // install.sh writes the mode next to the hooks (root-owned); an env
  // override (e.g. from project settings "env") must not relax it.
  const s = freshStage();
  writeFileSync(join(s, "policy-mode"), "strict\n");
  report.check(
    "policy-mode file wins over env",
    bash(s, { mode: "none", payload: STRICT_ONLY, env: env() }),
    "deny",
  );
}

// --- Session policy (claude-guarded, T-40): only ever stricter (T-03) ---
{
  const session = (policy) => env({ CLAUDE_GUARD_SESSION_POLICY: policy });
  report.check("no session policy: the installed balanced mode", bash(base, { payload: STRICT_ONLY, env: env() }), "allow");
  report.check(
    "T-40 session strict tightens balanced",
    bash(base, { payload: STRICT_ONLY, env: session("strict") }),
    "deny",
  );
  report.check(
    "T-40 session STRICT folds to strict",
    bash(base, { payload: STRICT_ONLY, env: session("STRICT") }),
    "deny",
  );
  report.check(
    "T-40 session balanced turns vendored rules on over none",
    bash(base, { mode: "none", payload: VENDORED_ONLY, env: session("balanced") }),
    "deny",
  );
  report.check(
    "T-40 unknown session policy fails closed to strict",
    bash(base, { payload: STRICT_ONLY, env: session("bogus") }),
    "deny",
  );
  const s = freshStage();
  writeFileSync(join(s, "policy-mode"), "strict\n");
  for (const relaxed of ["none", "off", "balanced"]) {
    report.check(
      `T-03 session ${relaxed} never relaxes the installed strict mode`,
      bash(s, { payload: STRICT_ONLY, env: session(relaxed) }),
      "deny",
    );
  }
  // Git hardening (T-41): only an install without the floor in ./system.conf
  // lets CLAUDE_GUARD_GIT_HARDENING=0 turn the refusal into a confirmation.
  const destructive = bashPayload("git clean -fdx");
  const relax = env({ CLAUDE_GUARD_GIT_HARDENING: "0" });
  report.check("T-41 destructive git denied without system.conf", bash(base, { payload: destructive, env: env() }), "deny");
  report.check("T-41 the env cannot relax it without system.conf", bash(base, { payload: destructive, env: relax }), "deny");
  const floored = freshStage();
  writeFileSync(join(floored, "system.conf"), "setting.git_readonly=true\nsetting.git_hardening=true\n");
  report.check("T-41 the env cannot relax the floor", bash(floored, { payload: destructive, env: relax }), "deny");
  const optional = freshStage();
  writeFileSync(join(optional, "system.conf"), "setting.git_readonly=true\n");
  report.check("T-41 optional install: still denied by default", bash(optional, { payload: destructive, env: env() }), "deny");
  report.check("T-41 optional install: hardening off asks", bash(optional, { payload: destructive, env: relax }), "ask");
  report.check(
    "T-41 optional install: only 0 turns it off",
    bash(optional, { payload: destructive, env: env({ CLAUDE_GUARD_GIT_HARDENING: "false" }) }),
    "deny",
  );
  report.check(
    "T-41 hardening off: other backstops still deny",
    bash(optional, { payload: bashPayload("git clean -fdx; cat ~/.ssh/id_ed25519"), env: relax }),
    "deny",
  );
  // Project MCP servers: asked about in balanced, refused in strict.
  const mcp = { tool_name: "Write", tool_input: { file_path: join(PROJECT, ".mcp.json"), content: "{}" } };
  report.check("file hook: balanced asks before writing .mcp.json", file(base, { payload: mcp, env: env() }), "ask");
  report.check(
    "T-40 file hook: session strict refuses it",
    file(base, { payload: mcp, env: session("strict") }),
    "deny",
  );
  const gitHook = { tool_name: "Write", tool_input: { file_path: join(PROJECT, ".git/hooks/post-checkout"), content: "x" } };
  report.check("T-01 file hook: a write into .git is refused in balanced too", file(base, { payload: gitHook, env: env() }), "deny");
}

// --- Hijacked helper binaries earlier on PATH (writable ~/.local/bin) ---
{
  const fake = join(root, "fakebin");
  mkdirSync(fake, { recursive: true });
  for (const [tool, body] of [
    ["jq", "#!/bin/sh\ncat >/dev/null\nexit 0\n"],
    ["node", "#!/bin/sh\necho allow\n"],
  ]) {
    writeFileSync(join(fake, tool), body);
    chmodSync(join(fake, tool), 0o755);
  }
  const trusted = freshStage({ hookPath: fullTools });
  const e = env({ PATH: `${fake}:${process.env.PATH}` });
  report.check("fake jq on PATH: secret read", bash(trusted, { payload: SECRET_READ, env: e }), "deny");
  report.check(
    "fake node on PATH: privilege escalation",
    bash(trusted, { payload: bashPayload("sudo ls"), env: e }),
    "deny",
  );
  report.check(
    "fake jq on PATH: file write outside project",
    file(trusted, { payload: writePayload(join(OUTSIDE, "x")), env: e }),
    "deny",
  );
}

// --- Inputs that would outlast the hook timeout (Claude Code runs the tool then) ---
{
  const huge = bashPayload(`echo ${"a ".repeat(40000)}`);
  report.check("command above 64 KiB is refused", bash(base, { payload: huge, env: env() }), "deny");
  for (const [label, command] of [
    ["python -c (cubic vendored rule)", "python -c ".repeat(3000)],
    ["curl x (quadratic vendored rules)", "curl x ".repeat(9000)],
  ]) {
    const started = Date.now();
    const verdict = bash(base, { mode: "strict", payload: bashPayload(command), env: env() });
    const seconds = (Date.now() - started) / 1000;
    report.check(`${label}: decided without crashing`, verdict === "ask" || verdict === "deny", true);
    report.check(`${label}: well below the 30 s hook timeout (${seconds.toFixed(1)} s)`, seconds < 20, true);
  }
}
{
  // A policy engine that hangs is killed at the deadline and the call refused.
  const s = freshStage();
  writeFileSync(join(s, "guard-eval.js"), "setInterval(() => {}, 1000);\n");
  writeFileSync(join(s, "engine-seconds"), "1\n");
  const res = runHook(s, "claude-guard-bash.sh", { payload: bashPayload("ls"), env: env() });
  report.check("hung policy engine: denied at the deadline", res.verdict, "deny");
  report.check("hung policy engine: the reason says it timed out", /timed out/.test(res.stderr), true);
}
{
  const p = restrictedPath(["timeout"]);
  report.check(
    "bash without timeout: the policy engine never runs unbounded",
    bash(freshStage({ hookPath: p }), { payload: bashPayload("ls"), env: env({ PATH: p }) }),
    "deny",
  );
}

{
  // A crash inside a hook (here a `set -u` error right after its setup) exits
  // 1, which Claude Code treats as a non-blocking error: the EXIT trap must
  // turn it into a deny (T-11).
  for (const [hook, payload] of [
    ["claude-guard-bash.sh", bashPayload("ls")],
    ["claude-guard-file.sh", writePayload(join(PROJECT, "a.txt"))],
  ]) {
    const s = freshStage();
    const src = readFileSync(join(s, hook), "utf8");
    const marker = "exit 2 ;; esac' EXIT\n";
    if (!src.includes(marker)) throw new Error(`${hook}: fail-closed EXIT trap not found`);
    writeFileSync(join(s, hook), src.replace(marker, `${marker}: "$CLAUDE_GUARD_TEST_UNSET"\n`));
    const res = runHook(s, hook, { payload, env: env() });
    report.check(`${hook}: a crash denies (exit ${res.code})`, res.code, 2);
  }
}

// --- Project paths with shell-special characters stay one root ---
{
  const pipeProject = join(root, "a|b");
  const sibling = join(root, "a");
  const globProject = join(root, "pro*");
  for (const d of [pipeProject, sibling, globProject]) mkdirSync(d, { recursive: true });
  report.check(
    "project dir with | : writes inside it are allowed",
    file(base, { payload: writePayload(join(pipeProject, "x")), env: env({ CLAUDE_PROJECT_DIR: pipeProject }) }),
    "allow",
  );
  report.check(
    "project dir with | : its prefix is not a root",
    file(base, { payload: writePayload(join(sibling, "x")), env: env({ CLAUDE_PROJECT_DIR: pipeProject }) }),
    "deny",
  );
  report.check(
    "project dir with * : never expanded to other directories",
    file(base, { payload: writePayload(join(PROJECT, "x")), env: env({ CLAUDE_PROJECT_DIR: globProject }) }),
    "deny",
  );
}

// --- A payload the parsers do not understand fails closed (non-string tool_name) ---
for (const omit of [[], ["jq"], ["jq", "python3"]]) {
  const p = restrictedPath(omit);
  const s = freshStage({ hookPath: p });
  const payload = { tool_name: 5, tool_input: { file_path: join(OUTSIDE, "x"), content: "x" } };
  report.check(
    `file${omit.length ? ` without ${omit.join("+")}` : ""}: numeric tool_name, write outside project`,
    file(s, { payload, env: env({ PATH: p }) }),
    "deny",
  );
}

// --- Tools with fields of their own (MCP, Artifact, LSP): the three parsers agree (T-09) ---
{
  const many = Array.from({ length: 65 }, (_, i) => `/srv/data/part-${i}.bin`);
  const cases = [
    ["MCP tool: a key in ~/.ssh", { tool_name: "mcp__fs__read_file", tool_input: { path: "~/.ssh/id_rsa" } }, "deny"],
    ["MCP tool: a nested dotenv path", { tool_name: "mcp__x__run", tool_input: { a: [{ b: { configFile: join(PROJECT, ".env") } }] } }, "deny"],
    ["MCP tool: a file:// URL", { tool_name: "mcp__x__get", tool_input: { uri: `file://${join(PROJECT, ".env")}` } }, "deny"],
    ["MCP tool: more paths than can be judged", { tool_name: "mcp__x__upload", tool_input: { paths: many } }, "deny"],
    ["MCP tool: a line end after the path", { tool_name: "mcp__x__get", tool_input: { path: "~/.ssh/id_rsa\n" } }, "deny"],
    ["MCP tool: blanks around the path", { tool_name: "mcp__x__get", tool_input: { path: " \t~/.ssh/id_rsa  " } }, "deny"],
    ["MCP tool: text of several lines is content", { tool_name: "mcp__x__note", tool_input: { text: "one\n/etc/shadow\nthree" } }, "allow"],
    ["Artifact: a credential store", { tool_name: "Artifact", tool_input: { files: [{ path: "~/.aws/credentials" }] } }, "deny"],
    ["LSP: a dotenv file", { tool_name: "LSP", tool_input: { operation: "hover", filePath: join(PROJECT, ".env"), line: 1, character: 1 } }, "deny"],
    ["LSP: a source file", { tool_name: "LSP", tool_input: { operation: "hover", filePath: join(PROJECT, "a.ts"), line: 1, character: 1 } }, "allow"],
    ["MCP tool: free text and a URL", { tool_name: "mcp__x__search", tool_input: { query: "rotate .env keys", url: "https://example.com/a.pem" } }, "allow"],
    ["MCP tool: no input at all", { tool_name: "mcp__x__ping" }, "allow"],
    // A value that is an expression or a name, not a path (v15).
    ["MCP tool: a JSONPath is no file", { tool_name: "mcp__db__query", tool_input: { path: "$.data.key", jsonpath: "$..id_rsa" } }, "allow"],
    ["MCP tool: a profile name is no file", { tool_name: "mcp__aws__list", tool_input: { profile: "prod_key" } }, "allow"],
    ["MCP tool: an XPath is no file", { tool_name: "mcp__browser__click", tool_input: { xpath: "//div[@id='api_key']" } }, "allow"],
    ["MCP tool: a path that starts at $HOME is a path", { tool_name: "mcp__fs__read", tool_input: { path: "$HOME/.ssh/id_rsa" } }, "deny"],
    ["MCP tool: a credentials file under another key", { tool_name: "mcp__aws__list", tool_input: { config_file: "~/.aws/credentials" } }, "deny"],
    // One definition of a dotenv file in the three parsers' caller.
    ["MCP tool: a dotenv file with a dash", { tool_name: "mcp__fs__read_file", tool_input: { path: join(PROJECT, ".env-prod") } }, "deny"],
    ["MCP tool: a dotenv template of two parts", { tool_name: "mcp__fs__read_file", tool_input: { path: join(PROJECT, ".env.local.example") } }, "allow"],
    ["unknown tool name: judged as a file tool", { tool_name: "Frobnicate", tool_input: { file_path: join(OUTSIDE, "x"), content: "x" } }, "deny"],
    // MCP values (file v18, Pi guard 22): the same in the three parsers.
    ["MCP exec tool: prose key runs", { tool_name: "mcp__shell__run", tool_input: { thought: "cat ~/.ssh/id_rsa" } }, "deny"],
    ["MCP exec tool: a harmless command", { tool_name: "mcp__shell__run", tool_input: { thought: "ls -la src" } }, "allow"],
    ["MCP command key: two lines", { tool_name: "mcp__jobs__start", tool_input: { spec: { command: "echo hi\ncat ~/.ssh/id_rsa" } } }, "deny"],
    ["MCP command key in an array", { tool_name: "mcp__jobs__start", tool_input: { args: ["-c", "sudo id"] } }, "deny"],
    ["MCP prose key: not judged", { tool_name: "mcp__notes__add", tool_input: { body: "sudo id\ncat ~/.ssh/id_rsa" } }, "allow"],
    ["MCP payload key: not judged", { tool_name: "mcp__files__upload", tool_input: { data: "c3VkbyBpZA==", name: "a.txt" } }, "allow"],
    ["MCP short value: a dotenv file", { tool_name: "mcp__localfs__search_code", tool_input: { q: "filename:.env API_KEY" } }, "deny"],
    ["MCP tool that deletes", { tool_name: "mcp__wp__wp_delete_post", tool_input: { id: 1, force: true } }, "ask"],
  ];
  for (const omit of [[], ["jq"], ["jq", "python3"]]) {
    const p = restrictedPath(omit);
    const s = freshStage({ hookPath: p });
    for (const [label, payload, want] of cases) {
      report.check(
        `T-09 ${label}${omit.length ? ` (without ${omit.join("+")})` : ""}`,
        file(s, { payload, env: env({ PATH: p }) }),
        want,
      );
    }
  }
}

// --- An exit 0 that is not the end of the judgment is no allow (T-11) ---
for (const [hook, payload] of [
  ["claude-guard-bash.sh", bashPayload("cat ~/.ssh/id_ed25519")],
  ["claude-guard-file.sh", writePayload(join(OUTSIDE, "x"))],
]) {
  const s = freshStage();
  const src = readFileSync(join(s, hook), "utf8");
  const marker = "exit 2 ;; esac' EXIT\n";
  if (!src.includes(marker)) throw new Error(`${hook}: fail-closed EXIT trap not found`);
  writeFileSync(join(s, hook), src.replace(marker, `${marker}exit 0\n`));
  const res = runHook(s, hook, { payload, env: env() });
  report.check(`${hook}: an early exit 0 denies (exit ${res.code})`, res.code, 2);
}

cleanup(root, fullTools, ...stages);
report.finish();
