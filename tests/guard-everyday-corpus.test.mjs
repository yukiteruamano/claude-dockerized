// Everyday and hostile tool calls (tests/fixtures/everyday-corpus.json, from
// pi-dockerized's guard-15 corpus): ordinary development must pass untouched
// (a refusal is a false positive, T-26), the refused ones stay refused, and
// destructive actions are asked about in balanced/none and refused in strict
// (T-41).
//
// Usage: node tests/guard-everyday-corpus.test.mjs

import { mkdtempSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stageHooks, runHook, cleanup, makeReporter, repo } from "./lib/hook-runner.mjs";

const report = makeReporter("guard-everyday-corpus");
const data = JSON.parse(readFileSync(join(repo, "tests/fixtures/everyday-corpus.json"), "utf8"));
const root = mkdtempSync(join(tmpdir(), "guard-everyday-"));
const PROJECT = join(root, "project");
mkdirSync(join(PROJECT, ".git/hooks"), { recursive: true });
const stage = stageHooks();
const fill = (value) => JSON.parse(JSON.stringify(value).replaceAll("{PROJECT}", PROJECT));
const script = { bash: "claude-guard-bash.sh", file: "claude-guard-file.sh" };

report.check("the corpus is not empty", data.cases.length > 300, true);
for (const c of data.cases) {
  const payload = fill(c.payload);
  const label = payload.tool_input.command ?? JSON.stringify(payload.tool_input);
  for (const [mode, want] of Object.entries(c.expect)) {
    const got = runHook(stage, script[c.hook], {
      mode,
      payload,
      env: { CLAUDE_PROJECT_DIR: PROJECT },
      cwd: PROJECT,
    }).verdict;
    report.check(`${c.group === "ask" ? "T-41" : "T-26"} [${mode}] ${c.group}: ${label}`, got, want);
  }
}
cleanup(stage, root);
report.finish();
