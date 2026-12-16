// Guard wiring: the rendered managed policy (installed as
// /etc/claude-code/managed-settings.json, the highest-precedence scope, T-03)
// routes every tool that reads or writes files through the file hook, and
// Bash through the bash hook. A tool missing from the matcher bypasses the
// guard entirely (T-09); the per-field payload cases (notebook_path, glob,
// ...) live in the bypass corpus.
//
// Usage: node tests/guard-tool-coverage.test.mjs

import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { repo, makeReporter } from "./lib/hook-runner.mjs";

const report = makeReporter("guard-tool-coverage");
const HOOK_DIR = "/opt/claude-guard";

const render = (...args) =>
  spawnSync(
    "node",
    [
      join(repo, "lib/render-managed-settings.js"),
      join(repo, "config/managed-settings.json"),
      ...args,
    ],
    {
      encoding: "utf8",
    },
  );

const res = render(HOOK_DIR, "balanced", "keep");
report.check("template renders", res.status, 0);
const settings = JSON.parse(res.stdout);
const entries = settings.hooks?.PreToolUse ?? [];
const hookFor = (tool) =>
  entries
    .filter((e) => new RegExp(`^(?:${e.matcher})$`).test(tool))
    .flatMap((e) => e.hooks.map((h) => h.command));

report.check(
  "Bash -> bash guard",
  hookFor("Bash").includes(`${HOOK_DIR}/claude-guard-bash.sh`),
  true,
);
for (const tool of [
  "Read",
  "Edit",
  "Write",
  "Glob",
  "Grep",
  "MultiEdit",
  "NotebookEdit",
]) {
  report.check(
    `${tool} -> file guard`,
    hookFor(tool).includes(`${HOOK_DIR}/claude-guard-file.sh`),
    true,
  );
}
report.check(
  "hooks are wired by absolute path",
  entries.every((e) => e.hooks.every((h) => h.command.startsWith("/"))),
  true,
);
report.check("only managed hooks run", settings.allowManagedHooksOnly, true);
report.check(
  "managed policy pins the policy mode",
  settings.env?.CLAUDE_GUARD_POLICY,
  "balanced",
);
report.check(
  "managed policy pins the preload variable empty",
  settings.env?.LD_PRELOAD,
  "",
);
// Startup variables (T-03): a project's settings `env` must not point the
// shells and node processes Claude Code spawns at an attacker's script.
for (const key of ["BASH_ENV", "ENV", "NODE_OPTIONS", "NODE_PATH"]) {
  report.check(`managed policy pins ${key} empty`, settings.env?.[key], "");
}
report.check(
  "managed policy disables bypass mode",
  settings.permissions?.disableBypassPermissionsMode,
  "disable",
);
report.check(
  "managed policy never sets disableAllHooks",
  "disableAllHooks" in settings,
  false,
);
report.check(
  "native auto-updates stay on by default",
  "DISABLE_AUTOUPDATER" in settings.env,
  false,
);
report.check(
  "the native sandbox is left to the user",
  "sandbox" in settings,
  false,
);
// settings.json (user and project scope) stays writable unless strict.
for (const rule of [
  "Edit(~/.claude/settings.json)",
  "Edit(./.claude/settings.json)",
]) {
  report.check(
    `balanced drops ${rule}`,
    settings.permissions?.deny?.includes(rule),
    false,
  );
}
report.check(
  "settings.local.json stays denied in balanced",
  settings.permissions?.deny?.includes("Edit(./.claude/settings.local.json)"),
  true,
);

const strict = JSON.parse(render(HOOK_DIR, "strict", "off", "user").stdout);
report.check("strict pins the mode", strict.env?.CLAUDE_GUARD_POLICY, "strict");
report.check(
  "strict keeps only managed permission rules",
  strict.allowManagedPermissionRulesOnly,
  true,
);
report.check(
  "strict denies user settings writes",
  strict.permissions?.deny?.includes("Edit(~/.claude/settings.json)"),
  true,
);
report.check(
  "strict denies project settings writes",
  strict.permissions?.deny?.includes("Edit(./.claude/settings.json)"),
  true,
);
report.check("off disables auto-updates", strict.env?.DISABLE_AUTOUPDATER, "1");
report.check(
  "user hooks drop allowManagedHooksOnly",
  "allowManagedHooksOnly" in strict,
  false,
);

for (const bad of [
  ["relative/dir", "balanced", "keep"],
  [HOOK_DIR, "lax", "keep"],
  [HOOK_DIR, "balanced", "never"],
  [HOOK_DIR, "balanced", "keep", "all"],
]) {
  report.check(`renderer refuses ${bad.join(" ")}`, render(...bad).status, 1);
}

report.finish();
