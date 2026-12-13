// render-managed-settings.js - managed policy for a host or toolbox install of
// the guard (guard/install-guard.sh). Rendered from the same template as the
// container (config/managed-settings.json) so the two never drift apart.
//
// Usage: node render-managed-settings.js TEMPLATE HOOK_DIR MODE AUTOUPDATE [HOOKS]
//   HOOK_DIR    absolute dir holding claude-guard-*.sh (root-owned)
//   MODE        strict | balanced | none
//   AUTOUPDATE  "keep" (native auto-updates stay on) | "off"
//   HOOKS       "managed" (default: only these hooks run) | "user" (user,
//               project and plugin hooks run too)
// Prints the JSON on stdout; exits 1 on bad arguments or template.
// Only Node.js builtins are imported.

const fs = require("node:fs");

const [template, hookDir, mode, autoupdate, hooks = "managed"] = process.argv.slice(2);
const die = (msg) => {
  console.error(`render-managed-settings: ${msg}`);
  process.exit(1);
};

if (!template || !hookDir || !mode || !autoupdate) die("usage: TEMPLATE HOOK_DIR MODE AUTOUPDATE");
if (!hookDir.startsWith("/") || /["\\\s]/.test(hookDir)) die("HOOK_DIR must be an absolute path without spaces or quotes");
if (!["strict", "balanced", "none"].includes(mode)) die(`unknown policy mode: ${mode}`);
if (!["keep", "off"].includes(autoupdate)) die(`AUTOUPDATE must be keep or off: ${autoupdate}`);
if (!["managed", "user"].includes(hooks)) die(`HOOKS must be managed or user: ${hooks}`);

let s;
try {
  s = JSON.parse(fs.readFileSync(template, "utf8"));
} catch {
  die(`cannot read template ${template}`);
}

// The guard hooks: same matchers and timeouts, pointed at the installed copy.
const hookPaths = {
  "claude-guard-bash.sh": `${hookDir}/claude-guard-bash.sh`,
  "claude-guard-file.sh": `${hookDir}/claude-guard-file.sh`,
};
let wired = 0;
for (const entry of s.hooks?.PreToolUse ?? []) {
  for (const hook of entry.hooks ?? []) {
    const name = String(hook.command ?? "").split("/").pop();
    if (hookPaths[name]) {
      hook.command = hookPaths[name];
      wired++;
    }
  }
}
if (wired !== 2) die("template does not wire both guard hooks");

// The policy mode is also pinned in HOOK_DIR/policy-mode; the env copy is the
// hooks' fallback and must match it.
s.env = { ...(s.env ?? {}), CLAUDE_DOCKERIZED_POLICY: mode };
// A native install updates itself (the container pins its version instead).
if (autoupdate === "keep") delete s.env.DISABLE_AUTOUPDATER;
// The container is not the boundary here: the native sandbox stays the user's
// choice (sandbox.enabled in their settings) instead of being forced off.
delete s.sandbox;
// Session retention is a preference of the wrapper, not a security control.
delete s.cleanupPeriodDays;
if (mode === "strict") s.allowManagedPermissionRulesOnly = true;
// allowManagedHooksOnly also turns off plugin hooks (output styles, hookify,
// ...). Opting out lets a hook written into a project's .claude/settings.json
// run in the next session without passing the guard (T-03); the guard hooks
// themselves keep running either way.
if (hooks === "user") delete s.allowManagedHooksOnly;

// Host secrets a container never sees (T-38). The guard hooks deny them too;
// these rules are the second layer for tools the hooks do not route.
const hostDeny = [
  "Read(~/.local/share/keyrings/**)",
  "Read(~/.password-store/**)",
  "Read(~/.mozilla/**)",
  "Read(~/.config/google-chrome/**)",
  "Read(~/.config/chromium/**)",
  "Read(~/.config/BraveSoftware/**)",
  "Read(~/.aws/**)",
  "Read(~/.kube/**)",
  "Read(~/.docker/config.json)",
  "Read(~/.config/gh/hosts.yml)",
  "Read(~/.config/gcloud/**)",
  "Read(~/.netrc)",
  "Read(~/.git-credentials)",
  "Read(~/.npmrc)",
  "Read(~/.pypirc)",
  "Edit(//etc/claude-code/**)",
  "Edit(~/.bashrc)",
  "Edit(~/.bash_profile)",
  "Edit(~/.profile)",
  "Edit(~/.zshrc)",
  "Edit(~/.config/autostart/**)",
  "Edit(~/.config/systemd/**)",
  "Edit(~/.ssh/**)",
  "Edit(~/.local/share/claude/**)",
  "Bash(flatpak-spawn *)",
  "Bash(host-spawn *)",
  "Bash(distrobox-host-exec *)",
  "Bash(pkexec *)",
  "Bash(systemd-run *)",
  "Bash(secret-tool *)",
];
s.permissions = s.permissions ?? {};
const deny = s.permissions.deny ?? [];
for (const rule of hostDeny) if (!deny.includes(rule)) deny.push(rule);
s.permissions.deny = deny;

process.stdout.write(`${JSON.stringify(s, null, 2)}\n`);
