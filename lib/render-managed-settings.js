// render-managed-settings.js - render the managed policy installed by
// install.sh as /etc/claude-code/managed-settings.json from the template
// config/managed-settings.json.
//
// Usage: node render-managed-settings.js TEMPLATE HOOK_DIR MODE AUTOUPDATE [HOOKS [DBUS]]
//   HOOK_DIR    absolute dir holding claude-guard-*.sh (root-owned)
//   MODE        strict | balanced | none
//   AUTOUPDATE  "keep" (native auto-updates stay on) | "off"
//   HOOKS       "managed" (default: only the guard hooks run) | "user" (user,
//               project and plugin hooks run too)
//   DBUS        "off" (default: the session bus address is pinned to a dead
//               socket, cutting the host's D-Bus services such as Flatpak's
//               HostCommand) | "keep" (session commands reach the bus)
// Prints the JSON on stdout; exits 1 on bad arguments or template.
// Only Node.js builtins are imported.

const fs = require("node:fs");

const [template, hookDir, mode, autoupdate, hooks = "managed", dbus = "off"] = process.argv.slice(2);
const die = (msg) => {
  console.error(`render-managed-settings: ${msg}`);
  process.exit(1);
};

if (!template || !hookDir || !mode || !autoupdate) die("usage: TEMPLATE HOOK_DIR MODE AUTOUPDATE [HOOKS [DBUS]]");
if (!hookDir.startsWith("/") || /["\\\s]/.test(hookDir)) die("HOOK_DIR must be an absolute path without spaces or quotes");
if (!["strict", "balanced", "none"].includes(mode)) die(`unknown policy mode: ${mode}`);
if (!["keep", "off"].includes(autoupdate)) die(`AUTOUPDATE must be keep or off: ${autoupdate}`);
if (!["managed", "user"].includes(hooks)) die(`HOOKS must be managed or user: ${hooks}`);
if (!["off", "keep"].includes(dbus)) die(`DBUS must be off or keep: ${dbus}`);

let s;
try {
  s = JSON.parse(fs.readFileSync(template, "utf8"));
} catch {
  die(`cannot read template ${template}`);
}

// The guard hooks: point them at the installed copy.
const names = new Set(["claude-guard-bash.sh", "claude-guard-file.sh"]);
let wired = 0;
for (const entry of s.hooks?.PreToolUse ?? []) {
  for (const hook of entry.hooks ?? []) {
    const name = String(hook.command ?? "").split("/").pop();
    if (names.has(name)) {
      hook.command = `${hookDir}/${name}`;
      wired++;
      // A guard hook that gives no verdict (killed, timed out, crashed before
      // its EXIT trap) must refuse the call, not let it through (T-11).
      if (entry.onFailure !== "block") die(`template does not set onFailure "block" on the matcher of ${name}`);
    }
  }
}
if (wired !== 2) die("template does not wire both guard hooks");

// The guard dir is never edited, wherever --prefix put it (R-14): the template
// names the default; another prefix gets its own rule next to it.
const guardRule = `Edit(/${hookDir}/**)`;
if (Array.isArray(s.permissions?.deny) && !s.permissions.deny.includes(guardRule)) {
  s.permissions.deny.push(guardRule);
}

// The policy mode is also pinned in HOOK_DIR/policy-mode; the env copy is the
// hooks' fallback and must match it.
s.env = { ...(s.env ?? {}), CLAUDE_GUARD_POLICY: mode };
if (autoupdate === "off") s.env.DISABLE_AUTOUPDATER = "1";
if (mode === "strict") s.allowManagedPermissionRulesOnly = true;
// Claude settings (user and project scope) stay writable unless the strict
// policy is in force. The template denies both Edit rules; balanced and none
// drop them, matching the hooks and the launcher's ~/.claude mounts.
if (mode !== "strict") {
  const writable = new Set(["Edit(~/.claude/settings.json)", "Edit(./.claude/settings.json)"]);
  if (Array.isArray(s.permissions?.deny)) {
    s.permissions.deny = s.permissions.deny.filter((rule) => !writable.has(rule));
  }
}
// allowManagedHooksOnly also turns off plugin hooks (output styles, hookify,
// ...). Opting out lets a hook written into a project's .claude/settings.json
// run in the next session without passing the guard (T-03); the guard hooks
// themselves keep running either way.
if (hooks === "user") delete s.allowManagedHooksOnly;
// The session bus of a toolbox is the host's: org.freedesktop.Flatpak's
// HostCommand runs any command on the host (what flatpak-spawn does), and the
// keyring, portals and the user's systemd are there too (T-38). The template
// pins DBUS_SESSION_BUS_ADDRESS to a dead socket; "keep" drops the pin.
if (dbus === "keep") delete s.env.DBUS_SESSION_BUS_ADDRESS;
else if (!s.env.DBUS_SESSION_BUS_ADDRESS) die("template does not pin DBUS_SESSION_BUS_ADDRESS");

process.stdout.write(`${JSON.stringify(s, null, 2)}\n`);
