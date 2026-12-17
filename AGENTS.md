# Agent Guidelines for claude-guard

## Project Overview

Security guard for a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container (no Docker image, no
wrapper). `install.sh` installs, root-owned, two native `PreToolUse` hooks,
their shared verdict/audit-log helpers, a Node.js policy evaluator with
vendored JSON policy data and the audit-log reader in `/opt/claude-guard/`, and the managed policy and session rules in
`/etc/claude-code/` (the only place Claude Code reads them from on Linux).
It also installs `claude-guarded`, a launcher that starts Claude Code inside a
bubblewrap sandbox configured from `~/.config/claude-guard/` (INI config, env
file, auto-detected `auto.conf`). Source is Bash, three small Node.js
scripts and JSON; no package manager files and no build step.

Policy modes: `balanced` (default) refuses secrets, persistence, escapes and
the vendored set that does not fire on ordinary development, and asks about
destructive actions, MCP servers/settings and a download piped into a shell;
`strict` (untrusted repositories) refuses all of that plus uploads of local
data and asks about every other command, project write and
Artifact/WebFetch/MCP call (reads stay free); `none` keeps only the built-in
backstops. The hooks ask (`permissionDecision: "ask"`); the managed policy
has no ask rules.

**Key files:**
- `install.sh` — Installer (`install|check|uninstall|user`; `--policy`, `--home`, `--no-autoupdate`, `--allow-user-hooks`, `--allow-dbus`, `--git-writable`, `--network-none`, `--git-hardening-optional`, `--force`, `--prefix` (default `/opt/claude-guard`), `--root`/`--staging` for scratch trees and tests; `user` takes `--dry-run`, `--remove`; `--dry-run --remove` writes nothing). Writes the guard dir (hooks, `guard-log.sh`, `guard-eval.js`, `guard-audit.js`, `policies/`, `hook-path`, `policy-mode`, `homes`, `bin/claude-guarded`, `system.conf`, `config.example`, `manifest.sha256`/`managed.sha256`, marker) and, in `/etc/claude-code/`, `managed-settings.json`, `CLAUDE.md` and `.claude-guard` (the guard dir, read by `check`/`uninstall`/`user`), all root-owned, via temp file + rename; removes a previous guard dir (other `--prefix`, or the pre-/opt `/etc/claude-code/hooks-guard`); `check` compares every file with the repo, the managed policy with its rendering, the manifests, the ownership of the files and of every directory above the guard dir, and runs hook smoke tests. `user` (as the user, no root) links `~/.local/bin/claude-guarded`, creates `~/.config/claude-guard/{config,env}` once, rewrites `auto.conf` (PATH tools, toolchain homes incl. rustup and uv, version managers read-only, pipenv's virtualenvs, variables by name) and runs `claude-guarded --check`
- `bin/claude-guarded` — Sandbox launcher (sourceable: `main` runs only when executed). Config layers defaults → `auto.conf` → `config`, then the install's floors (`policy-mode`, `system.conf`); preflight (root ownership, manifests, managed policy wiring, hook self-test; exit 5), environment built as a list (`LAUNCH_ENV`: the project's `.env` with `setting.dotenv=env` through `dotenv_key_forbidden`, then `env.pass` read from `/proc/self/environ` by `read_caller_env`, then the env file; `env_key_forbidden`) and handed to bubblewrap by `exec_clean` as `--setenv` arguments on fd 7 with an empty environment (nothing is exported or unset in the launcher's shell, no value on a command line), `bwrap`/`timeout` run from the absolute paths preflight resolved, `bwrap` command as the `BWRAP` array (tmpfs home/host home/`/run`/`/tmp`, `~/.claude` tmpfs with per-entry binds, `~/.claude.json` rw, read-only `.git`; home mounts in `MOUNT_MODE` bound parent before child: `~/.cache` and `~/.npm` rw with `CACHE_HIDDEN` (`setting.cache=persist`) or `session` (`session_bind`: an empty directory per session in the state dir, deleted by main's EXIT/HUP/TERM trap, `cache_session_reap` deletes those of dead launchers), `mount.tool` ro (`TOOL_HOMES_MODE`; rw with `setting.tool_homes=rw`, then `bin/` and `TOOL_STARTUP` files ro) and token files masked, `hide=` inside mounts (nothing is bound back inside a hidden project directory: `hidden_in_project`); mounts and hides inside the project re-applied after it by `reapply_inside_project`; the project's dotenv files (`dotenv_name`, the hooks' definition) and `hide=` files masked with an empty read-only file by `add_file_masks`/`mask_bind` (`setting.dotenv=mask|env|visible`; `env` loads the project's `.env` first in `check_env_config`, what the user passes wins); the host home from `host_home_detect`; a copy of the global gitignore (`add_git_ignore`); `TMPDIR=/tmp/claude`; `~/.local/state/claude-guard` bound read-write for the audit log; the project's own git metadata bound before the nested-entry cap), root-owned OpenSSH Includes (`ssh_include_files`, recursive from `/etc/ssh/ssh_config`) copied to `~/.cache/claude-guard/ssh-config/` and bound read-only over the originals (`add_ssh_config_binds`: only the session's uid is mapped, root shows as 65534 and ssh refuses the Include), in a toolbox a copy of
`/etc/passwd` whose entry for the user names `$HOME` (`add_passwd_bind`: ssh
takes `~` from passwd, so it reads the toolbox home's `~/.ssh/known_hosts`,
the only one forwarded), the time zone by name, toolchain variables only when visible (`collect_env_pass`), the end-to-end check (`e2e_check`: always with `--check`, else when a stamp in `~/.cache/claude-guard` changed), diagnostics with `--check` (`doctor`: per language found in the project, the compiler, package manager, language server and formatter the sandbox shows or hides, with the config line that fixes it; virtualenv interpreters; MCP servers' commands and variables; never fatal), `--audit` (runs `guard-audit.js`), post-session reports (Git metadata, `~/.claude.json` MCP/allowed tools); config errors exit 2
- `bin/claude-guarded-e2e` — Run by the launcher inside the sandbox with the session's environment: managed policy wiring incl. `onFailure`, hook canaries (allow/ask/deny per policy: strict asks about a harmless command and refuses an upload), hidden keys, Claude Code starts
- `share/config.example` — User config template (installed as `/opt/claude-guard/config.example`, copied to `~/.config/claude-guard/config` once)
- `hooks/claude-guard-bash.sh` — `PreToolUse` hook for Bash: a quote-aware analysis (`sh_scan`: segments and words, comments, heredoc bodies (an unquoted delimiter's `$(…)` runs), decoded `$'…'`, nested command lines incl. `trap`/`coproc`/here-strings to a shell, `LITERAL` for the vendored injection rules; `DATA_TEXT` with data words blanked by `sh_mark_data` (grep patterns, jq/yq filters, git messages, `echo`/`printf` text, `cat`/`tee` heredocs of the command that carries the `<<`; never a word with `$`, a piped `echo` or `SH_CODE`) for the text rules and the vendored tool rules; `NORM` drops empty expansions, `normalize_path_words` adds a normalized path form to `T`), vendored rules via `guard-eval.js`, text backstops where naming the target is the danger, then one pass over the segments (`judge_segments`): program rules by command position, env dumps (also `jq -n env`, `systemctl show-environment`), a credential printed by name (`secret_print_segment`) or handed out by a CLI (`credential_cli_segment`: `gh auth token`, `gcloud auth print-access-token`…, allowed in a consumed substitution), recursive searches over homes (`home_search_segment`/`search_root_broad`), decoded data piped into a shell, `git config` (safe keys only: `GIT_CONFIG_SAFE`), secret names (also globs that can only name a key, and `<` reads) and dotenv files word by word, `crontab` (only a listing), guard-process kills, `claude mcp add`, container prunes, a download piped into a shell, uploads (`exfil_segment`, strict only), hardened git (denied unless `./system.conf` lacks the `setting.git_hardening=true` floor and `CLAUDE_GUARD_GIT_HARDENING=0`) and the destructive catalog (`ask`, deny in strict); questions are collected (`ask_later`, `refuse_in_strict`) and answered last: `git push`, `git rebase`, `.mcp.json`/`settings.json` writes; under strict every command that is not refused ends in `ask` (a vendored `review` hit is the reason)
- `hooks/claude-guard-file.sh` — `PreToolUse` hook for Read/Edit/MultiEdit/Write/NotebookEdit/Glob/Grep and, for the local paths in their input, LSP/Artifact/WebFetch/`mcp__*` (three identical parsers, jq/python3/node, walk the input: a secret is refused, git metadata and a path outside the project that exists are asked about, over 64 paths refused; any other tool name is judged as a file tool): secret reads (Write reads nothing; dotenv and credentials templates, `.envrc`, source files named after a secret and the project's own `.npmrc` are readable; `dotenv_name` is the launcher's and the bash hook's definition), Grep's `glob` judged as a glob over secrets, a leading `@` or a `file://` URL also judged where it lands, recursive searches over homes and credential stores, write confinement (project, `/tmp/claude`, `/tmp/claude-<uid>`, `~/.claude/plans/*.md`, `~/.claude/projects/<p>/memory/*.md`), no `.git`/`.gitmodules` writes in any mode, no hard-linked targets, an existing dotenv overwritten, `.mcp.json` and `.claude/settings.json` are asked about (refused in strict); under strict every project write and every Artifact/WebFetch/MCP call asks (not reads, LSP, the scratch dirs, plan files, auto memory)
- `hooks/guard-log.sh` — Sourced by both hooks (they refuse everything without it): `ask` (the JSON answer) and the audit log (`audit_log deny|ask <rule> <reason>`: one JSON line in `~/.local/state/claude-guard/audit.jsonl` of a home listed in `./homes`, or the path in the test seam `./audit-log`; `audit_redact` (Authorization values, `-u user:pass`, `--token x`, `NAME=value`, token prefixes, URL credentials, signed query strings), input cut at 2000 chars, rotation at 5 MiB, self-test calls skipped, never changes a verdict)
- `hooks/guard-audit.js` — Audit-log reader (`claude-guarded --audit`): summary by rule with the hook's source line, `--since`, `--rule`, `--verdict`, `--hook`, `--json`, `--export-corpus` (everyday-corpus cases)
- `hooks/guard-eval.js` — Vendored-pattern evaluator (exact JS RegExp semantics, `g`/`y` flags dropped, blank and blank-line runs compacted before matching, per-token allow exemptions, balanced-mode exclusions; tool rules judged on `CGB_DATA`, injection rules on `CGB_LITERAL`; in strict a match outside the balanced set answers `review|id|reason`, an upload rule outside data words `upload|id|reason`)
- `policies/` — Vendored pattern sets + local `allow-patterns.json` + `VERSION` (see `policies/README.md`)
- `config/managed-settings.json` — Managed policy template (hooks wired to `/opt/claude-guard/` with `onFailure: "block"`, the file hook's matcher incl. `LSP|Artifact|WebFetch|mcp__.*`, deny rules and no ask rules, pinned startup variables, `allowManagedHooksOnly`, `disableBypassPermissionsMode`)
- `config/session-rules.md` — Session rules installed as `/etc/claude-code/CLAUDE.md`
- `lib/render-managed-settings.js` — Renders the template: hook dir, `CLAUDE_GUARD_POLICY`, `DISABLE_AUTOUPDATER` (`--no-autoupdate`), `allowManagedPermissionRulesOnly` (strict), drops the `Edit(~/.claude/settings.json)`/`Edit(./.claude/settings.json)` deny rules outside strict, drops `allowManagedHooksOnly` (`--allow-user-hooks`), drops the `DBUS_SESSION_BUS_ADDRESS` pin (`--allow-dbus`); refuses a template whose guard matchers lack `onFailure: "block"`
- `lib/ui-lib.sh` — Output helpers (`print_info`/`print_success` → stdout, `print_warning`/`print_error` → stderr; color only on a TTY, `NO_COLOR`). **Not executable directly.**
- `tests/run-all.sh` — Runs every suite (`--verbose` lists known gaps, `--no-skip` fails on self-skipped suites)
- `tests/claude-guard.test.mjs` — Security-policy regression tests (a deny is exit 2 exactly)
- `tests/guard-bypass-corpus.test.mjs` + `tests/fixtures/guard-corpus.json` — Data-driven bypass corpus, tagged by threat id (`policy_mode_file`, `homes_file`, `{PROJECT}`/`{OUTSIDE}`/`{HOME}`/`{SCRATCH}` placeholders)
- `tests/guard-everyday-corpus.test.mjs` + `tests/fixtures/everyday-corpus.json` — Everyday and hostile calls from pi-dockerized's guard-15 corpus, per mode: ordinary development must pass (false positives), the refused stay refused, destructive actions ask
- `tests/guard-failure-modes.test.mjs`, `tests/guard-tool-coverage.test.mjs`, `tests/guard-eval.test.mjs` (+ `tests/fixtures/guard-fp-corpus.tsv`) — Fail-closed behaviour (incl. parser parity for MCP/LSP/Artifact input), hook wiring of the rendered policy, evaluator and policy data integrity
- `tests/guard-audit.test.mjs` — Audit log and its reader: what is logged, redaction, where the log may go, rotation, a log that cannot be written changes no verdict
- `tests/guard-install.test.sh` — Installer against a staging dir: layout, wiring, pins, `check` drift, refusals
- `tests/claude-guarded.test.sh` — Launcher against a staging dir (test seam `CLAUDE_GUARD_TEST=1`/`CLAUDE_GUARD_TEST_ROOT`, `CLAUDE_GUARD_TEST_NO_SANDBOX=1`): `install.sh user`, config layers and floors, env file/`env.pass`, refusals, tampering, the bwrap command; `CLAUDE_GUARD_TEST_SANDBOX=1` adds checks from inside a real sandbox
- `tests/threat-matrix.test.sh` — `docs/THREAT-MODEL.md` ↔ tests traceability
- `tests/lib/` — Shared helpers (`assert.sh`, `hook-runner.mjs`: stages the hooks and runs them with a hermetic environment, so the suites give the same result inside a guarded session); known gaps are XFAIL and turn red once fixed
- `docs/THREAT-MODEL.md`, `docs/GUARD-RULES.md`, `SECURITY.md`, `CONTRIBUTING.md`

## Build / Test / Lint Commands

```bash
sudo --preserve-env=HOME ./install.sh install   # install (root); --policy strict|balanced|none
./install.sh check                              # verify the installed guard (no root)
sudo ./install.sh uninstall                     # remove, restoring --force backups
./install.sh install --staging --root DIR       # scratch tree (DIR/opt, DIR/etc) for inspection/tests
./install.sh user [--dry-run|--remove]          # claude-guarded user side (as the user, no root)
claude-guarded [--check|--shell|--dry-run|--policy M] [CLAUDE ARGS]
claude-guarded --audit [--since 7d] [--rule ID] [--verdict deny|ask] [--json|--export-corpus]

for f in install.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh; do bash -n "$f"; done
node --check hooks/guard-eval.js
node --check hooks/guard-audit.js
node --check lib/render-managed-settings.js
uvx --from shellcheck-py shellcheck -x -S warning install.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh
bash tests/run-all.sh                           # every suite (Node 22+)
node tests/claude-guard.test.mjs                # one suite
CLAUDE_GUARD_TEST_SANDBOX=1 bash tests/claude-guarded.test.sh   # launcher, also inside a real sandbox

# Secret scanning (gitleaks, /usr/bin/gitleaks): always --redact so a finding never prints the secret
gitleaks git --pre-commit --staged --redact     # staged changes, before every commit
gitleaks dir . --redact                         # working tree, including untracked files
gitleaks git --redact -v                        # the whole history (before a push or a release)
```

CI (`.github/workflows/ci.yml`, actions pinned by SHA) runs syntax checks,
ShellCheck, every suite and the guard suites in a container without jq or
python3. `shellcheck` may not be installed locally: use `uvx --from
shellcheck-py shellcheck`.

## Code Style Guidelines

- Executable scripts start with `#!/bin/bash` and `set -e`. `lib/*.sh` and
  `hooks/guard-log.sh` are sourced and must **not** use `set -e`. The hooks
  use `#!/bin/bash -p`, `set -u` and exit 2 explicitly on every failure path
  (a hook that crashes with any other code fails open); exit 0 counts only
  after `VERDICT_REACHED=true`.
- In the hooks refuse with `deny "reason"` (the rule is the calling line),
  `deny_reason "reason" rule-name` or `deny_policy id reason`; ask with
  `ask_later rule "reason"` (or `refuse_in_strict`), never by printing JSON.
- `install.sh` resolves `REPO_ROOT` from `readlink -f "${BASH_SOURCE[0]}"` and
  sources `lib/ui-lib.sh`; output only through `print_*`, never raw ANSI.
- Naming: kebab-case scripts, snake_case functions, UPPER_SNAKE constants and
  global arrays, lower_snake locals; env flags are `CLAUDE_GUARD_*`.
- Always quote expansions, use `$()`, declare and assign separately (SC2155),
  `read -r`, arrays instead of delimited strings.

## Launcher Config Format

INI-style `key=value` in `~/.config/claude-guard/` (split at the first `=`,
blanks around key and value ignored), read in layers: launcher
defaults → `auto.conf` (detected by `install.sh user`, rewritten by it;
skipped with `setting.autodetect=false` in `config`) → `config` (the user's,
never rewritten) → the install's floors (`policy-mode`; `system.conf`, which
accepts only `setting.git_readonly`, `setting.git_hardening` (also read by the bash hook) and `setting.network`). Keys:
`setting.security_policy` (`strict|balanced|none`, never below the installed
mode), `setting.git_readonly`, `setting.git_hardening`, `setting.network` (`host|none`),
`setting.ssh_agent`, `setting.gpg_agent`, `setting.autoupdate` (default
false: `DISABLE_AUTOUPDATER=1` in the session), `setting.env_file`,
`setting.path` (absolute or `~/` entries only; empty ones dropped),
`setting.autodetect`, `setting.dotenv` (`mask` default | `env` | `visible`: the
project's dotenv files), `setting.tool_homes` (`ro` default | `rw`, every policy mode), `setting.cache` (`session` | `persist`: `~/.cache` and `~/.npm` empty and deleted after each session, or the toolbox's; unset: `session` under strict, `persist` otherwise), and the repeatable `env.pass`,
`mount.ro`, `mount.rw`, `mount.tool` (toolchain homes: ro, or rw with `setting.tool_homes=rw` and then `bin/` ro), `agent.rw` (`~/.claude` entries), `agent.tmp`
(`plugins` only), `hide` (a directory: tmpfs; a file: masked). Secrets only through the env file (`KEY=VALUE`,
default `~/.config/claude-guard/env`, 0600) or `env.pass` (by name);
`env_key_forbidden` refuses runtime, shell, git and sandbox keys.

## Security Rules

- The policy lives in the **managed** scope (`/etc/claude-code/`, highest
  precedence) and the guard in `/opt/claude-guard/`; everything installed is
  root-owned and not group/other-writable (nor any directory above the guard
  dir), so the session cannot rewrite its own guard. The bash hook and the
  managed deny rules also refuse writes into both directories. Nothing but
  what `install.sh` writes may live in the guard dir (the launcher's
  preflight compares it with the manifest).
- Hooks fail closed (exit 2 on anything they cannot evaluate; an EXIT trap
  turns any other exit code, e.g. a `set -u` crash, and an exit 0 before the
  verdict into 2; both matchers carry `onFailure: "block"` for a hook that
  is killed or times out), run tools only
  from `./hook-path` (`/usr/bin:/bin`), read the mode from `./policy-mode`
  (env `CLAUDE_GUARD_POLICY` is only a fallback) and the homes from `./homes`
  plus `$HOME`. They run under `bash -p` and unset startup/preload variables;
  the managed policy pins `DBUS_SESSION_BUS_ADDRESS` to a dead socket (the
  host's bus, `--allow-dbus` keeps it) and `LD_PRELOAD`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`,
  `NODE_PATH` empty. The evaluator runs under `timeout` (15 s, deny on
  expiry) and commands over 64 KiB are denied. An allow rule exempts only the
  text it matches, never a chained or substituted command.
- Never break Claude Code's own features: the scratchpad, plan files and auto
  memory stay writable for the file tools (never asked about, also under
  strict); `settings.json` (user and project scope) and `.mcp.json` are asked
  about (refused in strict); `settings.local.json`, skills, agents, commands,
  hooks, rules and `CLAUDE.md` stay refused. LSP, Artifact and MCP calls
  without a local secret path pass in balanced.
- A new refusal needs its still-allowed neighbour, and a new data shape
  (text that is not a command) its adversarial cases; under strict, what is
  not refused is asked about, never allowed silently and never refused for
  matching a vendored word.
- Every refusal and question goes through `guard-log.sh` (rule id, redacted
  input, never file content); logging never changes a verdict and never
  follows a symlink.
- `claude-guarded` fails closed (exit 5) on any integrity problem before the
  sandbox starts, rebuilds the environment from nothing, and only tightens
  the installed policy (`CLAUDE_GUARD_SESSION_POLICY`, honored by the hooks
  only when stricter). Never mount the home, `~/.config`, credential stores,
  `~/.claude` as a whole, `/run/host` or `/run/user`, nor a directory that
  holds one of them or a place the sandbox always hides; extend
  `protected_source`/`persistence_target`/`env_key_forbidden` instead of
  special-casing callers. Tests never start a sandbox unless
  `CLAUDE_GUARD_TEST_SANDBOX=1`.
- Bump `CLAUDE_GUARD_VERSION` in a hook whose behavior changes; prefer
  `policies/allow-patterns.json` or a policy mode over editing the vendored
  `policies/*.json`. Read `docs/GUARD-RULES.md` before changing the hooks.
- `disableBypassPermissionsMode: disable` is always set; never set
  `disableAllHooks`. Remote flows (git SSH, registries, remote MCP) stay
  allowed in every mode.
- **Never commit:** `.env`, `.credentials.json`, `*.pem`, `*.key`, credentials.
- **Run gitleaks before every commit** (`gitleaks git --pre-commit --staged
  --redact`) and before a push (`gitleaks git --redact -v`). A finding blocks
  the commit: remove the secret, and if it was already committed, rotate it
  and tell the user (rewriting published history is their decision). Never
  run gitleaks without `--redact`, and never silence a finding with
  `.gitleaksignore` or a `gitleaks:allow` comment unless the user confirms it
  is a false positive.
