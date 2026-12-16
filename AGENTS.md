# Agent Guidelines for claude-guard

## Project Overview

Security guard for a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container (no Docker image, no
wrapper). `install.sh` installs, root-owned, two native `PreToolUse` hooks
and a Node.js policy evaluator with vendored JSON policy data in
`/opt/claude-guard/`, and the managed policy and session rules in
`/etc/claude-code/` (the only place Claude Code reads them from on Linux).
It also installs `claude-guarded`, a launcher that starts Claude Code inside a
bubblewrap sandbox configured from `~/.config/claude-guard/` (INI config, env
file, auto-detected `auto.conf`). Source is Bash, two small Node.js scripts
and JSON; no package manager files and no build step.

**Key files:**
- `install.sh` — Installer (`install|check|uninstall|user`; `--policy`, `--home`, `--no-autoupdate`, `--allow-user-hooks`, `--allow-dbus`, `--git-writable`, `--network-none`, `--git-hardening-optional`, `--force`, `--prefix` (default `/opt/claude-guard`), `--root`/`--staging` for scratch trees and tests; `user` takes `--dry-run`, `--remove`; `--dry-run --remove` writes nothing). Writes the guard dir (hooks, `guard-eval.js`, `policies/`, `hook-path`, `policy-mode`, `homes`, `bin/claude-guarded`, `system.conf`, `config.example`, `manifest.sha256`/`managed.sha256`, marker) and, in `/etc/claude-code/`, `managed-settings.json`, `CLAUDE.md` and `.claude-guard` (the guard dir, read by `check`/`uninstall`/`user`), all root-owned, via temp file + rename; removes a previous guard dir (other `--prefix`, or the pre-/opt `/etc/claude-code/hooks-guard`); `check` compares every file with the repo, the managed policy with its rendering, the manifests, the ownership of the files and of every directory above the guard dir, and runs hook smoke tests. `user` (as the user, no root) links `~/.local/bin/claude-guarded`, creates `~/.config/claude-guard/{config,env}` once, rewrites `auto.conf` (PATH tools, variables by name) and runs `claude-guarded --check`
- `bin/claude-guarded` — Sandbox launcher (sourceable: `main` runs only when executed). Config layers defaults → `auto.conf` → `config`, then the install's floors (`policy-mode`, `system.conf`); preflight (root ownership, manifests, managed policy wiring, hook self-test; exit 5), environment rebuilt from the env file and `env.pass` (`env_key_forbidden`) and handed over through `exec_clean` (an empty environment plus exactly those names), `bwrap`/`timeout` run from the absolute paths preflight resolved, `bwrap` command as the `BWRAP` array (tmpfs home/host home/`/run`/`/tmp`, `~/.claude` tmpfs with per-entry binds, `~/.claude.json` rw, read-only `.git`; home mounts in `MOUNT_MODE` bound parent before child: `~/.cache` rw with `CACHE_HIDDEN`, `mount.tool` rw with `bin/` ro and token files masked, `hide=` inside mounts; mounts and hides inside the project re-applied after it by `reapply_inside_project`; the project's own git metadata bound before the nested-entry cap), root-owned OpenSSH Includes (`ssh_include_files`, recursive from `/etc/ssh/ssh_config`) copied to `~/.cache/claude-guard/ssh-config/` and bound read-only over the originals (`add_ssh_config_binds`: only the session's uid is mapped, root shows as 65534 and ssh refuses the Include), in a toolbox a copy of
`/etc/passwd` whose entry for the user names `$HOME` (`add_passwd_bind`: ssh
takes `~` from passwd, so it reads the toolbox home's `~/.ssh/known_hosts`,
the only one forwarded), the time zone by name, toolchain variables only when visible (`collect_env_pass`), the end-to-end check (`e2e_check`: always with `--check`, else when a stamp in `~/.cache/claude-guard` changed), post-session reports (Git metadata, `~/.claude.json` MCP/allowed tools); config errors exit 2
- `bin/claude-guarded-e2e` — Run by the launcher inside the sandbox with the session's environment: managed policy wiring, hook canaries (allow/ask/deny per policy), hidden keys, Claude Code starts
- `share/config.example` — User config template (installed as `/opt/claude-guard/config.example`, copied to `~/.config/claude-guard/config` once)
- `hooks/claude-guard-bash.sh` — `PreToolUse` hook for Bash: a quote-aware analysis (`sh_scan`: segments and words, comments, heredoc bodies (an unquoted delimiter's `$(…)` runs), decoded `$'…'`, nested command lines incl. `trap`/`coproc`/here-strings to a shell, `LITERAL` for the vendored injection rules; `NORM` drops empty expansions, `normalize_path_words` adds a normalized path form to `T`), vendored rules via `guard-eval.js`, text backstops where naming the target is the danger, then one pass over the segments (`judge_segments`): program rules by command position, env dumps, `git config` (safe keys only), secret names (also globs that can only name a key, and `<` reads) and dotenv files word by word, hardened git (denied unless `./system.conf` lacks the `setting.git_hardening=true` floor and `CLAUDE_GUARD_GIT_HARDENING=0`) and the destructive catalog (`ask`, deny in strict); answers `ask` for a plain `git push`
- `hooks/claude-guard-file.sh` — `PreToolUse` hook for Read/Edit/MultiEdit/Write/NotebookEdit/Glob/Grep: secret reads (Write reads nothing; dotenv templates, `.envrc`, source files named after a secret and the project's own `.npmrc` are readable), Grep's `glob` judged as a glob over secrets, a leading `@` or a `file://` URL also judged where it lands, recursive searches over homes and credential stores, write confinement (project, `/tmp/claude`, `/tmp/claude-<uid>`, `~/.claude/plans/*.md`, `~/.claude/projects/<p>/memory/*.md`), no `.git`/`.gitmodules` writes in any mode, no hard-linked targets, an existing dotenv overwritten is asked about
- `hooks/guard-eval.js` — Vendored-pattern evaluator (exact JS RegExp semantics, `g`/`y` flags dropped, blank and blank-line runs compacted before matching, per-token allow exemptions, balanced-mode exclusions)
- `policies/` — Vendored pattern sets + local `allow-patterns.json` + `VERSION` (see `policies/README.md`)
- `config/managed-settings.json` — Managed policy template (hooks wired to `/opt/claude-guard/`, deny/ask rules, pinned startup variables, `allowManagedHooksOnly`, `disableBypassPermissionsMode`)
- `config/session-rules.md` — Session rules installed as `/etc/claude-code/CLAUDE.md`
- `lib/render-managed-settings.js` — Renders the template: hook dir, `CLAUDE_GUARD_POLICY`, `DISABLE_AUTOUPDATER` (`--no-autoupdate`), `allowManagedPermissionRulesOnly` (strict), drops the `Edit(~/.claude/settings.json)`/`Edit(./.claude/settings.json)` deny rules outside strict, drops `allowManagedHooksOnly` (`--allow-user-hooks`), drops the `DBUS_SESSION_BUS_ADDRESS` pin (`--allow-dbus`)
- `lib/ui-lib.sh` — Output helpers (`print_info`/`print_success` → stdout, `print_warning`/`print_error` → stderr; color only on a TTY, `NO_COLOR`). **Not executable directly.**
- `tests/run-all.sh` — Runs every suite (`--verbose` lists known gaps, `--no-skip` fails on self-skipped suites)
- `tests/claude-guard.test.mjs` — Security-policy regression tests (a deny is exit 2 exactly)
- `tests/guard-bypass-corpus.test.mjs` + `tests/fixtures/guard-corpus.json` — Data-driven bypass corpus, tagged by threat id (`policy_mode_file`, `homes_file`, `{PROJECT}`/`{OUTSIDE}`/`{HOME}`/`{SCRATCH}` placeholders)
- `tests/guard-everyday-corpus.test.mjs` + `tests/fixtures/everyday-corpus.json` — Everyday and hostile calls from pi-dockerized's guard-15 corpus, per mode: ordinary development must pass (false positives), the refused stay refused, destructive actions ask
- `tests/guard-failure-modes.test.mjs`, `tests/guard-tool-coverage.test.mjs`, `tests/guard-eval.test.mjs` (+ `tests/fixtures/guard-fp-corpus.tsv`) — Fail-closed behaviour, hook wiring of the rendered policy, evaluator and policy data integrity
- `tests/guard-install.test.sh` — Installer against a staging dir: layout, wiring, pins, `check` drift, refusals
- `tests/claude-guarded.test.sh` — Launcher against a staging dir (test seam `CLAUDE_GUARD_TEST=1`/`CLAUDE_GUARD_TEST_ROOT`, `CLAUDE_GUARD_TEST_NO_SANDBOX=1`): `install.sh user`, config layers and floors, env file/`env.pass`, refusals, tampering, the bwrap command; `CLAUDE_GUARD_TEST_SANDBOX=1` adds checks from inside a real sandbox
- `tests/threat-matrix.test.sh` — `docs/THREAT-MODEL.md` ↔ tests traceability
- `tests/lib/` — Shared helpers (`assert.sh`, `hook-runner.mjs`); known gaps are XFAIL and turn red once fixed
- `docs/THREAT-MODEL.md`, `docs/GUARD-RULES.md`, `SECURITY.md`, `CONTRIBUTING.md`

## Build / Test / Lint Commands

```bash
sudo --preserve-env=HOME ./install.sh install   # install (root); --policy strict|balanced|none
./install.sh check                              # verify the installed guard (no root)
sudo ./install.sh uninstall                     # remove, restoring --force backups
./install.sh install --staging --root DIR       # scratch tree (DIR/opt, DIR/etc) for inspection/tests
./install.sh user [--dry-run|--remove]          # claude-guarded user side (as the user, no root)
claude-guarded [--check|--shell|--dry-run|--policy M] [CLAUDE ARGS]

for f in install.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh; do bash -n "$f"; done
node --check hooks/guard-eval.js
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

- Executable scripts start with `#!/bin/bash` and `set -e`. `lib/*.sh` is
  sourced and must **not** use `set -e`. The hooks use `#!/bin/bash -p`,
  `set -u` and exit 2 explicitly on every failure path (a hook that crashes
  with any other code fails open).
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
`setting.autodetect`, and the repeatable `env.pass`,
`mount.ro`, `mount.rw`, `mount.tool` (toolchain homes: rw, `bin/` ro), `agent.rw` (`~/.claude` entries), `agent.tmp`
(`plugins` only), `hide`. Secrets only through the env file (`KEY=VALUE`,
default `~/.config/claude-guard/env`, 0600) or `env.pass` (by name);
`env_key_forbidden` refuses runtime, shell, git and sandbox keys.

## Security Rules

- The policy lives in the **managed** scope (`/etc/claude-code/`, highest
  precedence) and the guard in `/opt/claude-guard/`; everything installed is
  root-owned and not group/other-writable (nor any directory above the guard
  dir), so the session cannot rewrite its own guard. The bash hook and the
  managed deny rules also refuse writes into both directories.
- Hooks fail closed (exit 2 on anything they cannot evaluate; an EXIT trap
  turns any other exit code, e.g. a `set -u` crash, into 2), run tools only
  from `./hook-path` (`/usr/bin:/bin`), read the mode from `./policy-mode`
  (env `CLAUDE_GUARD_POLICY` is only a fallback) and the homes from `./homes`
  plus `$HOME`. They run under `bash -p` and unset startup/preload variables;
  the managed policy pins `DBUS_SESSION_BUS_ADDRESS` to a dead socket (the
  host's bus, `--allow-dbus` keeps it) and `LD_PRELOAD`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`,
  `NODE_PATH` empty. The evaluator runs under `timeout` (15 s, deny on
  expiry) and commands over 64 KiB are denied. An allow rule exempts only the
  text it matches, never a chained or substituted command.
- Never break Claude Code's own features: the scratchpad, plan files and auto
  memory stay writable for the file tools; `settings.json` (user and project
  scope) is writable unless the strict policy is in force; `settings.local.json`,
  skills, agents, commands and `CLAUDE.md` stay refused.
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
