# Agent Guidelines for claude-guard

## Project Overview

Security guard for a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container (no Docker image, no
wrapper). `install.sh` installs, root-owned, two native `PreToolUse` hooks
and a Node.js policy evaluator with vendored JSON policy data in
`/opt/claude-guard/`, and the managed policy and session rules in
`/etc/claude-code/` (the only place Claude Code reads them from on Linux). Source is Bash, two small Node.js scripts and JSON; no package manager
files and no build step.

**Key files:**
- `install.sh` — Installer (`install|check|uninstall`; `--policy`, `--home`, `--no-autoupdate`, `--allow-user-hooks`, `--allow-dbus`, `--force`, `--prefix` (default `/opt/claude-guard`), `--root`/`--staging` for scratch trees and tests). Writes the guard dir (hooks, `guard-eval.js`, `policies/`, `hook-path`, `policy-mode`, `homes`, marker) and, in `/etc/claude-code/`, `managed-settings.json`, `CLAUDE.md` and `.claude-guard` (the guard dir, read by `check`/`uninstall`), all root-owned, via temp file + rename; removes a previous guard dir (other `--prefix`, or the pre-/opt `/etc/claude-code/hooks-guard`); `check` compares every file with the repo, the managed policy with its rendering, the ownership of the files and of every directory above the guard dir, and runs hook smoke tests
- `hooks/claude-guard-bash.sh` — `PreToolUse` hook for Bash: vendored rules via `guard-eval.js`, then built-in backstops (secrets, env dumps, metadata, destruction, git hooks/config, host persistence, toolbox escapes, desktop secret stores, Docker escapes); answers `ask` for `git push`
- `hooks/claude-guard-file.sh` — `PreToolUse` hook for Read/Edit/MultiEdit/Write/NotebookEdit/Glob/Grep: secret reads, recursive searches over homes and credential stores, write confinement (project, `/tmp/claude`, `/tmp/claude-<uid>`, `~/.claude/plans/*.md`, `~/.claude/projects/<p>/memory/*.md`)
- `hooks/guard-eval.js` — Vendored-pattern evaluator (exact JS RegExp semantics, per-token allow exemptions, balanced-mode exclusions)
- `policies/` — Vendored pattern sets + local `allow-patterns.json` + `VERSION` (see `policies/README.md`)
- `config/managed-settings.json` — Managed policy template (hooks wired to `/opt/claude-guard/`, deny/ask rules, pinned startup variables, `allowManagedHooksOnly`, `disableBypassPermissionsMode`)
- `config/session-rules.md` — Session rules installed as `/etc/claude-code/CLAUDE.md`
- `lib/render-managed-settings.js` — Renders the template: hook dir, `CLAUDE_GUARD_POLICY`, `DISABLE_AUTOUPDATER` (`--no-autoupdate`), `allowManagedPermissionRulesOnly` (strict), drops `allowManagedHooksOnly` (`--allow-user-hooks`), drops the `DBUS_SESSION_BUS_ADDRESS` pin (`--allow-dbus`)
- `lib/ui-lib.sh` — Output helpers (`print_info`/`print_success` → stdout, `print_warning`/`print_error` → stderr; color only on a TTY, `NO_COLOR`). **Not executable directly.**
- `tests/run-all.sh` — Runs every suite (`--verbose` lists known gaps, `--no-skip` fails on self-skipped suites)
- `tests/claude-guard.test.mjs` — Security-policy regression tests (a deny is exit 2 exactly)
- `tests/guard-bypass-corpus.test.mjs` + `tests/fixtures/guard-corpus.json` — Data-driven bypass corpus, tagged by threat id (`policy_mode_file`, `homes_file`, `{PROJECT}`/`{OUTSIDE}`/`{HOME}`/`{SCRATCH}` placeholders)
- `tests/guard-failure-modes.test.mjs`, `tests/guard-tool-coverage.test.mjs`, `tests/guard-eval.test.mjs` (+ `tests/fixtures/guard-fp-corpus.tsv`) — Fail-closed behaviour, hook wiring of the rendered policy, evaluator and policy data integrity
- `tests/guard-install.test.sh` — Installer against a staging dir: layout, wiring, pins, `check` drift, refusals
- `tests/threat-matrix.test.sh` — `docs/THREAT-MODEL.md` ↔ tests traceability
- `tests/lib/` — Shared helpers (`assert.sh`, `hook-runner.mjs`); known gaps are XFAIL and turn red once fixed
- `docs/THREAT-MODEL.md`, `docs/GUARD-RULES.md`, `SECURITY.md`, `CONTRIBUTING.md`

## Build / Test / Lint Commands

```bash
sudo --preserve-env=HOME ./install.sh install   # install (root); --policy strict|balanced|none
./install.sh check                              # verify the installed guard (no root)
sudo ./install.sh uninstall                     # remove, restoring --force backups
./install.sh install --staging --root DIR       # scratch tree (DIR/opt, DIR/etc) for inspection/tests

for f in install.sh lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh; do bash -n "$f"; done
node --check hooks/guard-eval.js
node --check lib/render-managed-settings.js
uvx --from shellcheck-py shellcheck -x -S warning install.sh lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh
bash tests/run-all.sh                           # every suite (Node 22+)
node tests/claude-guard.test.mjs                # one suite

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
  memory stay writable for the file tools; user settings, skills, agents,
  commands and `CLAUDE.md` stay refused.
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
