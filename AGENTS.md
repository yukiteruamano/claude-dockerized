# AGENTS.md — working on claude-dockerized

Guidelines for any AI coding harness (Claude Code, Pi, OpenCode, Codex, …)
and for humans. Claude Code also reads [CLAUDE.md](CLAUDE.md), which adds
notes specific to it.

## What this project is

`claude-guard` protects a Claude Code installed with the native installer,
on a Linux host or inside a toolbox/distrobox container (no Docker image,
no wrapper). It has two layers:

- **Hooks and managed policy.** `install.sh` (run as the user) stages and
  `install-system.sh` (the root step) installs, root-owned:
  - in `/opt/claude-guard/`: two `PreToolUse` hooks (Bash, file tools), a
    Node.js evaluator for vendored policy patterns, the audit-log helpers
    and reader;
  - in `/etc/claude-code/`: the managed policy and the session rules (the
    only place Claude Code reads them from on Linux).
- **`claude-guarded`.** A launcher that starts Claude Code inside a
  bubblewrap sandbox configured from `~/.config/claude-guard/`.

Source is Bash, a few small Node.js scripts and JSON. There are no package
manager files and no build step.

A sibling project, **pi-dockerized** (`solo-guard` branch), does the same
for the Pi agent. The two aim at the same behaviour; see
[docs/blueprint/PARITY.md](docs/blueprint/PARITY.md) for the state of each
part, [DIVERT.md](DIVERT.md) for the intended differences and
[docs/ROADMAP-v0.1.0.md](docs/ROADMAP-v0.1.0.md) for the path to the first
release.

## Repository map

| Path | What it is |
|---|---|
| `install.sh` | installer, always run as the user: `install` (renders and self-tests a stage, then calls `sudo install-system.sh`), `check`, `uninstall`, `user` (the launcher's user side), `--print-auto-conf` |
| `install-system.sh` | the root step alone (R-27): copies the stage's closed file list, checks the small config files, writes the manifests, swaps the guard dir with `mv --exchange`; runs nothing from the stage |
| `autoinstall.sh` | guided install + user + `claude-guarded --check` (prerequisites, questions, floor-change confirmation, `--dry-run`); `--diff` reports the config against the launcher's defaults |
| `scripts/refresh-policies.sh` | three-way merge of the vendored rule sets with a newer `opencode-policy` release (`scripts/policy-merge.mjs`, base in `policies/.upstream-version`) |
| `bin/claude-guarded` | the sandbox launcher (sourceable: `main` runs only when executed) |
| `bin/claude-guarded-e2e` | end-to-end check the launcher runs inside the sandbox |
| `hooks/claude-guard-bash.sh` | `PreToolUse` hook for Bash |
| `hooks/claude-guard-file.sh` | `PreToolUse` hook for file tools and the local paths of LSP/Artifact/WebFetch/MCP calls |
| `hooks/guard-log.sh` | verdict and audit-log helpers sourced by both hooks |
| `hooks/guard-eval.js` | evaluator of the vendored patterns |
| `hooks/guard-audit.js` | audit-log reader (`claude-guarded --audit`) |
| `policies/` | vendored pattern sets, local `allow-patterns.json`, `VERSION` ([policies/README.md](policies/README.md)) |
| `config/managed-settings.json` | template of the managed policy |
| `config/session-rules.md` | session rules, installed as `/etc/claude-code/CLAUDE.md` |
| `lib/render-managed-settings.js` | renders the template per mode and install flags |
| `lib/ui-lib.sh` | output helpers (sourced; not executable) |
| `share/config.example` | the user config template |
| `tests/` | test suites, shared helpers (`tests/lib/`) and corpora (`tests/fixtures/`) |
| `scripts/import-pi-corpus.mjs` | builds the shared corpus from a pi-dockerized checkout (reads its JSON only) |
| `docs/` | user guides, threat model, guard rules, architecture blueprint, roadmap |
| `DIVERT.md` | intended divergences from pi-dockerized (install modes first) |
| `VERSION`, `CHANGELOG.md` | the release number (installed with the guard) and the release notes |

Where to read more:

| Question | Document |
|---|---|
| How is it built, function by function? | [docs/ARCHITECTURE_BLUEPRINT.md](docs/ARCHITECTURE_BLUEPRINT.md) and `docs/blueprint/` |
| What do the hooks refuse or ask about? | [docs/POLICY.md](docs/POLICY.md) |
| Which threats are covered, with which tests? | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) |
| How must a hook change be made? | [docs/GUARD-RULES.md](docs/GUARD-RULES.md) |
| How do users install and configure it? | [docs/INSTALL.md](docs/INSTALL.md), [docs/CLAUDE-GUARDED.md](docs/CLAUDE-GUARDED.md) |
| Known blind spots and open review items | [docs/blueprint/RISKS.md](docs/blueprint/RISKS.md) |

## Build, test, lint

```bash
# Syntax
for f in install.sh install-system.sh autoinstall.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh scripts/*.sh tests/*.sh tests/lib/*.sh; do bash -n "$f"; done
node --check hooks/guard-eval.js
node --check hooks/guard-audit.js
node --check lib/render-managed-settings.js
for f in tests/*.mjs tests/lib/*.mjs scripts/*.mjs; do node --check "$f"; done

# ShellCheck (/usr/bin/shellcheck, else uvx --from shellcheck-py shellcheck)
shellcheck -x -S warning install.sh install-system.sh autoinstall.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh scripts/*.sh tests/*.sh tests/lib/*.sh

# Tests (Node.js 22+)
bash tests/run-all.sh                       # every suite
bash tests/run-all.sh --verbose             # ...and list the known gaps (XFAIL)
node tests/claude-guard.test.mjs            # one suite
CLAUDE_GUARD_TEST_SANDBOX=1 bash tests/claude-guarded.test.sh   # launcher checks inside a real sandbox

# Staged install, no root, nothing in /opt or /etc
./install.sh install --staging --root /tmp/claude-guard-stage
./install.sh check --staging --root /tmp/claude-guard-stage
```

Installing for real: `./install.sh install` as the user, from the toolbox
Claude Code runs in; it calls `sudo` for `install-system.sh` alone. An agent
never has root (and a `claude-guarded` session refuses the real install);
leave that step to the user.

CI (`.github/workflows/ci.yml`, actions pinned by SHA) runs the syntax
checks, ShellCheck, every suite, a real-sandbox job and four hook suites
(`claude-guard`, `guard-failure-modes`, `guard-audit`,
`guard-bypass-corpus`) in a container without `jq` or `python3`.

## Code style

- **Language:** everything is English: comments, messages, docs, commit
  messages.
- **Shebangs and modes:**
  - Executable scripts start with `#!/bin/bash` and `set -e`; the test
    suites use `set -u` instead (a failed check is counted, not fatal), and
    `bin/claude-guarded-e2e` and `install-system.sh` use `#!/bin/bash -p`
    (`set -u`, `set -eu`).
  - `lib/*.sh` and `hooks/guard-log.sh` are sourced and must **not** use
    `set -e`.
  - The hooks use `#!/bin/bash -p` and `set -u`, and exit 2 explicitly on
    every failure path. A hook that crashes with any other code fails open.
    Exit 0 counts only after `VERDICT_REACHED=true`.
- **Hook verdicts:**
  - Refuse with `deny "reason"` (the rule is the calling line),
    `deny_reason "reason" rule-name` or `deny_policy id reason`.
  - Ask with `ask_later rule "reason"` (or `refuse_in_strict`), never by
    printing JSON.
- **Installer:** `install.sh` resolves `REPO_ROOT` from
  `readlink -f "${BASH_SOURCE[0]}"`, sources `lib/ui-lib.sh`, and prints
  only through `print_*` (never raw ANSI). `install-system.sh` is
  self-contained (`#!/bin/bash -p`, `set -eu`, `PATH=/usr/bin:/bin`, no
  sourced file): it is the only code that runs as root.
- **Naming:** kebab-case scripts, snake_case functions, UPPER_SNAKE
  constants and global arrays, lower_snake locals. Environment flags are
  `CLAUDE_GUARD_*`.
- **Bash hygiene:** always quote expansions, use `$()`, declare and assign
  separately (SC2155), `read -r`, arrays instead of delimited strings.
- **Docs:** keep every Markdown file under 500 lines. Split into `docs/`
  and link rather than grow a file.

## Security invariants (do not break)

- **Root-owned guard.** The policy lives in the managed scope
  (`/etc/claude-code/`) and the guard in `/opt/claude-guard/`. Everything
  installed is root-owned and not group/other-writable, nor is any
  directory above the guard dir. Nothing but what `install-system.sh`
  writes may live in the guard dir (the launcher compares it with the
  manifest).
- **Minimal root step (R-27).** Root runs `install-system.sh` alone: it
  reads the stage with the stage owner's privileges (`setpriv`), copies only
  its closed `GUARD_FILES` list (kept in step with `install.sh`'s stage by
  `guard-install.test.sh`), runs nothing from the stage or the repository,
  and writes the manifests itself. Rendering, Node and the self-test run as
  the user.
- **Fail closed.** Hooks exit 2 on anything they cannot evaluate; both
  matchers carry `onFailure: "block"`. They run tools only from
  `./hook-path` (`/usr/bin:/bin`), read the mode from `./policy-mode`, and
  unset startup/preload variables. The evaluator runs under `timeout`
  (15 s). Commands over 64 KiB are denied.
- **Allow rules are narrow.** An allow rule exempts only the text it
  matches, never a chained or substituted command.
- **Keep Claude Code's own features working.**
  - The scratchpad, plan files and auto memory stay writable for the file
    tools, also under strict.
  - `settings.json` and `.mcp.json` are asked about (refused in strict).
  - `settings.local.json`, skills, agents, commands, hooks, rules and
    `CLAUDE.md` under `~/.claude` stay refused.
- **Refusals need tests.** A new refusal needs its still-allowed neighbour
  in the tests, and a new data shape needs adversarial cases. Under strict,
  what is not refused is asked about, never allowed silently.
- **Everything is logged.** Every refusal and question goes through
  `guard-log.sh`. Logging never changes a verdict and never follows a
  symlink.
- **Launcher.**
  - `claude-guarded` fails closed (exit 5) on any integrity problem,
    rebuilds the environment from nothing, and only tightens the installed
    policy.
  - Never mount the home, `~/.config`, credential stores, `~/.claude` as a
    whole, `/run/host` or `/run/user`. Extend
    `protected_source`/`persistence_target`/`env_key_forbidden` instead of
    special-casing callers.
  - Tests never start a sandbox unless `CLAUDE_GUARD_TEST_SANDBOX=1`.
- **Versions and policy data.** Bump `CLAUDE_GUARD_VERSION` in a hook whose
  behaviour changes. Prefer `policies/allow-patterns.json` or a policy mode
  over editing the vendored `policies/*.json`. Read
  [docs/GUARD-RULES.md](docs/GUARD-RULES.md) before changing the hooks.
- **No bypass switches.** `disableBypassPermissionsMode: disable` is always
  set; never set `disableAllHooks`. Remote flows (git over SSH, registries,
  remote MCP) stay allowed in every mode.

## Parity with pi-dockerized

When you change launcher or hook logic, check whether it is `[CORE]`
(should match pi-dockerized), `[AGENT-SPECIFIC]` (Claude-only) or a
`[PARITY-CHECK]` item. Record the decision in
[docs/blueprint/PARITY.md](docs/blueprint/PARITY.md); a difference kept on
purpose also needs an entry in [DIVERT.md](DIVERT.md).

The **shared corpus** (`tests/fixtures/shared-corpus.json`) is the behaviour
contract between the two guards. Refresh it from a pi-dockerized checkout
with `node scripts/import-pi-corpus.mjs <checkout>`, never by hand. Every
case where claude-guard differs is listed in
`tests/fixtures/shared-corpus-xfail.json` with its roadmap step or DIVERT id;
`GUARD_SHARED_CORPUS_BASELINE=<file> node tests/guard-shared-corpus.test.mjs`
writes the failing cases for triage after a refresh. The older everyday
corpus (`tests/fixtures/everyday-corpus.json`, Pi guard 15) stays as a
regression suite.

## Working inside a guarded session

Your harness may itself run under this guard (or pi-dockerized's). Then the
**installed** hooks judge your own commands. Text that names an attack (a
test input, a patch that adds a rule) can be refused when it travels
through a shell command:

- Edit files with your harness's file-edit tools, not with shell heredocs,
  `sed -i` or `python - <<EOF` scripts.
- Put test inputs and helper scripts in files and pass their paths as
  arguments.
- Do not try to work around a refusal. Report its rule id (`[bash-v25:L…]`,
  `policy/<id>`) to the user.

## Commits and secrets

- **Never commit:** `.env`, `.credentials.json`, `*.pem`, `*.key` or
  credentials. Never read them either.
- **Scan with gitleaks, always with `--redact`:**
  - before every commit: `gitleaks git --pre-commit --staged --redact`;
  - before a push: `gitleaks git --redact -v`.
- **A finding blocks the commit.** Remove the secret. If it was already
  committed, it must be rotated and the user told: rewriting history is
  their decision. Never silence a finding (`.gitleaksignore`,
  `gitleaks:allow`) without the user's confirmation.
- **Ask first.** Commit or push only when asked. `git push` and
  `git rebase` need the user's approval.
