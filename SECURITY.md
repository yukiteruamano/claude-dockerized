# Security

claude-guard limits what an autonomous coding agent (Claude Code) can do
through its tools on a Linux host or inside a toolbox. It is a **heuristic
policy layer**, not a sandbox: the session runs as your user and can reach
whatever your user can. Treat it as one control among several (Claude Code's
native sandbox, no passwordless privilege escalation, reviewing what the
session changes).

## Documents

| Document | Contents |
| --- | --- |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | scope, assets, adversaries, the threat matrix with status and tests, residual risk |
| [docs/GUARD-RULES.md](docs/GUARD-RULES.md) | rules for changing the guard, adding an attack, PR checklist |
| [policies/README.md](policies/README.md) | vendored pattern data, local changes, license |

## What is enforced

- **Managed policy out of the session's reach.** Hooks, deny/ask rules,
  pinned startup variables and the policy mode live in
  `/etc/claude-code/managed-settings.json` (highest precedence; project and
  user settings cannot relax them). Only managed hooks run by default.
- **Root-owned guard.** Hooks, evaluator, policy data, `hook-path`,
  `policy-mode` and `homes` are installed root-owned in `/opt/claude-guard/`
  (and denied to Bash writes and the Edit tool); `./install.sh check`
  verifies them byte for byte, their ownership and every directory above
  them, and runs smoke tests.
- **Fail-closed hooks.** `PreToolUse` hooks for Bash and every file tool
  block with exit 2 on anything they cannot evaluate, run tools from
  `/usr/bin:/bin` only, and cover secret paths, credential stores,
  environment dumps, cloud metadata, destructive targets, git hooks/config,
  host persistence (shell startup files, autostart, systemd user units,
  cron/`at`), toolbox escapes (also over the host's D-Bus session bus, which
  the managed policy cuts by default) and desktop secret stores, including
  flatpak browser profiles.
- **Write confinement for file tools.** The project, `/tmp/claude`, the
  session scratchpad (`/tmp/claude-<uid>`), plan files and auto memory.
- **Remote flows stay allowed** in every mode (git over SSH, registries,
  remote MCP); `git push` asks for confirmation.

## Reporting a vulnerability

Open a private security advisory on the repository (GitHub → Security →
Report a vulnerability). Please include the guard version
(`CLAUDE_GUARD_VERSION` in `hooks/claude-guard-bash.sh`), the policy mode and
a minimal payload. A bypass is best reported as a corpus case
(`tests/fixtures/guard-corpus.json`).
