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
| [docs/POLICY.md](docs/POLICY.md) | what the hooks refuse and ask about, policy modes |
| [docs/CLAUDE-GUARDED.md](docs/CLAUDE-GUARDED.md) | the sandbox launcher: what it hides, configuration, secrets |
| [docs/blueprint/RISKS.md](docs/blueprint/RISKS.md) | blind spots and open review items found by the architecture review |
| [docs/GUARD-RULES.md](docs/GUARD-RULES.md) | rules for changing the guard, adding an attack, PR checklist |
| [policies/README.md](policies/README.md) | vendored pattern data, local changes, license |

## What is enforced

- **Managed policy out of the session's reach.** Hooks (with `onFailure:
  block`: a hook that is killed or times out refuses the call), deny rules,
  pinned startup variables and the policy mode live in
  `/etc/claude-code/managed-settings.json` (highest precedence; project and
  user settings cannot relax them). Only managed hooks run by default.
- **Root-owned guard.** Hooks, evaluator, policy data, `hook-path`,
  `policy-mode` and `homes` are installed root-owned in `/opt/claude-guard/`
  (and denied to Bash writes and the Edit tool); `./install.sh check`
  verifies them byte for byte, their ownership and every directory above
  them, and runs smoke tests.
- **Fail-closed hooks.** `PreToolUse` hooks for Bash, every file tool and
  the tools that take paths of their own (LSP, Artifact, WebFetch, every
  MCP tool: a secret handed to one is refused, a path outside the project
  is asked about)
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
  remote MCP); a plain `git push` asks for confirmation.
- **Destructive and persistent actions are asked about.** A recursive
  delete of the project, the home or what lies outside it, discarding git
  work or history, shredding, overwriting an existing `.env`, pruning
  containers, a project MCP server (`.mcp.json`, `claude mcp add`), Claude's
  `settings.json` and a download piped into a shell need the user's
  confirmation in balanced/none and are refused in strict. The hooks ask;
  the managed policy carries no ask rule of its own.
- **Strict is for repositories you do not trust.** It refuses what the
  other modes refuse or ask about (except `git push`, `git rebase` and a
  path outside the project handed to an artifact or MCP tool, still asked
  about), and uploads of local data (request
  bodies and files with `curl`/`wget`, `nc`, `scp`/`rsync` to a remote,
  cloud copy tools); every other command, write to the project, artifact,
  web fetch and MCP call is confirmed by the user, with no mode that skips
  the question (`disableBypassPermissionsMode`). Reads stay free.
- **An audit log.** Every refusal and question is one JSON line in
  `~/.local/state/claude-guard/audit.jsonl` with the rule that decided,
  credentials redacted; `claude-guarded --audit` summarizes it by rule and
  exports the false positives as test cases.
- **Programs and files, not words.** The bash hook judges the program a
  command runs and the files it names (quote-aware); naming a secret or a
  dangerous program in a commit message, a heredoc written to a file or a
  grep pattern is text; the same text piped to a shell is a command.
- **Git hardening.** `git clean -f`, `git reset --hard` and forced,
  mirroring, pruning or deleting pushes are refused in every session and
  spelling (pinned in `/opt/claude-guard/system.conf`; relaxable to a
  confirmation only on an install made with `--git-hardening-optional`).
- **Optional OS boundary (`claude-guarded`).** Starts Claude Code in a
  bubblewrap sandbox: empty tmpfs home, hidden `/run`, `/tmp` and host home,
  an environment rebuilt from the env file and the `env.pass` names only,
  `~/.claude` read-only except runtime state, read-only `.git`, the
  project's dotenv files masked (secrets reach programs through the
  environment), no capabilities. Before every start it checks the install's ownership and
  manifests and runs a hook self-test; it never starts on a failure. The
  session policy may be stricter than the installed mode, never weaker.
  `bwrap` and `timeout` run from the absolute paths found before the
  session's `PATH` applies, with exactly the rebuilt environment (no
  exported functions); `setting.path` takes absolute entries only, so the
  project never lands on `PATH`.

## Reporting a vulnerability

Open a private security advisory on the repository (GitHub → Security →
Report a vulnerability). Please include the guard versions
(`CLAUDE_GUARD_VERSION` in `hooks/claude-guard-bash.sh` and
`hooks/claude-guard-file.sh`, or the `bash-vNN`/`file-vNN` of a refusal
message), the policy mode and
a minimal payload. A bypass is best reported as a corpus case
(`tests/fixtures/guard-corpus.json`).
