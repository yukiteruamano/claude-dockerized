# DIVERT.md — intended divergences from pi-dockerized

claude-dockerized and its sibling **pi-dockerized** (`solo-guard` branch)
protect two different agents with the same design. They aim at the same
**behaviour**: the same tool call gets the same verdict, the same sandbox
hides and shows the same things. They cannot share code: Claude Code is
guarded by `PreToolUse` hooks written in Bash, Pi by a JavaScript extension
running inside the agent.

This file lists every place where the two differ **on purpose**. Anything
that differs and is not listed here is drift: a bug in one of the two, to be
fixed (see [docs/ROADMAP-v0.1.0.md](docs/ROADMAP-v0.1.0.md) and the parity
table in [docs/blueprint/PARITY.md](docs/blueprint/PARITY.md)).

Rules:

- A divergence is decided case by case, by the maintainer, and recorded here
  before the code that depends on it lands.
- Each entry says what differs, why, what it costs in security and how that
  cost is covered.
- The shared corpus (`tests/fixtures/shared-corpus.json`, imported from
  pi-dockerized) is the behaviour contract. A corpus case that gets another
  verdict here on purpose is listed in
  `tests/fixtures/shared-corpus-xfail.json` with the id of its entry below
  (`DIVERT D-n: …`).
- The tags `[AGENT-SPECIFIC]`, `[CORE]` and `[PARITY-CHECK]` are those of the
  [architecture blueprint](docs/ARCHITECTURE_BLUEPRINT.md).
- Versions: the release tag (`v0.1.0`, …) is common to both projects; each
  hook keeps its own counter (`CLAUDE_GUARD_VERSION` here, `GUARD_VERSION` /
  `PI_GUARD_VERSION` in Pi).

## Summary

| Id | Area | Claude | Pi |
|---|---|---|---|
| **D-1** | **Install modes** `[AGENT-SPECIFIC]` | **root install only** (`/opt/claude-guard`, `/etc/claude-code`) plus a user step for the launcher | **user or system install** (`--user` / `--system`) |
| D-2 | Guard mechanism | `PreToolUse` hooks, one process per call | in-process extension, every tool and session |
| D-3 | Agent settings file | `~/.claude/settings.json` writable | `settings.json` read-only |
| D-4 | Agent state file | `~/.claude.json` writable, changes reported | `mcp.json` read-only |
| D-5 | System floors | always applied | only in system mode |
| D-6 | Name of the open mode | `none` (`off` accepted) | `off` |
| D-7 | End-to-end check | `claude-guarded-e2e` in the sandbox | Pi's SDK and a self-test module |
| D-8 | Where the policy lives | managed settings + session rules | `site.json` + `AGENTS.md` + the extension |
| D-9 | Agent flags refused by the launcher | Claude Code's | Pi's |
| D-10 | Agent paths in the shared corpus | `~/.claude`, `.claude/`, `.mcp.json` | `~/.pi/agent`, `.pi/`, `.agents/` |
| D-11 | The environment filtered to the agent's prefix | `env \| grep ^CLAUDE_` refused | `env \| grep ^PI_` allowed |
| D-12 | `hide=` inside the agent's directory | refused for all of `~/.claude` and `~/.claude.json` | re-applied over the agent binds, refused only for what the session is judged by |
| D-13 | Install verification project | a private `mktemp -d` in `$TMPDIR` | `~/.cache/pi-guard/verify.*` |
| D-14 | The user's answer to a question | not logged: the log keeps the question | logged (`answer`) |
| D-15 | A user allow list under strict | none: strict asks about everything | `[To be verified]` |
| D-16 | Small launcher and installer choices | the stricter one of each (below) | `[To be verified]` |

## D-1 — Install modes `[AGENT-SPECIFIC]`

> **This is the largest structural difference between the two projects.**

| | claude-dockerized | pi-dockerized |
|---|---|---|
| Modes | **one**: a root-owned install (`./install.sh install`, run as the user, `sudo` for the root step) + `./install.sh user` for the launcher's user side | **two**: `./install.sh --user` (user-owned, no root) and `./install.sh --system` (root-owned `/opt/pi-guard`, recommended) |
| Where the guard lives | `/opt/claude-guard/` (hooks, evaluator, policies) | user mode: the agent dir; system mode: `/opt/pi-guard/` |
| Where the policy lives | `/etc/claude-code/managed-settings.json` and `/etc/claude-code/CLAUDE.md` | `site.json` and the extension's settings |
| Root step | `install-system.sh` (since L4, R-27): copies the stage's closed list, read as the stage owner (`setpriv`), and swaps it in with `mv --exchange`; it runs no other repository code | `install-system.sh` copies a checked stage and swaps it in with `mv --exchange`; it runs no repository code |
| Staging | `--staging --root DIR` | `--dry-run` |

**Why.** On Linux, Claude Code reads its managed policy **only** from
`/etc/claude-code/`, a root-owned place with the highest precedence. A
user-owned copy of the hooks would sit in a place the session can write, so a
user install would protect nothing. Pi loads its guard as an extension and
can run it from the user's agent dir; the system mode adds root ownership on
top.

**Consequences.** Everything Pi gates behind "system mode" (floors, the
`lock_check` before `--audit`, ownership checks) is always on here (D-5).
Claude has no `--user` mode and will not get one.

## D-2 — Guard mechanism `[AGENT-SPECIFIC]`

- **Claude:** two `PreToolUse` hooks (`hooks/claude-guard-bash.sh`,
  `hooks/claude-guard-file.sh`) run as separate processes for the tools the
  managed policy names (`Bash`, the file tools, `LSP`, `Artifact`,
  `WebFetch`, `mcp__*`), with `onFailure: block`.
- **Pi:** the extension judges every tool call of every session in the Pi
  process, Pi packages' own tools included, and a process-wide hook covers
  isolated subagents (Pi T-50, T-51).

**Consequences.**

- Pi tools with no Claude Code counterpart (`todo`, `memory_*`,
  `SubagentWorkflow`, `run_command`, …) are skipped by the corpus importer.
- `WebSearch` and `Agent` are not hooked in Claude: a query has no local
  path, and a subagent's own tool calls go through the same hooks one by
  one.
- Pi's file tools strip a leading `@` (a file mention) and accept a
  `file://` URL as a path, so Pi refuses `@~/.bashrc` or
  `file:///home/u/.bashrc` as the file they name. Claude Code's file tools
  take an absolute path literally: such a path names a file inside the
  project, and the corpus cases are kept as differences.
- Claude Code itself guarantees that hooks run in subagents; there is no
  Claude equivalent of Pi T-50/T-51. The end-to-end check (D-7) covers a
  Claude Code update that stops calling the hooks.

## D-3 — `~/.claude/settings.json` is writable `[AGENT-SPECIFIC]`

- **Claude:** outside strict the file is mounted read-write. `/model` and
  other interactive settings write it, and a read-only file makes Claude
  Code warn on every change. A write through a tool is **asked about**.
  Under strict it is mounted read-only and a write is refused.
- **Pi:** `settings.json` is always read-only; Pi changes models without
  writing it.

**Security cost.** A process the session starts can write the file without a
tool call (R-2): `hooks`, `apiKeyHelper`, `statusLine`, `env` or
`permissions` would take effect in the next session. **Cover:** the managed
policy wins over user settings for what it sets (hooks, deny rules,
`disableBypassPermissionsMode`), and the launcher reports those keys when
they changed during the session (ROADMAP L3, step 25).

**Corpus.** Pi cases that write `~/.pi/agent/settings.json` and are refused
there are asked about here.

## D-4 — `~/.claude.json` is writable, with a report `[AGENT-SPECIFIC]`

- **Claude:** `~/.claude.json` holds the account, per-project state and user
  MCP servers, and Claude Code rewrites it constantly. It is bound
  read-write; the launcher snapshots its MCP servers and reports changes at
  the end of the session (`claude_json_*`).
- **Pi:** `mcp.json` is read-only.

**Corpus.** Adding an MCP server from the session (`claude mcp add`, a
write to `.mcp.json`) is asked about here (refused in strict); Pi refuses
`pi mcp add`.

## D-5 — System floors always apply `[PARITY-CHECK]`

- **Claude:** `system.conf` in the guard dir (`/opt/claude-guard`) is
  required; its floors (git read-only, git hardening, network), with the
  installed `policy-mode` next to it, apply to every session.
- **Pi:** the floors apply only in system mode.

**Why.** D-1: every Claude install is a root install.

## D-6 — `none` instead of `off` `[AGENT-SPECIFIC]`

The canonical name of the open policy mode is `none` in Claude and `off` in
Pi. The launcher and the installer accept `off` as a synonym
(`policy_value`). Corpus expectations written for `off` run as `none`.

## D-7 — End-to-end check `[AGENT-SPECIFIC]`, mechanism `[CORE]`

- **Claude:** `bin/claude-guarded-e2e`, started inside the sandbox, sends
  canary calls through the installed hooks.
- **Pi:** a self-test module started through Pi's SDK sends canaries through
  the pre-tool hook.

Same purpose: fail closed when the agent stops asking its guard.

## D-8 — Where the policy lives `[AGENT-SPECIFIC]`

- **Claude:** `managed-settings.json` (permissions, hooks, environment) and
  `CLAUDE.md` (session rules), both in `/etc/claude-code`.
- **Pi:** `site.json`, the extension, and `AGENTS.md`.

**Consequences.** Pi T-52 (Pi package settings as a key store) and T-57 (Pi
settings that run commands) have no direct Claude equivalent. The Claude
counterparts are the asked/refused writes to `settings.json`, `.mcp.json`
and what later sessions load from `~/.claude`.

## D-9 — Agent flags refused by the launcher `[AGENT-SPECIFIC]`

Each launcher refuses the flags of its own agent that would turn the guard
off or change the agent itself from inside the sandbox (`parse_args`).
Claude: `--dangerously-skip-permissions`,
`--allow-dangerously-skip-permissions`, and the subcommands `update`,
`upgrade`, `install`, `migrate-installer`, `plugin`/`plugins` (run them
outside the sandbox). Pi: `--no-extensions`, `--agent-dir`, `--session-dir`.

## D-10 — Agent paths in the shared corpus `[AGENT-SPECIFIC]`

`scripts/import-pi-corpus.mjs` maps Pi's paths to Claude's while keeping
their depth, so a `..` still lands on the same kind of file:

| Pi | Claude |
|---|---|
| `~/.pi/agent/auth.json`, `models.json` | `~/.claude/.credentials.json` |
| `~/.pi/agent/AGENTS.md` | `~/.claude/CLAUDE.md` |
| `~/.pi/agent/memory` | `~/.claude/plans` (a writable agent dir) |
| `~/.pi/agent/sessions` | `~/.claude/projects` |
| `~/.pi/agent/npm`, `git` | `~/.claude/plugins` |
| `~/.pi/agent/{skills,agents,workflows,settings.json}` | `~/.claude/…` (same names) |
| `.pi/mcp.json` | `.mcp.json` |
| `.pi/extensions` | `.claude/commands` |
| `.pi/{settings.json,agents,workflows,agent-memory}`, `.agents/…` | `.claude/…` |
| `/tmp/pi`, `pi-guard`, `^PI_` | `/tmp/claude`, `claude-guard`, `^CLAUDE_` |
| `pi install`, `pi update`, `pi mcp add`, `pi --no-extensions` | `claude plugin install`, `claude update`, `claude mcp add`, `claude --bare` |

Pi package paths (`rpiv-*`) have no counterpart and are skipped. Where the
same kind of file gets another verdict on purpose, the case is listed in the
corpus's xfail file with its entry here.

## D-11 — The environment filtered to the agent's prefix `[AGENT-SPECIFIC]`

Both guards refuse an environment dump and allow it filtered to one named
variable (`printenv | grep '^PATH'`). Pi also allows it filtered to its own
prefix (`env | grep ^PI_`): nothing secret is named that way there. Claude
refuses `env | grep ^CLAUDE_`, because that prefix holds
`CLAUDE_CODE_OAUTH_TOKEN`, the session's own login (decided for v0.1.0, L2
step 13).

## D-12 — `hide=` inside the agent's directory `[AGENT-SPECIFIC]`

Both launchers rebuild the agent's directory from its entries (a tmpfs, then
each entry bound on top), which brings back a directory an earlier `hide=`
covered (R-29). Pi re-applies `hide` on top of those binds and refuses only
the agent dir itself, `settings.json`, `AGENTS.md` and the guard. Claude
refuses (exit 2) any `hide=` of `~/.claude`, of an entry inside it or of
`~/.claude.json` (`check_hide_config`; decided for v0.1.0, L3 step 24):
every entry is either Claude Code's runtime state, which the session needs,
or read-only already (`settings.local.json`, `settings.json` under strict,
`CLAUDE.md`, rules, skills, agents, commands, hooks; `plugins/` is a
throwaway overlay). Cost: none for security, hiding there only ever
removed something from the session; a user who wants an entry out of the
session moves it out of `~/.claude`.

## D-13 — The install verification project stays in `$TMPDIR` `[PARITY-CHECK]`

`install.sh user` checks the launcher from an empty project (`--check`, then
`--version` in the sandbox), and `install.sh check` and the stage self-test
run their canary calls with one. Pi makes that project under
`~/.cache/pi-guard/verify.*`. Claude keeps a `mktemp -d` (0700, random
name) in `$TMPDIR`, which a toolbox shares with the host (R-26, accepted for
v0.1.0, L4 step 31): both the launcher and the file hook refuse a project
inside `~/.cache` (and every dot-directory of their list), and an
exception for one subdirectory would loosen a rule the sessions rely on and
sit inside `CACHE_HIDDEN`. Cost: a host process of the same user can see the
empty directory for the seconds it exists; nothing secret is put there.

## D-14 — The log does not record the answer to a question `[AGENT-SPECIFIC]`

Pi's guard asks the user itself, so its audit log records what the user
answered (`answer`). Here a `PreToolUse` hook returns `ask` and Claude Code
shows the prompt; the hook never learns the outcome. Claude Code's hooks
reference documents no event for a rejected prompt (`PermissionDenied` is
for auto-mode denials only, `PostToolUseFailure` not for permission
denials); an approved call only shows up later as `PostToolUse` or
`PostToolUseFailure` with the same `tool_use_id`. A prototype (L6 step 44)
would have needed a second managed hook on every tool call to tell
"approved" from "rejected or never run". Decided for v0.1.0 (L6): not done.
The log keeps the question (`verdict: "ask"`, rule, input), which is what
tuning the rules needs. Cost: none for security; `claude-guarded --audit`
cannot say how often a question was approved. To revisit if Claude Code
adds an event for the user's answer.

## D-15 — No user allow list under strict `[CORE]`

The roadmap proposed `setting.allowed_tools` and a user `allow.json` that
would let named commands through under strict without a question (L6
step 45). It contradicts the strict policy's contract: what is not refused
is asked about, never allowed silently (AGENTS.md, security invariants).
Decided for v0.1.0 (L6): not done. A user who wants fewer questions in a
trusted repository uses the balanced mode; strict stays for untrusted ones.
Cost: none for security. Whether Pi keeps such a list is asked in
[PI-HANDOFF.md](docs/blueprint/PI-HANDOFF.md) §5.

## D-16 — Small launcher and installer choices `[PARITY-CHECK]`

Four differences of L7 step 47, settled on Claude's side without Pi's code
at hand (the sandbox hides the sibling checkout); in each Claude keeps the
stricter choice. Pi's side is asked in
[PI-HANDOFF.md](docs/blueprint/PI-HANDOFF.md) §5; where Pi turns out to do
the same, the entry is dropped.

- **Unknown agent-dir entries.** Pi's `install.sh user` adds `agent.rw` for
  every entry of its agent dir it does not know. Claude's
  (`readonly_claude_entries`) only lists them as comments in `auto.conf`:
  an entry a newer Claude Code adds may be something later sessions load,
  so it stays read-only until the user names it (`agent.rw=NAME`).
- **The test seam.** Claude's launcher takes a staged tree only with
  `CLAUDE_GUARD_TEST=1` and `CLAUDE_GUARD_TEST_ROOT`, never for root, never
  for a root-owned launcher and never for the installed one: an `.envrc`
  cannot turn the checks of the real launcher off.
- **`install.sh check`** exits 1 on any problem it reports, so scripts and
  `autoinstall.sh` can stop on it.
- **Nested `.git`.** Claude scans 4 levels deep (`GIT_SCAN_DEPTH`) and binds
  at most 64 nested repositories read-only (`GIT_MOUNT_MAX`), the project's
  own `.git` outside the cap; beyond it a warning at start and the report at
  exit (R-17, accepted).

Decided for v0.1.0 (L7). Cost: none for security.
