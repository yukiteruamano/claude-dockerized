# CLAUDE.md — claude-dockerized

@AGENTS.md

The import above holds the project overview, repository map, commands, code
style and security invariants. This file adds what matters when **Claude
Code** works on this repository.

## You are working on your own guard

This repository builds the guard that judges Claude Code's tool calls. On
this machine an installed copy (`/opt/claude-guard`, `/etc/claude-code`) is
usually active, and sessions often run inside `claude-guarded`
(`CLAUDE_GUARDED=1`). Four consequences:

- **The installed copy judges your session, not the working tree.** It may
  be older or newer than the code you are editing. Compare with
  `grep CLAUDE_GUARD_VERSION hooks/*.sh` (repo) and the version in a
  refusal message (`[bash-v25:L…]`).
- **Edit with the Edit and Write tools.** Shell heredocs,
  `python3 - <<'EOF'` patches and `sed -i` expressions that contain attack
  text are judged as code and refused. Write test inputs and helper scripts
  to the scratchpad with Write and pass their paths as arguments.
- **You cannot install.** The root step needs `sudo`, which a session never
  has (and `install.sh install` refuses inside `claude-guarded`). When a
  change must be installed to take effect, tell the user to run
  `./install.sh install` (as themselves, from the toolbox, outside the
  session) or `./autoinstall.sh`.
- **ShellCheck file by file.** One `shellcheck` call over every script was
  killed (SIGKILL) inside the sandbox; one call per file passes.

## Quirks inside a `claude-guarded` session

- **The full suite is slow.** `bash tests/run-all.sh` takes more than ten
  minutes in the sandbox (about 0.3 s per hook call). Run it in the
  background and do not pipe it through `tail` (that hides the exit code).
  Run a single suite while iterating.
- **ShellCheck is `/usr/bin/shellcheck`** in the reference image. Through
  uvx (the fallback) it fails with "Read-only file system" (uv's tool
  dir is a read-only mount). Prefix it with `UV_TOOL_DIR=<scratchpad>/uvtools`.
- **`./install.sh check` misreports ownership.** Inside the sandbox it
  reports every installed file as "not owned by root (uid 65534)". That is
  the sandbox's uid mapping, not a finding; it must run outside.
- **Stage test homes under `/tmp`, not the scratchpad.** A staged home under
  `/tmp/claude-<uid>` fails the launcher's self-test, because the file hook
  allows writes there.
- **A replaced `resolv.conf` is copied, not bound.** When the host
  rewrites `/etc/resolv.conf` after the toolbox started, bwrap could not
  bind it and every sandbox start failed; since L3 the launcher binds a
  copy (`bind_host_file`), and only a copy that fails leaves the file out,
  with a warning (R-30 in [docs/blueprint/RISKS.md](docs/blueprint/RISKS.md)).
- **Hidden directories are expected.** The sandbox hides the real home,
  `/run` and the sibling repo checkout. A missing file is usually the
  sandbox's design, not a bug. `claude-guarded --check` (run by the user)
  lists what a session will not find.

## Where to look

| To understand… | Read |
|---|---|
| the lifecycle from `claude-guarded` to cleanup | [docs/ARCHITECTURE_BLUEPRINT.md](docs/ARCHITECTURE_BLUEPRINT.md) |
| the launcher's config, preflight and paths | [docs/blueprint/LAUNCHER.md](docs/blueprint/LAUNCHER.md) |
| the `bwrap` command, mounts, environment and signals | [docs/blueprint/SANDBOX.md](docs/blueprint/SANDBOX.md) |
| SSH/GnuPG/passwd workarounds, read-only `.git`, dotenv masking | [docs/blueprint/SANDBOX-EXTRAS.md](docs/blueprint/SANDBOX-EXTRAS.md) |
| the installer and the managed policy | [docs/blueprint/INSTALL-LAYER.md](docs/blueprint/INSTALL-LAYER.md) |
| the hooks, phase by phase | [docs/blueprint/HOOKS.md](docs/blueprint/HOOKS.md), then [docs/GUARD-RULES.md](docs/GUARD-RULES.md) |
| what to keep in sync with pi-dockerized | [docs/blueprint/PARITY.md](docs/blueprint/PARITY.md) |
| what differs from pi-dockerized on purpose | [DIVERT.md](DIVERT.md) |
| the work left before v0.1.0 | [docs/ROADMAP-v0.1.0.md](docs/ROADMAP-v0.1.0.md) |
| known blind spots and open items | [docs/blueprint/RISKS.md](docs/blueprint/RISKS.md) |
| threats and their tests | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) |

To find code, search by function name; the blueprint gives approximate line
numbers. Large files:

- `hooks/claude-guard-bash.sh` (~4000 lines): the scanner `sh_scan`, the
  per-segment judge `judge_segments`, the final verdict at the end of the
  file.
- `bin/claude-guarded` (~3300 lines): `main` is at the end;
  `build_bwrap_args` assembles the sandbox.
- `tests/fixtures/guard-corpus.json` and `everyday-corpus.json` (10k lines
  and more): search them, never read them whole.

## Making a change

1. Read the relevant blueprint part, and [docs/GUARD-RULES.md](docs/GUARD-RULES.md)
   for hook changes.
2. Change the code with Edit. Bump `CLAUDE_GUARD_VERSION` when a hook's
   behaviour changes.
3. Add the test (and its still-allowed neighbour) next to the change: a
   corpus case in `tests/fixtures/guard-corpus.json` or a case in the
   matching suite.
4. Run the affected suite, then the full suite in the background.
5. Update the docs the change touches: [docs/POLICY.md](docs/POLICY.md)
   for user-visible behaviour, [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)
   for threat status, and the blueprint and its parity table for
   structure.
6. Keep every Markdown file under 500 lines and every word in English.
