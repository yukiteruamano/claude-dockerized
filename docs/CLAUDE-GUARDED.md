# Sandboxed sessions (`claude-guarded`)

The hooks match command text. `claude-guarded` adds an OS boundary: it
starts Claude Code inside a [bubblewrap](https://github.com/containers/bubblewrap)
sandbox (`bwrap`, unprivileged) after checking the guard. It is installed
root-owned with the guard (`/opt/claude-guard/bin/claude-guarded`); the
user side is one command, run as yourself from the shell you start Claude
Code from. How it is built inside is described in
[ARCHITECTURE_BLUEPRINT.md](ARCHITECTURE_BLUEPRINT.md).

```bash
./install.sh user --dry-run       # what would be detected; writes nothing
./install.sh user                 # link, config, env file, auto.conf; then verifies
cd ~/GIT/my-project
claude-guarded --check            # preflight, the sandbox, what this project's tools will find
claude-guarded                    # Claude Code, sandboxed (any claude arguments)
```

Log in with a plain `claude` once before the first sandboxed session.

## What the sandbox adds

| Protection | How |
|---|---|
| Guard integrity | Before every start: every file of `/opt/claude-guard` and `/etc/claude-code` and both directories root-owned and not writable, every directory above them too, SHA-256 manifests written by the root step (`install-system.sh`), hook self-test (exit 5 on any failure). The launcher runs `bwrap`, `timeout`, `node` and every other program of its own from `/usr/bin:/bin`, never from the `PATH` of the shell that starts it (a project's `.envrc` may lead it with a project directory) |
| End-to-end check | Inside the sandbox just built, with the session's environment (`bin/claude-guarded-e2e`): the managed policy wires these hooks, the hooks refuse, ask and allow canary calls as the session's policy says, the home's keys are hidden, Claude Code starts. `--check` always runs it; a session runs it when Claude Code, the guard, the policy or the settings changed since it last passed |
| Clean environment | Rebuilt from nothing: terminal/locale/editor variables, the `env.pass` names, the env file, and toolchain variables (`GOPATH`, `CARGO_HOME`, `XDG_*_HOME`, …) only when they name a directory the sandbox shows. Handed to bubblewrap on a descriptor: no value is on a command line. `TMPDIR` is `/tmp/claude` |
| Private filesystem | tmpfs over the host home, the toolbox home, all of `/run`, `/tmp`, `/var/mnt`, the host's journal and core dumps. Writable: the project, `/tmp`, `~/.npm` and `~/.cache` (see `setting.cache`), the download directories of the toolchain homes (`setting.tool_homes=cache`, the default; the whole home with `rw`), the `config.rw` directories, and Claude Code's runtime state. `hide=` hides a directory or masks a file |
| Claude Code state | `~/.claude` is a tmpfs with each entry bound on top: `settings.local.json`, `CLAUDE.md`, `skills/`, `agents/`, `commands/`, `hooks/`, `rules/`, `output-styles/`, `workflows/`, `keybindings.json` read-only; `plugins/` a temporary overlay (writable in the session, discarded afterwards: `agent.tmp`); `settings.json` read-only under strict; `projects/`, `plans/`, `todos/`, sessions, history and the login writable; `~/.claude.json` writable (changes to MCP servers and allowed tools are reported after the session); changes to the keys of `settings.json` that run commands or grant permissions (`apiKeyHelper`, `statusLine`, `env`, `permissions`, `hooks`, plugins, MCP approvals) are reported too |
| Git metadata | `.git`/`.gitmodules` (nested too, worktrees) read-only; a post-session check of hooks and risky config |
| Reports after a closed terminal | Closing the terminal (or a `kill`) ends the session, not the reports: they are kept in `~/.cache/claude-guard/` and shown by the next start |
| Your own home only | `HOME` must be your passwd home or a home the guard was installed for; the config is always read from `~/.config/claude-guard` (an `XDG_CONFIG_HOME` elsewhere is ignored) and must not be writable by others. A project's `.envrc` cannot hand the launcher a home or a config of its own |
| OpenSSH config | Root's files show as `nobody` in the sandbox and ssh refuses an `Include` it does not trust, so every root-owned file `/etc/ssh/ssh_config` includes is copied to `~/.cache/claude-guard/ssh-config/` and bound read-only over the original: git over SSH works and the system crypto policy still applies |
| No privileges | `no_new_privs`, all capabilities dropped, own PID/IPC/UTS namespaces |
| Dotenv files | The project's dotenv files read as empty (an empty read-only file, so `cat`, a dotenv loader and `git status` work). Secrets reach programs through the environment (the env file, `env.pass`) |
| Policy | The hooks run in the session's mode: `setting.security_policy`/`--policy` may be stricter than the installed mode, never weaker |
| Audit log | `~/.local/state/claude-guard/` is the only part of `~/.local/state` the session writes |

## Configuration and secrets

`install.sh user` writes `~/.config/claude-guard/` (0700):

- **`config`** (from [share/config.example](../share/config.example); yours,
  never rewritten): `key=value` lines. A comment is a line of its own that
  starts with `#`: everything after the `=` is the value, so a `#` later on
  the line is part of it.
- **`env`** (0600): the session's secrets, one `KEY=VALUE` per line
  (`export KEY=VALUE` and one pair of surrounding quotes accepted, nothing
  expanded). They are exported only into the sandbox, never on a command
  line. It must be yours and not writable by group or others (refused, exit
  2); readable by others is only warned about.
- **`auto.conf`** (rewritten by every `install.sh user`): what was detected.
  - The PATH directories under the home (read-only) and the tool roots
    their links point into.
  - The toolchain homes (`mount.tool`: Cargo's, rustup's, Go's, Bun's, uv's,
    the pnpm store). Go is asked (`go env GOPATH`, so a `GOPATH` set with
    `go env -w` counts; `~/.config/go` stays hidden, so `auto.conf` says to
    put `GOPATH` in the env file), as pnpm is for its global packages
    (`pnpm root -g`) and Python for pip's `--user` site-packages (both
    read-only).
  - `config.ro=composer` when composer's global `vendor/bin` is on `PATH`.
  - The version managers that exist (pyenv, nvm, volta, mise, asdf, sdkman:
    read-only) and pipenv's virtualenvs (read-write).
  - The variables `~/.claude.json` references and the exported
    `*_API_KEY`/`*_API_TOKEN`, `ANTHROPIC_*`, `CLAUDE_CODE_*` ones, passed
    **by name**: values are read from the starting shell, never stored.

  `setting.autodetect=false` in `config` skips it.

| Key | Values | Meaning |
|---|---|---|
| `setting.security_policy` | `strict\|balanced\|none` | the session's mode; never below the installed one |
| `setting.git_readonly` | `true\|false` | `.git` read-only (`false` only on an install with `--git-writable`) |
| `setting.git_hardening` | `true\|false` | refuse `git clean -f`, `reset --hard`, forced pushes (`false` only with `--git-hardening-optional`) |
| `setting.network` | `host\|none` | `none` unshares the network (no API access either); an install with `--network-none` forces it |
| `setting.ssh_agent`, `setting.gpg_agent` | `true\|false` | forward the agent sockets (see below) |
| `setting.autoupdate` | `true\|false` | keep the updater's version check on (default off in the sandbox) |
| `setting.env_file` | path | default `~/.config/claude-guard/env` |
| `setting.path` | `PATH` | absolute or `~/` entries only |
| `setting.dotenv` | `mask\|env\|visible` | `mask` (default): read as empty; `env`: also hand `.env`'s `KEY=VALUE` lines to the session, except the names that control the runtime or say where Claude Code connects; `visible`: leave the files to the hooks |
| `setting.tool_homes` | `cache\|ro\|rw` | toolchain homes read-only; with `cache` (default) their download directories (Cargo's `registry/` and `git/`, Go's `pkg/mod`, Bun's `install/cache`, the pnpm store) follow `setting.cache`; `ro` keeps those read-only too; `rw` makes the home writable but for its `bin/`, start-up files and config. Token files are always masked |
| `setting.cache` | `session\|persist` | `~/.cache` and `~/.npm` empty and deleted after each session, or the toolbox's (default `session` under strict, `persist` otherwise) |
| `setting.autodetect` | `true\|false` | read `auto.conf` |
| `env.pass` | NAME | pass a variable of the starting shell (repeatable; passed as is, even a toolchain variable naming a directory the sandbox does not show) |
| `mount.ro`, `mount.rw`, `mount.tool` | path | extra mounts (repeatable); protected places are refused |
| `config.ro`, `config.rw` | name | one directory of `~/.config` (repeatable), token files masked; never one holding logins or run at login, never writable for git, shells, editors or package managers |
| `agent.rw` | entry | a `~/.claude` entry the session may write |
| `agent.tmp` | `plugins` | writable in the session, discarded afterwards |
| `hide` | path | a directory (tmpfs) or a file (masked) |

```ini
# ~/.config/claude-guard/config
# from the starting shell, by name
env.pass=GITHUB_TOKEN
# stricter than the installed mode
setting.security_policy=strict
mount.ro=~/.local/share/uv
# toolchain home: read-only, pkg/mod follows the cache...
mount.tool=~/go
# ...or writable, its bin/ read-only
setting.tool_homes=rw
# ~/.config/composer, auth.json masked
config.ro=composer
# ~/.cache, ~/.npm: empty, deleted after the session
setting.cache=session
hide=~/.cache/private

# ~/.config/claude-guard/env (chmod 600)
ANTHROPIC_API_KEY=sk-ant-...
```

Names that steer the runtime, the shell, git or the sandbox (`LD_*`,
`NODE_OPTIONS`, `PATH`, `HOME`, `PERL5*`, `GIT_CONFIG*`, `GIT_SSH*`,
`*ASKPASS`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_SHELL_PREFIX`,
`CLAUDE_ENV_FILE`, `DISABLE_AUTOUPDATER`, …) and the ones that reach a
session bus or a display (`DBUS_*`, `DISPLAY`, `WAYLAND_DISPLAY`,
`XAUTHORITY`, `XDG_RUNTIME_DIR`) are refused in both. Install-wide floors live in
`/opt/claude-guard/system.conf`.

## Git identity, SSH and GnuPG

`~/.gitconfig` is not mounted: the session gets a synthesized one with
`user.name`, `user.email` and a few harmless keys, never credential helpers,
url rewrites or includes.

- **`setting.ssh_agent=true`** forwards the socket `SSH_AUTH_SOCK` names,
  plus `$HOME/.ssh/known_hosts` read-only. In a toolbox that is the toolbox
  home's, since the session's passwd entry names `$HOME`.
- **`setting.gpg_agent=true`** forwards the GnuPG agent's restricted *extra*
  socket and the public part of the signing key.

Only sockets, never key files. While your keys are loaded, the session can
sign and authenticate with them.

## Use

```bash
claude-guarded [CLAUDE ARGS]      # Claude Code in the current directory (the project)
claude-guarded --policy strict    # one run in a stricter mode
claude-guarded --shell            # bash in the same sandbox, to see what Claude Code sees (no end-to-end check)
claude-guarded --dry-run          # the preflight, then print the bwrap command (no session)
claude-guarded --audit            # what the hooks refused or asked about, by rule
claude-guarded --help-guarded     # the launcher's own usage
```

- The launcher's options come first: the first argument it does not know,
  and everything after it, goes to `claude`.
- `claude update`, `upgrade`, `install`, `migrate-installer` and
  `plugin`/`plugins` change Claude Code itself: run them with a plain
  `claude` outside the sandbox (the launcher refuses them as the first
  argument for `claude`; the binaries are read-only inside).
  `--dangerously-skip-permissions` and
  `--allow-dangerously-skip-permissions` are refused anywhere.
- The project may not be the home, an ancestor of it, one of the home's
  `.claude`, `.config`, `.local`, `.cache`, `.ssh`, `.gnupg`, `.mcp-auth`,
  `.aws`, `.kube` or `.docker` (or anything inside them), a PATH directory
  or the guard's install.
- Only the installed launcher runs: starting another copy (the
  repository's `bin/claude-guarded`) hands over to the installed one.
- Exit codes: `2` configuration error, `5` guard integrity problem or a
  missing prerequisite (`bwrap`, `timeout`, `node` in `/usr/bin:/bin`), `129`
  after a closed terminal (HUP), `143` after a TERM; otherwise Claude Code's
  own status (and `--audit`'s).

## Diagnostics (`--check`)

The sandbox shows only what is mounted, so a tool in a hidden home fails
there without a word. `claude-guarded --check` ends with what the session
will find of the tools the project uses, read from the files it holds
(`go.mod`, `Cargo.toml`, `pyproject.toml`, `package.json`, `*.sh`,
`foundry.toml`, `Dockerfile`, …).

It checks the compiler or interpreter, the package manager, the language
server, and linters and formatters (PHP, Go, Rust, Python, JS/CSS, shell,
Solidity, CMake, Docker, YAML, Markdown, …). For each tool that is on your
`PATH` but hidden it prints the config line that shows it
(`mount.tool=~/.cargo`, `mount.ro=~/.local/share/uv`, `config.ro=composer`,
`agent.rw=NAME` for a `~/.claude` entry).
A pnpm or npm shim counts only when the package it runs is visible too.

It also reports:

- where the dependencies the project downloads end up (kept, thrown away
  with the session, or impossible: a read-only toolchain home), a
  `go.mod` asking for a newer Go than the sandbox's (refused under
  `GOTOOLCHAIN=local`, Fedora's default) and a pinned Rust toolchain that
  is not installed;
- a virtualenv whose interpreter lies outside the mounts;
- an MCP server (`.mcp.json`, `~/.claude.json`) whose command or
  `${VARIABLES}` the session will not have, and the index of one that
  keeps it in the home (qmd's `~/.cache/qmd`);
- the dotenv files that are masked;
- a `HOME` the install did not record (no audit log there: reinstall from
  that toolbox).

It never fails the check and never mounts anything by itself.

## Audit log

Every refusal and every question of the hooks is one JSON line in
`~/.local/state/claude-guard/audit.jsonl` (plain and sandboxed sessions;
rotated at 5 MiB). Each line holds:

- the time, the hook and its version, the policy mode and the verdict;
- the rule that decided: `L<line>` of the hook, a rule name, or
  `policy/<id>` of the vendored set;
- the reason and the session;
- the command with credentials redacted or, for file tools, the tool and
  its paths (never content).

The same rule id is in the message Claude gets (`[bash-v25:L1311]`).

```bash
claude-guarded --audit                      # summary: verdicts, hooks, top rules with their source line
claude-guarded --audit --since 24h --verdict deny
claude-guarded --audit --rule policy/nmap   # every call behind one rule
claude-guarded --audit --export-corpus > fp.json   # cases in everyday-corpus.json format, to review
```

A rule that keeps refusing ordinary work is a false positive to report (or
to fix: `--export-corpus` gives the failing test first). The log is your
file: the hooks keep the session's tools away from it, but code the session
runs can still change it.

## Where tools live

| Where | How the session sees it |
|---|---|
| `/usr` (DNF packages: compilers, `node`, `python3`, `git`, `gh`, LSPs) | as is, read-only (`--ro-bind / /`) |
| `~/.local/bin`, uv tools, pnpm globals, pip `--user` | read-only mounts found by `install.sh user` (`auto.conf`) |
| `~/.cargo`, `~/.rustup`, `GOPATH` (`~/.golang`), `~/.bun`, the pnpm store | `mount.tool`: read-only, their download directories after `setting.cache` (`setting.tool_homes`) |
| version managers (pyenv, nvm, volta, mise, asdf, sdkman) | read-only |
| a directory of `~/.config` a tool needs (`composer`) | `config.ro=`/`config.rw=` by name |
| anything else under the home | not there: `mount.ro=`/`mount.rw=` adds it, `--check` says what a tool misses |

Not available on purpose: `sudo`/`pkexec` (`no_new_privs`), `flatpak-spawn`,
`host-spawn` and D-Bus (`/run` hidden), tools that need capabilities
(`tcpdump`, `perf`, `mtr`), GUI programs (no display), debuggers of
processes outside the sandbox, and Claude Code's own updates and plugin
installs (run them with a plain `claude`). Services on localhost (`httpd`,
`php-fpm`, a database) stay reachable.

## Limits

- The network is the toolbox's. Host services on localhost and abstract
  sockets stay reachable; `setting.network=none` closes it, without API
  access.
- No Wayland, X11 or D-Bus: clipboard image paste and opening a browser do
  not work; terminal paste does.
- `~/.claude.json` must stay writable, so MCP servers added in the session
  persist (they are reported at exit).
- A new `.gitmodules` or nested `.git` cannot be bound read-only beforehand
  (reported at exit).
- `hide=` cannot name `~/.claude`, anything inside it or `~/.claude.json`
  (a configuration error): what the session reads there is read-only
  already, the rest is Claude Code's own state. Move what the session must
  not see out of `~/.claude`.
- When the host replaces a file `/etc` links to (systemd-resolved rewrites
  `resolv.conf` after a network change or a resume), the session gets a
  copy of the file the toolbox still has. If not even a copy can be made,
  the launcher says so: restart the toolbox (from the host,
  `podman stop <toolbox>`, then `toolbox enter <toolbox>`).
- bubblewrap 0.5 or later is needed (0.10 for the `agent.tmp` overlays); an
  older one stops the start and names what it lacks.
- Remove the user side with `./install.sh user --remove`.
