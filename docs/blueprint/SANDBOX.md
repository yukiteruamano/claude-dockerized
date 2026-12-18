# Blueprint — the sandbox (`build_bwrap_args` and around it)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The
launcher steps before the sandbox are in [LAUNCHER.md](LAUNCHER.md); the
SSH/GnuPG/passwd workarounds, read-only git and dotenv masking are in
[SANDBOX-EXTRAS.md](SANDBOX-EXTRAS.md). Line numbers refer to
`bin/claude-guarded` unless stated.

## 1. Building the `bwrap` command — `build_bwrap_args` (`:1714-1816`) — `[CORE]`

Exact emission order. bwrap applies mounts in that order and the last one wins:

| # | `bwrap` flags | Source → destination | What / why |
|---|---|---|---|
| 1 | `--ro-bind / /` | toolbox root | The whole system read-only: binaries, `/usr`, `/etc`, `/opt/claude-guard` |
| 2 | `--dev /dev` | bwrap's minimal devtmpfs | No block devices or GPU. Created by bwrap, not by the repo |
| 3 | `--proc /proc` | new procfs of the pid ns | Only sandbox processes are visible, and no foreign `/proc/<pid>/environ` |
| 4 | `--unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try` | namespaces | PID, SysV IPC and POSIX mq, hostname and cgroup isolated |
| 5 | `--hostname claude-guarded` | uts | Identifies the session |
| 6 | `--die-with-parent` | | `PR_SET_PDEATHSIG`: if the launcher dies, the sandbox dies |
| 7 | `--cap-drop ALL` | | No capabilities inside the userns. bwrap always sets `no_new_privs` |
| 8 | `--unshare-net` | only with `NETWORK=none` (`:1725`) | No network. By default the network is the toolbox's, which is the host's |
| 9 | `--new-session` | only if `/proc/sys/dev/tty/legacy_tiocsti` ≠ 0 (`:1728-1730`) | Prevents keystroke injection through `TIOCSTI`. On kernels with `legacy_tiocsti=0` it is not needed and the TUI keeps job control |
| 10 | `--tmpfs` × (`HIDDEN_ALWAYS` + `HOST_HOME_REAL` + `HOME_REAL` + `hide=` dirs) | (`:1732-1751`) | Hide host, home, `/run` and `/tmp`. Recorded in `HIDDEN_DIRS`. `hide=` entries that are files go to `HIDE_FILES` (masked at the end). A `hide=` of `~/.claude`, inside it or of `~/.claude.json` never gets here: `check_hide_config` refuses it (R-29, DIVERT D-12) |
| 11 | `--ro-bind GUARD_DIR`, `--ro-bind MANAGED_DIR` | `TEST_MODE` only (`:1754-1757`) | The test tree usually lives under the hidden `/tmp` |
| 12 | `--dir /tmp/claude --perms 0700 --dir /run/user/<uid>` | (`:1760`) | File-tool scratch; `XDG_RUNTIME_DIR` with 0700 (GnuPG refuses a looser one) |
| 13 | `--symlink /usr/share/zoneinfo/<TZ> <target of /etc/localtime>` or `--ro-bind <target>` for each `/etc/*` pointing to `/run/host/*` (`:1765-1783`) | Toolbx `/etc/resolv.conf`, `hosts`, `localtime`… | Since `/run` is a tmpfs, those targets are recreated. DNS, hosts and the time zone keep working. The zone name is used because Node and ICU read the name from the link and fall back to UTC with a plain file. A target the host replaced (0 links) is bound from a copy in `STATE_DIR/host-etc` (`bind_host_file`, R-30, like Pi) |
| 14 | `--ro-bind` × `RUN_KEEP` | (`:1784-1786`) | Toolbox markers |
| 15 | `add_ssh_config_binds` | copies in `STATE_DIR/ssh-config/` → files included by `/etc/ssh/ssh_config` | [SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md) |
| 16 | `add_passwd_bind` | `STATE_DIR/passwd` → the real target of `/etc/passwd`, once `bind_works` shows bwrap can bind it | [SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md) |
| 17 | `add_agent_binds` | SSH and GPG sockets, `known_hosts`, `~/.gnupg` | [SANDBOX-EXTRAS.md §1](SANDBOX-EXTRAS.md) |
| 18 | `add_claude_dir` | `--tmpfs ~/.claude` + per-entry binds; `--bind ~/.claude.json` | [§2](#2-claude-code-state--add_claude_dir-1505-1551--agent-specific) |
| 19 | `--ro-bind-data 9 $HOME/.gitconfig` | fd 9 (synthesized gitconfig) | [§5](#5-environment-exec_clean-and-file-descriptors) |
| 20 | `add_git_ignore` | `STATE_DIR/gitignore` → `$HOME/.config/git/ignore` | Copy of the global gitignore (max 256 KiB) |
| 21 | `add_home_mounts` | `MOUNT_MODE` sorted (parent before child) | [§3](#3-home-mounts--add_home_mounts-1980-2131-mounted_mode-2161-sandbox_visible-2171--core--parity-check) |
| 22 | `--bind ~/.local/state/claude-guard` | (`:1801-1807`) only if it is an owned dir, not a symlink, canonical | The hooks' audit log: the only writable part of `~/.local/state` |
| 23 | `--bind $PROJECT $PROJECT` | (`:1811`) | The project, read-write |
| 24 | `reapply_inside_project` | (`:2136-2157`) | Mounts and `hide` *inside* the project, emitted again after the project bind (which would undo them) |
| 25 | `add_git_readonly` | `--ro-bind` of `.git`, `.gitmodules`, gitdirs and the worktree common dir | [SANDBOX-EXTRAS.md §2](SANDBOX-EXTRAS.md) |
| 26 | `add_file_masks` | `mask_bind` of visible `HIDE_FILES` and the dotenv files | Last of all: nothing brings them back |
| 27 | `--chdir $PROJECT` | | |

What is **not** used (verified in `:1714-1816`):

- `--clearenv`: `exec -c` plus `--setenv` from fd 7 instead.
- An explicit `--unshare-user`: non-setuid bwrap creates the user namespace anyway.
- `--unshare-all`, `--as-pid-1`, `--seccomp`.
- `--uid`/`--gid`: only the user's own uid is mapped, and root's files show as 65534.
- `--sync-fd`, `--block-fd`, `--json-status-fd`.

`seccomp` and `--as-pid-1`: **`[Not implemented]`**.

## 2. Claude Code state — `add_claude_dir` (`:1505-1551`) — `[AGENT-SPECIFIC]`

- **What:** `~/.claude` is mounted as an empty tmpfs and every existing entry is bound on top according to its mode:

  | List | Line | Mode | Entries |
  |---|---|---|---|
  | `AGENT_RW_DEFAULT` + `agent.rw` | 121-125 | `--bind` RW | `projects plans todos tasks sessions session-env shell-snapshots file-history history.jsonl .credentials.json statsig stats-cache.json telemetry paste-cache backups cache debug ide state downloads mcp-needs-auth-cache.json .last-cleanup policy-limits.json{,.signature.json,.stamp.json} remote-settings.json{,.signature.json,.synced-at}` |
  | `AGENT_RO_FORCED` | 131-132 | always RO (an `agent.rw` on them is `die 2`) | `settings.local.json CLAUDE.md skills agents commands hooks plugins output-styles rules workflows keybindings.json` |
  | `AGENT_RO_STRICT` | 135 | RO only in strict; **RW in balanced/none** (`:1509-1514`) | `settings.json` |
  | `AGENT_TMP` / `AGENT_TMP_ALLOWED` | 456-457 | `--overlay-src X --tmp-overlay X` if `overlay_works` (bwrap ≥0.10 and overlayfs in a userns); otherwise RO | `plugins` (Claude Code refreshes marketplaces at start) |
  | the rest | — | `--ro-bind` (listed in `AGENT_RO_LIST`) | |
  | symlinks | — | `--symlink $(readlink)` | |
  | `*.lock` | — | skipped | stale locks |

- **How (`~/.claude.json`):** `--bind "$(canonical ~/.claude.json)" "$HOME_REAL/.claude.json"`. It is a file bind: Claude Code cannot rename atomically over it and falls back to rewriting it in place.
- **Why:** everything a later session (even an unsandboxed `claude`) loads as instructions or code is read-only (T-05). Runtime state persists. What Claude Code creates next to it (temp files of atomic writes, locks) lands in the tmpfs and disappears.
- **Risks** ([RISKS.md](RISKS.md)): `.credentials.json` is readable and writable by **any process** in the sandbox (R-1). `settings.json` is writable in balanced (R-2). `~/.claude.json` is writable and its changes are only reported (R-3).

## 3. Home mounts — `add_home_mounts` (`:1980-2131`), `mounted_mode` (`:2161`), `sandbox_visible` (`:2171`) — `[CORE]` / `[PARITY-CHECK]`

- **What:** collects every home mount in `MOUNT_MODE[src]=ro|rw|session|hide|empty|mask` and emits them sorted with `LC_ALL=C sort -z`, so a parent goes before its child and the child keeps its mode.
- **How:**
  1. **`mount.tool`** (toolchain homes): `protected_source` or `persistence_fixed … dir` is `die 2`.
     - With `TOOL_HOMES_MODE=cache` (default, L5) or `ro`: the home is `ro` and its `credentials`/`credentials.toml` are `mask`. Under `cache`, `tool_download_dirs` adds what the tool downloads into (`TOOL_DOWNLOADS`: Cargo's `registry/` and `git/` in a home with cargo's marks, Go's `pkg/mod` where `pkg/` is, Bun's `install/cache` where `install/` is; a pnpm store, named `store` or holding `vN/`, as a whole), made when missing and never through a link: `rw` under `CACHE_MODE=persist`, `session` under `session`. rustup's toolchains and uv's interpreters and tools are programs and never match.
     - With `rw`: created if missing (only under `HOME_REAL`) and `rw`. `bin/` and any PATH directory inside it go `ro`, or `empty` (tmpfs + `--remount-ro`) if they do not exist. `TOOL_STARTUP` (`env`, `env.sh`, `nvm.sh`, `config`, `config.toml`…), when not a symlink, goes `ro`; token files go `mask`.
  2. **`MOUNT_RO`** (default `~/.local/bin`, `~/.local/share/claude` **[AGENT]**): ignored if missing (with a warning when the user set it). If protected: a default warns and is skipped; a user entry is `die 2`.
  3. **`MOUNT_RW`** (default `~/.npm`, `~/.cache`): the same. Additionally `persistence_target` is `die 2`, or a warning for a default. A default with `CACHE_MODE=session` becomes `session`.
  4. **`config.ro`/`config.rw`** (L5): one directory of `~/.config` by name (`config_mount_dir`). `config_name_refused` takes one plain name, refuses `CONFIG_NEVER` (the guards' and Claude's config, autostart, systemd, `environment.d`, logins: gh, gcloud, docker, containers, password managers, browsers, editors' state) and, for `rw`, `CONFIG_RW_NEVER` (git, shells, editors, terminals, package managers). A link is `die 2`; a missing one is a warning; `rw` holding a `setting.path` directory is `die 2`. `CONFIG_SECRETS` (`auth.json`, `credentials*`, `hosts.yml`, `token`…) at its top level are `mask`, a link at its target. `~/.config` itself stays out (`protected_source`).
  5. **Hidden inside mounts:** `hide=`, `~/.cache/{claude-guard,claude,claude-cli-nodejs,pi-guard,emacs,mozilla,chromium,google-chrome,BraveSoftware,microsoft-edge,vivaldi,thumbnails}` (`CACHE_HIDDEN`, `:400-401`) and `~/.cache/keyring-*`. They become `hide` (tmpfs) only when inside a visible mount and not inside a `session` cache.
- **Why:**
  - A writable toolchain home would allow replacing programs the shell runs outside the sandbox.
  - Desktop caches hold native code (Emacs eln) or private data (browsers).
  - The launcher's own `STATE_DIR` (e2e.stamp, passwd, ssh-config) must not be writable by the session.

**Session cache** (`:1141-1226`), active with `setting.cache=session` (the default under strict):

- **`cache_session_dir`:**
  - Creates `mktemp -d $STATE_DIR/session-cache.XXXXXX`, on disk rather than in a tmpfs, because a cache can take gigabytes.
  - Writes `DIR.owner` with `pid`, `starttime` (`proc_start` reads field 22 of `/proc/<pid>/stat`) and the pid namespace (`pid_ns`).
- **`session_bind`:** binds a subdirectory per `~/.cache` or `~/.npm` (flattened name) with `--bind`. On failure, `--tmpfs`.
- **`cache_session_reap`:** called by `main` at every start, whatever the cache mode. Deletes the caches of dead launchers whose `pid`+`starttime` no longer match; one owned from another pid namespace only after a day (`CACHE_FOREIGN_MINUTES`); leaves ownerless ones younger than one minute.
- **`remove_tree`:** runs `chmod u+rwx` on directories (Go's module cache leaves them read-only) and `rm -rf --one-file-system`, never following symlinks.
- **Why:** under strict, nothing a session leaves in a cache (a wheel, a ccache object, a Go build artifact) reaches a later build outside the sandbox.
- **`[PARITY-CHECK]`:** Pi (`215c4eb`) has the same feature and defaults, laid out as `~/.cache/pi-guard/session-cache/<random>/{cache,npm}` with an `owner` file inside holding `PID STARTTIME PIDNS`. Since L3 Claude records and reaps the same way (R-31); only the layout differs.

**Tool homes `[CORE]`:** since L5 Claude defaults to `setting.tool_homes=cache`
(read-only homes whose download directories follow `setting.cache`); Pi
(`215c4eb`) still defaults to `ro` and must take `cache` (L7). Pi's
`CACHE_HIDDEN` still lacks `claude-guard` (R-21).

**`sandbox_visible`:**

- **What:** decides whether the session will see a path.
- **How:** the mode of the innermost mount that contains it; if none, whether it is in the project; if not, whether it is outside `HIDDEN_DIRS`.
- **Used by:** `resolve_claude`, `collect_env_pass`, `doctor` and `add_file_masks`.

## 4. Filesystem surface inside the sandbox

Toolbox example: `HOME_REAL=/var/home/u/toolboxes/dev`,
`HOST_HOME_REAL=/var/home/u`, project `/var/home/u/toolboxes/dev/GIT/p`.
"Source" tells which side the content comes from: the **Toolbx** root, the
**custom home** (the toolbox's), the **real home** (the host's) or a file
the launcher generates.

| Path in the sandbox | Mode | Source | Justification | Line |
|---|---|---|---|---|
| `/` (everything not listed: `/usr`, `/etc`, `/opt`, `/var`, `/srv`, `/sys`…) | RO | Toolbx root | system binaries and configuration; `/opt/claude-guard` and `/etc/claude-code` visible and immutable | 1717 |
| `/dev` | minimal devtmpfs | bwrap | no real devices | 1718 |
| `/proc` | procfs of the pid ns | bwrap | sandbox processes only | 1719 |
| `/run` | tmpfs | — | hides `/run/host`, the buses, the host's `/run/user/<uid>` and the podman socket | 246, 1749 |
| `/run/.containerenv`, `/run/.toolboxenv`, `/run/.toolbxenv` | RO | Toolbx | toolbox detection | 250, 1784 |
| `/run/host/etc/{resolv.conf,hosts,…}` (targets of the `/etc` links) | RO | host via Toolbx | DNS and hosts inside a tmpfs `/run` | 1774-1783 |
| target of `/etc/localtime` | symlink → `/usr/share/zoneinfo/<TZ>` | toolbox | keeps the zone name | 1778-1779 |
| `/run/user/<uid>` | 0700 dir (in the tmpfs) | — | empty `XDG_RUNTIME_DIR` | 1760 |
| `/run/user/<uid>/ssh-agent.socket` | RO socket bind | toolbox or host agent | opt-in `ssh_agent` | 1361 |
| `/run/user/<uid>/gnupg/S.gpg-agent` | RO bind (*extra* socket) | gpg-agent | opt-in `gpg_agent` | 1365 |
| `/tmp` | private tmpfs | — | no X11 sockets or foreign scratchpads | 246 |
| `/tmp/claude` | dir in the tmpfs | — | `TMPDIR`; Claude Code's `/tmp/claude-<uid>` scratchpads also land here | 1760 |
| `/var/mnt`, `/var/log/journal`, `/var/lib/systemd/coredump` | tmpfs | — | media, journal and core dumps | 246 |
| `/var/home/u` (real home) | tmpfs | real home | fully hidden (incl. `~/.ssh`, keyrings, browsers) | 1734 |
| `/var/home/u/toolboxes/dev` (custom home) | tmpfs | custom home | empty home; only what is mounted on top exists | 1735 |
| `~/.claude` | tmpfs + per-entry binds | custom home | [§2](#2-claude-code-state--add_claude_dir-1505-1551--agent-specific) | 1529 |
| `~/.claude/{projects,sessions,todos,…,.credentials.json,history.jsonl,…}` | RW | custom home | Claude Code runtime state | 121-125 |
| `~/.claude/{settings.local.json,CLAUDE.md,skills,agents,commands,hooks,plugins,output-styles,rules,workflows,keybindings.json}` | RO | custom home | what later sessions load | 131 |
| `~/.claude/settings.json` | **RW** (balanced/none) / RO (strict) | custom home | the hooks ask; R-2 | 135, 1509 |
| `~/.claude/plugins` | temporary overlay (or RO) | custom home | marketplace refresh without persistence | 456, 1539 |
| `~/.claude.json` | **RW** (file bind) | custom home | login, onboarding, trust, MCP; changes reported at exit | 1548-1550 |
| `~/.gitconfig` | RO (`--ro-bind-data 9`) | generated | identity and harmless keys | 1794 |
| `~/.config/git/ignore` | RO (copy) | the toolbox's `core.excludesFile` (never a project file or a protected source: `git_ignore_ok`) | consistent `git status` | 2289 |
| `~/.local/bin` | RO | custom home | `claude` link and tools; never writable | 385 |
| `~/.local/share/claude` | RO | custom home | Claude Code's versioned binaries **[AGENT]** | 385 |
| `~/.cache` | RW (`persist`) / session dir or tmpfs (`session`) | custom home | build caches | 390, 2064 |
| `~/.cache/{claude-guard,claude,claude-cli-nodejs,pi-guard,emacs,mozilla,…,thumbnails}`, `~/.cache/keyring-*` | tmpfs | — | own state, other agents' state, desktop programs | 400, 2108-2117 |
| `~/.npm` | RW / session | custom home | npm cache | 390 |
| `mount.tool` (e.g. `~/.cargo`, `~/go`, `~/.rustup`, `~/.local/share/uv`) | RO / RW with `bin/` and start-up files RO (`rw`) | custom home | toolchains | 1990-2028 |
| `mount.tool` download dirs (`registry/`, `git/`, `pkg/mod`, `install/cache`, a pnpm store) | RW (`persist`) / session dir (`session`) under `tool_homes=cache`; RO under `ro` | custom home | crates, modules, packages | `tool_download_dirs` |
| `config.ro` / `config.rw` (`~/.config/NAME`) | RO / RW, token files masked | custom home | composer's global tools, linters' config | `config_mount_dir` |
| `mount.tool/{credentials,credentials.toml}` | empty RO mask | — | registry tokens | 438, 2000, 2023 |
| user or `auto.conf` `mount.ro` / `mount.rw` | RO / RW | wherever the user says (validated) | version managers, pipenv venvs… | 2029-2069 |
| `~/.local/state/claude-guard` | RW | custom home | audit log (R-5) | 1801-1807 |
| `~/.ssh/known_hosts` | RO | custom home (never the real one) | SSH host verification | 1354 |
| `~/.gnupg` | 0700 dir + `pubring.gpg` RO (fd 8) | generated | only the public signing key | 1366-1368 |
| real target of `/etc/passwd` | RO (copy) | `STATE_DIR/passwd` | home = `$HOME` for ssh and `getpwuid` | 1595 |
| `Include` files of `/etc/ssh/ssh_config` | RO (copies) | `STATE_DIR/ssh-config/` | correct owner for OpenSSH | 1705 |
| `$PROJECT` | RW | custom home (or wherever it is) | the work | 1811 |
| `$PROJECT/**/.git`, `.gitmodules`, inner gitdirs | RO (`GIT_READONLY`) | project | T-01 | 1416-1478 |
| common repo of a linked worktree | RO | outside the project | T-01 | 1482-1498 |
| `$PROJECT/**/.env*`, `*.env` (not templates) | empty RO mask | — | T-26 / T-40 | 1877-1890 |
| `hide=` (dir / file) | tmpfs / mask | — | secrets under other names | 1737-1745, 1880 |
| test `GUARD_DIR`, `MANAGED_DIR` | RO | staging tree | `TEST_MODE` only | 1754-1757 |

What stays **visible read-only** through `--ro-bind / /` and is worth knowing
(R-7, checked with `findmnt -R /` in the reference Toolbx in L7):

- `/sys` (tracefs and bpf keep their root-only modes).
- The toolbox's `/etc` (files readable by the user), with the host's
  `/etc/machine-id` and `/etc/profile.d/toolbox.sh`.
- The mounts Toolbx brings from the host outside the hidden list:
  `/var/lib/flatpak` (system-wide apps, no user data) and `/usr/bin/toolbox`.
- On a plain host or another container tool, other directories of
  `/var/home/*` (other users' homes, if their permissions allow). Toolbx
  binds only the user's own home, and the host's `/var/home` is under the
  hidden `/run/host`.

## 5. Environment, exec_clean and file descriptors

**`read_caller_env` (`:2382-2392`)**

- **What:** reads `/proc/self/environ` (NUL-separated) into `CALLER_ENV`.
- **Why:** it is read from the kernel, not from the shell's variables, so a launcher-internal variable (`PROJECT`, `TZ_NAME`…) never stands in for one of the caller. If `/proc/self/environ` is missing: `die 2`.

**`collect_env_pass` (`:2399-2423`)**

- **What:** passes `ENV_PASS` (the terminal, locale and editor defaults, plus `env.pass`) when the caller has them.
- **How:** `ENV_PASS_PATHS` (`GOPATH`, `CARGO_HOME`, `RUSTUP_HOME`, `PYENV_ROOT`, `NVM_DIR`, `XDG_*_HOME`, `UV_*`…) pass only if **every** directory they name is absolute and `sandbox_visible`.
- **Why:** a tool must not be pointed at a hidden or empty place.

**`launch_env` (`:2427-2485`)**

- **What:** builds `LAUNCH_ENV`, the session's whole environment.
- **How:** precedence (each step overrides the previous one):
  1. The project's `.env` (with `dotenv=env`).
  2. The pass-through variables.
  3. The env file.
  4. The guard's fixed variables (table below).

| Variable | Value | Source |
|---|---|---|
| `HOME` | `HOME_REAL` (the toolbox home) | launcher |
| `USER`, `LOGNAME` | `id -un` | launcher |
| `SHELL` | `/bin/bash` | launcher |
| `PATH` | `SANDBOX_PATH` with `~` expanded and no empty elements | launcher |
| `TMPDIR` | `/tmp/claude` | launcher: what `mktemp` creates is editable with the file tools |
| `XDG_RUNTIME_DIR` | `/run/user/<uid>` (empty tmpfs) | launcher |
| `TZ` | zone name unless the user passes one | launcher |
| `SSH_AUTH_SOCK` | `/run/user/<uid>/ssh-agent.socket` | with `ssh_agent` |
| `GPG_TTY` | the caller's, or `tty` | with `gpg_agent` |
| `DISABLE_AUTOUPDATER` | `1` unless `setting.autoupdate=true` | **[AGENT]** |
| `CLAUDE_GUARDED` | `1` | **[AGENT]** (read by `install.sh`, `autoinstall.sh` and the session rules) |
| `CLAUDE_GUARD_SESSION_POLICY` | `SECURITY_POLICY` | the hooks honor it **only when stricter** (`hooks/claude-guard-bash.sh:101-107`) |
| `CLAUDE_GUARD_GIT_HARDENING` | `1`/`0` | the hook honors `0` only if `system.conf` lacks the floor |
| `ENV_PASS` defaults (`:366-372`) | `TERM COLORTERM TERM_PROGRAM… LANG LC_* TZ NO_COLOR FORCE_COLOR … EDITOR VISUAL PAGER LESS LS_COLORS` | caller, if set |
| `ENV_PASS_PATHS` (`:377-380`) | only if visible | caller |
| `env.pass=` | by name | caller |
| env file | `KEY=VALUE` | `~/.config/claude-guard/env` (0600) |

`DISPLAY`, `WAYLAND_DISPLAY`, `WAYLAND_SOCKET`, `XAUTHORITY`, `DBUS_*` and `*ASKPASS`
never pass, not even through `env.pass` or the env file (`env_key_forbidden`):
the sandbox has none of those sockets. Inside, Claude Code also
applies the managed policy's `env`: `LD_PRELOAD=""`, the dead D-Bus address,
etc.

**`exec_clean` (`:2494-2503`)**

- **What:** starts bwrap with the session environment without any value appearing on a command line.
- **How:**
  1. Builds `--setenv NAME VALUE` per variable.
  2. `exec 7< <(printf '%s\0' "${args[@]}")`.
  3. `exec -c "$@"`, with an empty environment.
  4. bwrap gets `--args 7` and reads the `--setenv` arguments from the descriptor.
- **Why:** `/proc/<pid>/cmdline` is readable by every user of the machine. And what bash cannot unset by name (exported functions `BASH_FUNC_x%%`, `odd.name=` entries) never reaches the session.
- **`[PARITY-CHECK]`:** `pi-guarded` still uses `exec /usr/bin/env -i "${vars[@]}" "$@"` (verified at `215c4eb`, L2233-2241). The env-file values sit on `env`'s argv until it execs (R-20).

**Descriptors:**

| fd | Opened in | Content | Consumed by |
|---|---|---|---|
| 7 | `exec_clean` | NUL-separated `--setenv` arguments | `bwrap --args 7` |
| 8 | `main` subshell (`:3298`) / `e2e_run` (`:3165`) | decoded GPG public key | `--ro-bind-data 8 ~/.gnupg/pubring.gpg` |
| 9 | `main` subshell (`:3297`) / `e2e_run` (`:3164`) | `GITCONFIG_DATA` | `--ro-bind-data 9 ~/.gitconfig` |

The gitconfig and the key travel through a pipe, never a file.

## 6. Lifecycle, signals and cleanup (`main`, `:3249-3309`) — `[CORE]` / `[PARITY-CHECK]`

| Mechanism | Where | What / why |
|---|---|---|
| `trap cache_session_cleanup EXIT`, `trap 'exit 129' HUP`, `trap 'exit 143' TERM` | before `build_bwrap_args`, every mode that starts a sandbox (`run`, `--shell`, `--check`; `--audit` returns before) | Before the session, closing the terminal (HUP) or a TERM go through `exit`, which fires the EXIT trap and deletes the session cache, if any |
| `trap 'SESSION_SIGNAL=HUP' HUP`, `trap 'SESSION_SIGNAL=TERM' TERM` during the session | `main`, before the subshell | Handlers that only record the signal: bwrap gets it too and dies (the sandbox with it), bash runs the handler once the session is over, then the reports run and `main` returns 129 / 143 (R-19) |
| `trap ':' INT` during the session, `trap - INT` afterwards | `main` | A handler, not an ignore: children (Claude Code) get `SIGINT` with its default action, and the launcher survives Ctrl-C to emit the reports |
| `session_reports` / `pending_reports` | `main` | After a signal the terminal may be gone: the reports also go to `STATE_DIR/session-report.*` (hidden from sessions), and the next start shows them once, oldest first, and deletes them |
| `settings_digest` / `settings_report` | `SETTINGS_WATCHED` | The same digest as `~/.claude.json`'s for the keys of `~/.claude/settings.json` that run commands or grant permissions (`apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, `fileSuggestion`, `env`, `permissions`, `hooks`, `disableAllHooks`, `enabledPlugins`, `extraKnownMarketplaces`, MCP approvals, `forceLogin*`) **[AGENT]** (R-2, DIVERT D-3) |
| `--die-with-parent` | bwrap | If the launcher dies, bwrap and the whole pid ns die (PID 1 of the ns takes the others with it) |
| `GIT_MARK` | `:3278-3283` | `mktemp STATE_DIR/git-mark.*`; marks older than 1440 min are deleted at start (killed sessions) |
| `git_watch_report` | `:2523-2543` | `find -cnewer GIT_MARK` over `.git/hooks/*` (not `.sample`), `.git/config` (with the `GIT_RISKY_CONFIG_RE` regex: `include`, `hookspath`, `fsmonitor`, `sshcommand`, `askpass`, `pager`, `editor`, `helper`, `program`, `external`, `clean`, `smudge`, `process`, `templatedir`), `commondir`, gitfiles, `.gitmodules`. Warns the user, undoes nothing |
| `claude_json_digest` / `claude_json_report` | `:2552-2615` | sha256 (16 hex) per key of `mcpServers`, `enabledMcpjsonServers`, `disabledMcpjsonServers`, `enableAllProjectMcpServers` and `allowedTools`, global and per project, before and after; reports those that changed **[AGENT]** |
| `cache_session_reap` | `main`, every start | Deferred cleanup of orphan caches after a `SIGKILL` (R-31) |
| `seed_state` with `umask 077` in a subshell | `:1096` | The session keeps the user's umask |

**What is still lost:** a `SIGKILL` of the launcher skips the reports (the
`GIT_MARK` stays until it expires) and leaves a session cache for the next
start.

**`[PARITY-CHECK]` against Pi (`215c4eb`):**

- Pi sets `trap remove_session_cache EXIT` inside `prepare_session_cache`
  (`pi-guarded:1507`), with no `HUP`/`TERM` trap in any mode. A cache a
  killed launcher leaves is deleted by the next start
  (`clean_stale_session_caches`, called on every start).
- Pi has no `~/.claude.json` or `settings.json` report; its post-session
  report is only `git_watch_report`, and `GIT_MARK` exists only with git
  hardening. It does not report after a closed terminal (L7 step 50).

## 7. Network, IPC and namespaces

| Resource | State | Mechanism | Toolbox note |
|---|---|---|---|
| User ns | new (implicit) | non-setuid bwrap | only the user's own uid is mapped; root shows as 65534 |
| PID ns | isolated | `--unshare-pid` | new `/proc`; `kill` cannot reach host processes |
| IPC ns | isolated | `--unshare-ipc` | own SysV shm/sem and mqueue |
| UTS ns | isolated | `--unshare-uts --hostname claude-guarded` | |
| Cgroup ns | isolated if the kernel allows | `--unshare-cgroup-try` | |
| Mount ns | new | bwrap | every bind of [§4](#4-filesystem-surface-inside-the-sandbox) |
| **Net ns** | **shared** by default; isolated with `setting.network=none` or `--network-none` | `--unshare-net` (`:1725`) | Toolbx uses the host network. Services on `localhost` and **abstract UNIX sockets** (e.g. `@/tmp/.X11-unix/X0`) stay reachable (R-4) |
| Capabilities | none | `--cap-drop ALL` | |
| `no_new_privs` | on | bwrap | setuid/file caps inert |
| Session / TTY | new session if `legacy_tiocsti≠0` | `--new-session` | mitigates `TIOCSTI` |
| D-Bus session bus | unreachable | `/run` tmpfs + dead `DBUS_SESSION_BUS_ADDRESS` (managed policy) + `DBUS_*` filter | double barrier |
| The user's podman / docker socket | hidden | `/run` tmpfs | the bash hook also refuses `CONTAINER_HOST=`/`DOCKER_HOST=` and `/run/user/N/podman` |
| seccomp | **`[Not implemented]`** | — | |
