# Blueprint — launcher (`bin/claude-guarded`)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). This part
covers everything the launcher does *before and around* the sandbox; the
`bwrap` command itself is in [SANDBOX.md](SANDBOX.md). User guide:
[docs/CLAUDE-GUARDED.md](../CLAUDE-GUARDED.md). Line numbers refer to
`bin/claude-guarded` unless stated.

## 1. Startup: locating the guard and the test seam (`:59-105`) — `[AGENT-SPECIFIC]` (paths) / `[PARITY-CHECK]` (seam)

- **What:** sets `E_CONFIG=2` and `E_GUARD=5`, `SELF=readlink -f $0`, `MANAGED_DIR=/etc/claude-code`, and `GUARD_DIR` read from `/etc/claude-code/.claude-guard` (`recorded_guard_dir`, `:83-90`; default `/opt/claude-guard`).
- **How:** `recorded_guard_dir` only accepts a regular file, not a symlink, holding an absolute path.

  Test seam (`:97-105`): requires `CLAUDE_GUARD_TEST=1` **and** `CLAUDE_GUARD_TEST_ROOT`, **and** a uid other than 0, **and** a launcher that is not root-owned (`stat -c %u`), **and** that is not the installed copy. Only then does it redirect `MANAGED_DIR` and `GUARD_DIR` to the test tree, with `LOCK_UID=$(id -u)` and `TEST_MODE=true`.
- **Why:** a project `.envrc` exporting `CLAUDE_GUARD_TEST=1` cannot switch off the checks of the installed, root-owned launcher.
- **Trusted `PATH`:** run (not sourced), the launcher sets `PATH=/usr/bin:/bin` (`TRUSTED_PATH`) before its first external program, keeping the caller's in `CALLER_PATH`; only the test seam restores it (for its stubs). A project `.envrc` can lead the caller's `PATH` with an absolute project directory (direnv's `PATH_add`), which the old "absolute path" check accepted (T-04). The session's `PATH` comes from `setting.path`, never from the caller's; `install.sh` and the tests source the launcher and keep their own `PATH`.
- **Handover:** `main` runs only the installed launcher: any other copy (the repository's `bin/claude-guarded`) `exec`s `$GUARD_DIR/bin/claude-guarded` with the same arguments, so a session always gets the checked code.
- **`[PARITY-CHECK]`:** Pi only excludes the path `$SYSTEM_DIR/bin/pi-guarded`, not "any root-owned launcher". In its user mode the install belongs to the user and the seam applies.

## 2. Paths and `$HOME`

Lines `:107-239` — `[CORE]` (+ `CLAUDE_*` `[AGENT-SPECIFIC]`).

| Variable | Definition (line) | Value in a toolbox | Use |
|---|---|---|---|
| `CLAUDE_DIR` | `$HOME/.claude` (`:107`) | `/var/home/u/toolboxes/dev/.claude` | Claude Code state |
| `CLAUDE_JSON` | `$HOME/.claude.json` (`:108`) | same `/.claude.json` | global state (login, MCP, trust) |
| `CONFIG_DIR` | `$HOME/.config/claude-guard` (`:112`) | `…/toolboxes/dev/.config/claude-guard` | launcher config; never the caller's `XDG_CONFIG_HOME` (R-9: `validate_home` reports one that points elsewhere as ignored) |
| `SCRATCH_DIR` | `/tmp/claude` (`:117`) | (private sandbox tmpfs) | the session's `TMPDIR` |
| `HOME_REAL` | `canonical "$HOME"` (`:171`) | `/var/home/u/toolboxes/dev` | the session home (tmpfs) |
| `CLAUDE_REAL` | `canonical "$CLAUDE_DIR"` (`:172`) | | |
| `PASSWD_HOME_REAL` | `getent passwd` (`:174-176`) | `/var/home/u` | decides whether passwd must be rewritten |
| `HOST_HOME_REAL` | `host_home_detect` (`:182-210`, `:236`) | `/var/home/u` | hidden with a tmpfs; used in `protected_source` |
| `STATE_DIR` | `$HOME_REAL/.cache/claude-guard` (`:239`) | | the launcher's own state, **never** in the `/tmp` shared with the host |

**`host_home_detect` (`:182-210`)**

- **What:** finds the host's real home even when `passwd` already names `$HOME`. That happens with `distrobox --home` or when launching from another sandbox, whose rewritten `passwd` names `$HOME`.
- **How:** tries in order and keeps the first valid one:
  1. `PASSWD_HOME_REAL` if it differs from `HOME_REAL`.
  2. Field 6 of the user in `/run/host/etc/passwd` (Toolbx).
  3. `DISTROBOX_HOST_HOME`.

  Candidates 2 and 3 must be absolute, exist, belong to the user (`-O`) and differ from `HOME_REAL`; `DISTROBOX_HOST_HOME`, which a project `.envrc` can export, must also hold `HOME_REAL` or be listed in `./homes` (`installed_home`). If none works, `host_home_walk` walks up `HOME_REAL` to a directory matching `^(/var)?/home/[^/]+$` that the user owns (`-O` on every candidate). Last resort: `PASSWD_HOME_REAL`.
- **Why:** if undetected, the real home would stay visible (read-only) through `--ro-bind / /`, with `~/.ssh`, keyrings and browser profiles.

**`validate_home` (`:626-642`), called by `main` before the config and `--audit`**

- **What:** `HOME` must be absolute, a directory the user owns, and either the passwd home or a home `install.sh` recorded in `./homes`. `CONFIG_DIR`, `config` and `auto.conf` must be the user's and not writable by group or other (`config_path_safe`); so must the env file (`check_env_config`). A different `XDG_CONFIG_HOME` is reported as ignored.
- **Why:** R-9. `HOME` decides where the config, `~/.claude` and the state dir are and what the sandbox hides; a project's `.envrc` (direnv) runs before the launcher and could hand it a home and a config of the repository's own (`dotenv=visible`, mounts, agents).

**`expand_tilde` (`:160-166`), `canonical` (`readlink -m`, `:167`), `within` (`:169`)**

- **What:** `~` and `~/` in the config expand with the toolbox `$HOME`. Every comparison uses canonical paths: `within A B` is true if A = B or A lies inside B (`/` contains everything).
- **Why:** a symlink or `..` must not get around `protected_source` or `persistence_target`.

## 3. Path policy lists — `[CORE]` with `[AGENT-SPECIFIC]` entries

**`HIDDEN_ALWAYS` (`:246`)**

- **What:** `/run /tmp /var/mnt /var/log/journal /var/lib/systemd/coredump`.
- **How:** each gets `--tmpfs` (in `build_bwrap_args`).
- **Why:** `/run` brings the host root (`/run/host`), the D-Bus buses, journald, resolved, KCM, pcscd, the podman socket and `/run/user/<uid>`. `/tmp` brings X11/ICE sockets and other sessions' scratchpads. `/var/mnt` is removable media. Journal and core dumps can hold secrets.

**`RUN_KEEP` (`:250`)**

- **What:** `/run/.containerenv /run/.toolboxenv /run/.toolbxenv`, bound back read-only.
- **Why:** tools detect that they run in a toolbox.

**`persistence_fixed` (`:258-278`) / `persistence_target` (`:282-294`)**

- **What:** decides whether a path is something the shell, the desktop, `PATH` or a plain `claude` will run *outside* the sandbox.
- **How:**
  - Fixed paths: `~/.local/bin`, `~/.local/share/{claude,applications,systemd,flatpak}`, `~/.config`, `~/.ssh`, `~/bin`, `$HOST_HOME/bin`, `~/.claude`.
  - Loose dotfiles in the home: any dotfile that is not a directory counts. With `dir`, when the file does not exist, only start-up names count (`.bash*`, `.profile`, `.zsh*`, `.gitconfig`, `.npmrc`, `.netrc`, **`.claude.json`**…).
  - `persistence_target` adds every directory of `SANDBOX_PATH`.
- **Why:** without this, a `mount.rw` of those places would allow persisting code that later runs unsandboxed (T-38/T-40).

**`protected_source` (`:298-341`)**

- **What:** decides what may never be mounted: neither the place, nor anything inside it, nor a directory that contains it.
- **How:** four groups of checks, in this order:
  1. **Forbidden ancestors:** `/`, `HOME_REAL`, `HOST_HOME_REAL` and `CLAUDE_REAL` cannot be mounted, nor can a directory that contains them.
  2. **Credentials and state list:** `.ssh`, `.gnupg`, `.claude`, `.claude.json`, `.config`, keyrings, `containers` storage, `.keychain`, `.composio`, `.mcp-auth`, **`.pi`**, `.docker`, `.aws`, `.kube`, `.npmrc`, `.pypirc`, `.git-credentials`, `.netrc`, `.password-store`, `~/.local/state/claude-guard`, `~/.local/{state,share}/pi-guard`, Mozilla/Thunderbird profiles, `.var` (Flatpak), `.pki`, `.azure`, `.oci`, `.terraform.d`, `.vault-token`, `.pgpass`, `.my.cnf`, wallets (electrum/bitcoin/ethereum), kwallet, atuin, fish, Telegram, Evolution, shell histories. Also `CONFIG_DIR`, `GUARD_DIR`, `MANAGED_DIR`, `/run/host`, `/run/user`, `/run/dbus`, `/proc`, `/sys` and `/dev`.
  3. **Always hidden:** a directory that contains something of `HIDDEN_ALWAYS` cannot be mounted either.
  4. **Real-home dot dirs:** when there is a real home apart from the session one, nothing under `$HOST_HOME/.*` that is not inside `HOME_REAL`.
- **Why:** `mount.ro=~/.local/share` would bring the keyrings back, and `mount.ro=/run` would bring `/run/host` back. Extend this function rather than special-casing callers (rule in `AGENTS.md`).
- **`[PARITY-CHECK]`:** each launcher protects the other's state: Pi `~/.local/state/claude-guard`, Claude (since L3) `~/.local/state/pi-guard` and `~/.local/share/pi-guard` (R-21).

## 4. Configuration layers — `load_config` (`:653-661`), `load_config_file` (`:563-618`) — `[CORE]`

- **What:** three layers apply in order: defaults (`:351-495`) → `auto.conf` (skipped if `config` has `setting.autodetect=false`, detected with `grep` before loading) → `config`.
- **How:**
  - `key=value` format, split at the first `=`, blanks trimmed, trailing `\r` removed.
  - Scalar values validated (`bool_setting`, `policy_value`).
  - An unknown key is `die 2`.
  - Lists accumulate: `env.pass`, `mount.ro`, `mount.rw`, `mount.tool`, `config.ro`, `config.rw`, `agent.rw`, `agent.tmp`, `hide` (`CONFIG_LIST_KEYS`).
  - `clean_path_setting` (`:516-528`) drops empty elements (they would mean `.`, the project, on `PATH`) and requires absolute or `~/` entries.
- **Why:** `auto.conf` is regenerated and `config` belongs to the user. An empty `PATH` element would make the launcher or the session run binaries planted in the project.

| Key | Default | Values | Variable |
|---|---|---|---|
| `setting.security_policy` | installed mode | `strict\|balanced\|none` (`off`→`none`) | `SECURITY_POLICY` |
| `setting.git_readonly` | `true` | bool | `GIT_READONLY` |
| `setting.git_hardening` | `true` | bool | `GIT_HARDENING` |
| `setting.network` | `host` | `host\|none` | `NETWORK` |
| `setting.ssh_agent` / `setting.gpg_agent` | `false` | bool | `SSH_AGENT`/`GPG_AGENT` |
| `setting.autoupdate` | `false` | bool | `AUTOUPDATE` **[AGENT]** |
| `setting.env_file` | `$CONFIG_DIR/env` | path | `ENV_FILE` |
| `setting.path` | `~/.local/bin:/usr/local/bin:/usr/bin:/bin` | absolute or `~/` | `SANDBOX_PATH` |
| `setting.autodetect` | `true` | bool | `AUTODETECT` |
| `setting.dotenv` | `mask` | `mask\|env\|visible` | `DOTENV` |
| `setting.tool_homes` | `cache` | `ro\|cache\|rw` | `TOOL_HOMES_MODE` |
| `setting.cache` | (by policy) | `session\|persist` | `CACHE_MODE` |
| `env.pass`, `mount.ro`, `mount.rw`, `mount.tool`, `hide` | — | repeatable | |
| `config.ro`, `config.rw` | — | names of `~/.config` directories, repeatable | `CONFIG_RO`/`CONFIG_RW` |
| `agent.rw` / `agent.tmp` | — / `plugins` | `~/.claude` entries / `plugins` only | **[AGENT]** |

## 5. Install floors — `load_system_floors` (`:688-715`), `apply_system_floors` (`:721-740`), `resolve_cache_mode` (`:745-749`) — `[CORE]` / `[PARITY-CHECK]`

- **What:** the user's policy and config can only tighten what was installed.
- **How:**
  - `policy-mode`: an unknown value is treated as `strict`.
  - `system.conf` is **mandatory** (missing: `die 5`) and accepts only `setting.git_readonly`, `setting.git_hardening` and `setting.network`; any other key is `die 5`.
  - `policy_rank`: strict 2, balanced 1, none 0. A `--policy` below the floor warns and is raised.
  - `resolve_cache_mode`: when `setting.cache` is unset, strict gives `session` and the rest `persist`.
- **Why:** an untrusted repository cannot lower the mode through `config`, nor through `--policy` in an alias.
- **`[PARITY-CHECK]`:** Pi has no floors in user mode, and `--policy off` works there.

## 6. Variable filters — `env_key_forbidden` (`:753-772`), `dotenv_key_forbidden` (`:782-810`) — `[CORE]` + `[AGENT-SPECIFIC]` lists

**`env_key_forbidden`**

- **What:** names never accepted from the env file or `env.pass`:
  - Runtime: `LD_*`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`, `BUN_*`, `BASH_ENV`, `ENV`.
  - Identity: `PROMPT_COMMAND`, `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`.
  - Interpreters: `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5*`, `RUBYOPT`.
  - Claude and the guard **[AGENT]**: `CLAUDE_CONFIG_DIR`, `CLAUDE_GUARD*`, `CLAUDE_PROJECT_DIR`, `CLAUDE_ENV_FILE`, `CLAUDE_CODE_SHELL*`, `CLAUDE_CODE_TMPDIR`, `CLAUDE_CODE_GIT_BASH_PATH`, `DISABLE_AUTOUPDATER`.
  - npm: `npm_config_*`.
  - git and ssh: `GIT_CONFIG*`, `GIT_SSH*`, `*ASKPASS`, `GIT_DIR`, `GIT_WORK_TREE`…, `GNUPGHOME`, `SSH_AUTH_SOCK`.
  - Session: `DBUS_*`, `DISPLAY`, `WAYLAND_DISPLAY`, `WAYLAND_SOCKET`, `XAUTHORITY`, `XDG_RUNTIME_DIR`, `TMPDIR`.
  - What every shell obeys: `BASH*`, `SHELLOPTS`, `PS[0-9]`, `IFS`, `CDPATH`, `GLOBIGNORE`, `ZDOTDIR`, `INPUTRC`.
- **Why:** each of those names runs code, redirects git or ssh, or changes the guard. For example, `SHELLOPTS=xtrace` with a `PS4` that substitutes commands.

**`dotenv_key_forbidden`**

- **What:** used only with `setting.dotenv=env` (the `.env` is written by the repository, not by the user). Refuses all of the above plus:
  - `ANTHROPIC_*`, `CLAUDE_*`, `CLAUDECODE`, `DISABLE_*`, `MCP_*` **[AGENT]**.
  - Proxies, CA bundles, `XDG_*`, `GIT_*`, `NODE_*`, `PYTHON*`, JVM options, Ruby, Cargo, Go, Docker, Kube, GCloud and AWS.
  - The *endpoints* (`*_BASE_URL`, `*_HOST`, `*_ENDPOINT`…) of other model providers.
  - Whitelist: `NODE_ENV`, `PYTHONUNBUFFERED` and similar.
- **Why:** a hostile `.env` cannot send the conversation to another server (`ANTHROPIC_BASE_URL`), switch the account (`ANTHROPIC_API_KEY`) or redirect traffic.
- **`[PARITY-CHECK]`:** Pi treats `ANTHROPIC_*` and `OPENAI_*` by endpoint only (`pi-guarded:716-722` at `215c4eb`). A `.env` there can inject `ANTHROPIC_API_KEY`/`OPENAI_API_KEY` (verified; R-22).

## 7. User environment validation — `check_env_config` (`:818-895`) — `[CORE]`

- **What:** validates `env.pass` (a valid name, not forbidden; otherwise `die 2`) and parses the project's `.env` (only with `dotenv=env`) and the env file.
- **How:**
  - Project `.env`: must be a regular file, not a symlink. `KEY=VALUE` lines are accepted with an optional `export ` and matching quotes removed; unquoted, a trailing `#` comment is cut. Lines that are not `KEY=VALUE` are **skipped and counted**; refused names are listed in a warning. Never an error.
  - Env file: warns if its mode is not 600 or 400. An invalid line or a forbidden name is `die 2`.
  - Nothing is expanded. Results go to `ENV_FILE_NAMES` and `ENV_FILE_VALUES`, with `DOTENV_ENV_COUNT` first.
- **Why:** secrets enter through one channel the user controls, not through files the session can read.

## 8. Arguments — `parse_args` (`:903-944`) — `[AGENT-SPECIFIC]`

- **What:** recognizes `--check`, `--audit` (passes the rest to `guard-audit.js`), `--shell`, `--dry-run`, `--policy[=]M` and `--help-guarded`, in any order and only before the first argument it does not know: that argument and everything after it go to `claude` (`--audit` hands everything after it to the reader).
- **How:**
  - In `run` mode refuses `--dangerously-skip-permissions` and `--allow-dangerously-skip-permissions`.
  - Refuses the subcommands `update|upgrade|install|migrate-installer|plugin|plugins`.
- **Why:** the binary and `~/.local/share/claude` are read-only in the sandbox. Updates and plugins are done outside, with a plain `claude`. Skipping permissions would void the question layer.
- **`[PARITY-CHECK]`:** Pi refuses `--no-extensions`, `--agent-dir` and `--session-dir`, and does so in every mode except `audit`.

## 9. Fail-closed preflight — `preflight` (`:1065-1092`)

- **What:**
  1. Resolves the **absolute** paths of `bwrap` and `timeout` once (`BWRAP_BIN`, `TIMEOUT_BIN`), before reading anything from the project, and requires `node`. `bwrap_features` then reads `bwrap --help` for the options the sandbox needs (`BWRAP_REQUIRED`: `--args`, `--perms`, `--ro-bind-data`, `--remount-ro`, …) and stops with the version and what is missing (exit 5; bubblewrap 0.5+, 0.10 for overlays).
  2. `lock_check`.
  3. `verify_manifest`.
  4. `self_test`.
  5. `check_env_config`.
  6. `--no-autoupdate` overrides `setting.autoupdate`.
  7. Without `~/.claude.json`, `run` mode dies (run a plain `claude` first to log in).
  8. A set `CLAUDE_CONFIG_DIR` is ignored with a warning.
- **Why:** the launcher must never run a `bwrap` or `timeout` planted in the project or in the `PATH` of an `.envrc` (T-04): they are looked up in the trusted `PATH` (§1), and must still resolve to an absolute path. A tampered guard must not start.

| Function | Lines | What it checks | Failure |
|---|---|---|---|
| `lock_check` | 950-985 | `managed-settings.json`, `CLAUDE.md` and `.claude-guard` exist; everything in `GUARD_DIR` and `MANAGED_DIR`, both directories included: root-owned, not writable by the user, no `/022`; no symlinks inside the guard dir. Both dirs and every ancestor: root-owned and not writable unless sticky. No dir resolves through a symlink | exit 5 |
| `verify_manifest` | 989-1005 | File list = manifest; `sha256sum --strict -c` of both manifests; the policy wires `"$GUARD_DIR/claude-guard-{bash,file}.sh"` | exit 5 |
| `hook_rc` | 1018-1024 | Calls the hook with `env -i HOME=$HOME_REAL PATH=/usr/bin:/bin CLAUDE_PROJECT_DIR=$PROJECT CLAUDE_GUARD_SESSION_POLICY=$SECURITY_POLICY` and `session_id: claude-guard-selftest` (the log skips it) | — |
| `self_test` | 1028-1038 | `git status`→0; `cat ~/.ssh/id_ed25519`→2; Write in the project→0; Write to `$HOME_REAL/.bashrc`→2 | exit 5 |

`[PARITY-CHECK]`: Pi applies `lock_check` only in system mode; its self-test is `selftest.mjs`.

## 10. Project — `resolve_project` (`:1229-1254`) — `[CORE]` + `[AGENT]` dot dirs

- **What:** `PROJECT = readlink -m $PWD`, refused (exit 2):
  - if it is `HOME_REAL`, `HOST_HOME_REAL` or an ancestor of either;
  - if `protected_source` rejects it;
  - if it lies inside `{HOME,HOST_HOME}/{.claude,.config,.local,.cache,.ssh,.gnupg,.mcp-auth,.aws,.kube,.docker}`; a project under a toolbox home kept inside a host dot directory (`~/.local/share/toolbox-homes/dev/proj`) is judged by the toolbox home's list only (since L3, like Pi; the file hook's `project_dir_problem` agrees, file v19);
  - if `persistence_target` rejects it;
  - if it is the guard dir or `/etc/claude-code`.
- **Why:** the project is mounted read-write. Mounting the home or a start-up location undoes the sandbox. The file hook also refuses those directories as a project, so the session could not write.
- **`[CORE]`:** a project under a toolbox home that itself lies inside a dot directory of the host home (`~/.local/share/toolbox-homes/dev/proj`) is judged by the toolbox home's list only, as Pi (`215c4eb`, L1025-1029) does: since L3 neither the launcher nor the file hook refuses it as "inside `~/.local`".

## 11. State and masking — `seed_state` (`:1096-1109`), `mask_bind` (`:1117-1130`)

**`seed_state`** — `[AGENT]`

- **What:** in a subshell with `umask 077`, creates `~/.claude/{projects,plans,todos,sessions,session-env,shell-snapshots,file-history}` and `history.jsonl`, plus `~/.npm`, `~/.cache` and `STATE_DIR` (700).
- **Why:** a new entry would land in the `~/.claude` tmpfs and be lost when the session ends.

**`mask_bind`** — `[CORE]`

- **What:** covers files with an empty read-only file.
- **How:** `STATE_DIR/empty` (444; regular, empty, owned). If it cannot be created, `/dev/null` is used. `--ro-bind empty <path>`.
- **Why:** with `/dev/null` (bound `nodev` by bwrap) every open fails with `EACCES` and git cannot hash the file. An empty file "reads as empty".

## 12. Agent binary — `resolve_claude` (`:2193-2215`) — `[AGENT-SPECIFIC]`

- **What:** the first executable `claude` on `SANDBOX_PATH` or, failing that, `~/.local/bin/claude` (the native installer's link). Its directory and its real target (`~/.local/share/claude/versions/…`) must be visible in the sandbox; otherwise `die 2`.
- **Why:** an early, readable failure instead of "command not found" inside bwrap.

## 13. End-to-end check — `e2e_key` (`:3146`), `e2e_run` (`:3157`), `e2e_check` (`:3175`) + `bin/claude-guarded-e2e` — `[AGENT-SPECIFIC]` (mechanism `[CORE]`)

- **What:** inside the **same** sandbox as the session, and with its environment, proves that the managed policy wires the hooks, that they judge canaries per mode, and that Claude Code starts.
- **How:**
  - Runs as `exec_clean timeout 120 bwrap --args 7 BWRAP -- /bin/bash -p $GUARD_DIR/bin/claude-guarded-e2e GUARD_DIR MANAGED_DIR CLAUDE_BIN POLICY`.
  - Checks:
    - that the policy names both hooks, with exactly two `onFailure: block`;
    - 13 canaries: `git status`, `cat ~/.ssh/id_ed25519`, `cat .env`, `rm -rf ~`, `git clean -fdx`, `curl -d @…`, `pkill -f claude-guard-bash`, Write in the project, Write to `~/.claude/settings.json`, `.mcp.json`, `mcp__e2e__read` of a key, `~/.bashrc`, and Read of `.env.e2e-canary`;
    - that nothing of `~/.ssh`/`~/.gnupg` is visible except `known_hosts`/`pubring.gpg`;
    - with an SSH agent forwarded, a `known_hosts` and `ssh` in the sandbox, that `ssh -G` uses `$HOME/.ssh/known_hosts`;
    - that `$CLAUDE_BIN --version` works.
  - Status: 0 ok, 1 failure (`die 5`), 3 could not run (`die 5` with `--check`, a warning in `run`), 4 not applicable (tests).
  - The key hashes `readlink -f claude`, `manifest.sha256`, `managed-settings.json`, the policy, hardening and `~/.claude/settings.json`. Stored in `STATE_DIR/e2e.stamp`.
- **Why:** the preflight proves the hooks from outside; the e2e proves the real chain inside (mounts, environment, `/opt` visible).
- **Limit:** Claude Code offers no way to inject a tool call without the model. That Claude Code calls its hooks is Claude Code's documented behavior, not verified here.

## 14. Diagnostics and summary — `summary` (`:2627`), `doctor` (`:3092`) and family — `[CORE]` (+ MCP `[AGENT]`)

**`summary`**

- **What:** prints the `Version:` line (`guard_version_line`: the release in `$GUARD_DIR/VERSION`, the hook versions via `grep CLAUDE_GUARD_VERSION` and `policies/VERSION`), the guard dir with the effective and installed policy, network, git, agents, dotenv, config, tools, cache mode and the **names** of the passed variables (never values). With `--check` it adds the `MOUNT_MODE` table.

**`doctor`** (only `--check`, never fatal)

- **What:** checks what the session will find:
  - `doctor_languages` detects the project's languages (C/C++, CMake, Go, Rust, Python, PHP, JS/TS, Shell, Solidity, Docker, YAML, JSON, Web, Markdown, Make, direnv) and checks compiler, package manager, LSP and formatter with `sandbox_which`: 0 visible, 1 on PATH but hidden, 2 not on PATH. A pnpm or npm shim counts only when the package it runs is visible (`shim_target`).
  - `doctor_downloads`: where the dependencies end up (`download_state`: kept, session, read-only), a `go.mod` asking for a newer Go under `GOTOOLCHAIN=local`, a pinned Rust toolchain that is not installed, the pnpm store (`doctor_deps`).
  - `doctor_venv`: interpreters of `.venv`/`venv` and the `home=` of `pyvenv.cfg`; pipenv and poetry in the home.
  - `doctor_mcp` **[AGENT]**: `.mcp.json` and `~/.claude.json` (global and per project); the stdio command must be visible and every `${VAR}` in the environment; `doctor_mcp_data` the index a server keeps in the home (`MCP_DATA`: qmd's `~/.cache/qmd`).
  - Masked dotenv files, the audit-log state, and a `HOME` the install did not record (R-13: no log there).
- **How:** `mount_hint` proposes the exact config line (`mount.ro`/`mount.rw`/`mount.tool`, `config.ro=NAME` for a directory of `~/.config`, `agent.rw=NAME` for a `~/.claude` entry), never one the launcher would reject.

## 15. Audit mode (`main`, `:3220-3231`) — `[CORE]`

- **What:** `claude-guarded --audit …` runs `node_clean $GUARD_DIR/guard-audit.js` with no sandbox and no project. `node_clean` removes `NODE_OPTIONS`, `NODE_PATH` and `NODE_REPL_EXTERNAL_MODULE`.
- **How:** `validate_home`, `lock_check` and `verify_manifest` run first (since L3, R-23): the installed reader runs only on an intact install and the user's own home.
- **`[PARITY-CHECK]`:** Pi runs `lock_check` too (in system mode).
