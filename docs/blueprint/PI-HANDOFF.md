# Blueprint — handoff to pi-dockerized

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The list
of what claude-dockerized has and pi-dockerized (`solo-guard`, compared at
`215c4eb`, guard 22) lacks, written for the agent that works on Pi after the
v0.1.0 tag (roadmap L7 step 50). Each item names where to read the Claude
side: the commit, the function and the tests. The state of every component
is in [PARITY.md](PARITY.md); what differs on purpose is in
[DIVERT.md](../../DIVERT.md) and is not to be ported.

Roadmap commits: L0 `1d5a732` (DIVERT, roadmap, shared corpus), L1
`0e0eb04` (bash v23, file v17), L2 `0a6f84a` (bash v24, file v18), L3
`da6b15c` (launcher, file v19), L4 `218c109` (installer), L5 `5f0443d`
(configuration and toolchains), L6 `9fe7632` (DIVERT only), L7 `43e78d0`
(threat ids, accepted risks, this handoff), then the documentation audit
after L7 (bash v25, file v20; items 6 to 8 below).

## 1. Security, port first

1. **`exec_clean` through fd 7** (R-20). Pi runs
   `exec /usr/bin/env -i "${vars[@]}" "$@"`, so every value of the session's
   environment is on `env`'s argv, readable in `/proc/<pid>/cmdline` by any
   process of the user. Claude hands the environment to bash on a
   descriptor and runs `exec -c` (`bin/claude-guarded` `exec_clean`, commit
   `5a6ecf5`).
2. **A complete `dotenv_key_forbidden`** (R-22). With `setting.dotenv=env`,
   Pi lets provider keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) through from
   the project's `.env`; its block refuses only endpoint names. Claude:
   `dotenv_key_forbidden` (every `ANTHROPIC_*`/`CLAUDE_*` name and the
   variables that steer runtimes, proxies and package managers), tests
   `dotenv=env` in `claude-guarded.test.sh`.
3. **`claude-guard` in `CACHE_HIDDEN`** (R-21). A Pi session with
   `setting.cache=persist` can rewrite `~/.cache/claude-guard` (Claude's
   `e2e.stamp`, reports, passwd copy). Claude already hides `pi-guard` and
   protects `~/.local/{state,share}/pi-guard`.
4. **Absolute `TIMEOUT_BIN`** in `setup_ssh_agent`/`setup_gpg_agent`: Pi still
   runs `timeout` from `PATH` there.
5. **`validate_home`** (R-9, L3): `HOME` must be the passwd home or one the
   install recorded, owned by the user, checked before the config and
   `--audit`; the config dir ignores `XDG_CONFIG_HOME`; the config and env
   files must be the user's and not writable by others;
   `DISTROBOX_HOST_HOME` counts only when it holds `$HOME` or is recorded;
   `GPG_TTY` only as a terminal device. Tests `R-9`, `T-54` in
   `claude-guarded.test.sh`.
6. **A trusted `PATH` for the launcher itself** (T-04, audit after L7). A
   project `.envrc` with direnv's `PATH_add bin` puts an absolute project
   directory first in the caller's `PATH`, and every helper the launcher
   runs before its preflight (`readlink`, `getent`, `id`, `dirname`, `cat`)
   came from there. Claude sets `PATH=/usr/bin:/bin` when the script is
   run, not sourced (`TRUSTED_PATH`), and only the test seam restores the
   caller's. Check every program `pi-guarded` runs before its own checks.
   Tests `T-04 … planted PATH` in `claude-guarded.test.sh`.
7. **More forbidden variable names**: `DISPLAY`, `WAYLAND_DISPLAY`,
   `WAYLAND_SOCKET`, `XAUTHORITY`, and the wildcards `PERL5*`, `GIT_SSH*`
   (`GIT_SSH_VARIANT`), `*ASKPASS` (`SUDO_ASKPASS`) in `env_key_forbidden`.
8. **An env file writable by others is refused** (exit 2), not only warned
   about: its values reach the session (`config_path_safe` on the env file).
   `autoinstall.sh` keeps the homes the install recorded and a non-default
   `--prefix` on an update (Pi: check `site.json`'s `agentHome`).
9. **The synthetic gitconfig ignores the caller's git variables** (T-04,
   second audit). A project `.envrc` exporting `GIT_CONFIG_GLOBAL` or
   `XDG_CONFIG_HOME` chose the gitconfig the launcher read, and its
   `core.excludesFile` could name `~/.ssh/id_*`, copied into the session.
   Claude reads the user's global config through `git_global` (those
   variables unset, `HOME` the real one) and copies the ignore file only
   through `git_ignore_ok` (a regular file under 256 KiB, not in the
   project, not a protected source). Tests `T-04 … excludesFile` in
   `claude-guarded.test.sh`.

## 2. Launcher

10. **`HUP`/`TERM` traps in every mode** (R-19, L3). Before the session they
    end the launcher (the `EXIT` trap removes the session cache); during it
    they only record the signal, so the git, agent-config and settings
    reports still run, are kept in the state dir and shown by the next start
    (`session_reports`/`pending_reports`). Pi sets only an `EXIT` trap.
11. **`bwrap_features`** (L3): the bwrap options the sandbox needs, read from
    `bwrap --help`, with the version in the message.
12. **`setting.tool_homes=ro|cache|rw`, default `cache`** (L5): the homes stay
    read-only, their download directories (`TOOL_DOWNLOADS`: Cargo's
    `registry/` and `git/`, Go's `pkg/mod`, Bun's `install/cache`; a pnpm
    store as a whole) follow `setting.cache`. Claude: `tool_download_dirs`,
    `add_home_mounts`; tests `L5 *` in `claude-guarded.test.sh`.
13. **Claude's extras to `config.ro=NAME` / `config.rw=NAME`** (L5; Pi has
    the settings themselves): `CONFIG_RW_NEVER`, `CONFIG_SECRETS` masked, a
    link refused, `rw` never over a `setting.path` directory. Claude:
    `config_name_refused`, `config_mount_dir`, `mount_hint`.
14. **Diagnostics** (L5): `doctor_downloads` (where dependencies end up, a
    `go.mod` asking for a newer Go under `GOTOOLCHAIN=local`, a pinned Rust
    toolchain not installed), `shim_target` (a pnpm/npm shim counts only
    when its package is visible), `doctor_mcp_data` (qmd's index), and the
    reference image's tools in `doctor_languages`.
15. **The post-session settings report** (L3), only as far as it applies:
    Pi keeps its `settings.json` read-only (DIVERT D-3), so only a writable
    agent file needs the watched-keys report.

## 3. Installer

16. **Tool-based detection** (L5, `install.sh` `ask_tool`): `go env GOPATH`
    when `GOPATH` is not exported (and an `auto.conf` note to put it in the
    env file, since `~/.config/go` is hidden), `pnpm root -g` and
    `$PNPM_HOME/global`, `python3 -I -m site --user-site`;
    `config.ro=composer` for composer's `vendor/bin` on `PATH`.
17. **The toolbox fixture** (L5): `tests/fixtures/toolbox-fedora45` and
    `tests/toolbox-fixture.test.sh`, the reference image's home checked
    through detection, `--dry-run` and `--check` without a sandbox.
18. **CI on node 22 and 24** (L5): the hooks run whatever `/usr/bin/node`
    holds; Fedora 45's is 24.

## 4. Bash guard

19. **The upload catalogue of bash v23** under strict: `wget2`, `wcurl`,
    `svn commit`/`import`, inline interpreter code that sends a body; and the
    wrapper arity tables (`wrapper_skip`: `flock`, `strace`, `chroot`,
    `firejail`, `bwrap`, `tmux`, `screen`, `script -c`).
20. **Bash v24**: `DOCKER_HOST` aimed at this machine (`tcp://127.0.0.1`,
    `localhost`) is local, `keytool -list` of a keystore, a strict refusal
    of a network client sending a credential program's output, the
    launcher's own settings dir as a protected path, a credential-named
    prefix in a narrowed `env | grep` (`^GITHUB_TOKEN`).
21. **`docker -v $HOME` and `/run/user`** rules of bash v22, if Pi lacks
    them `[To be verified]`.
22. **Bash v25**: under strict an upload of local data is refused even when
    an earlier part of the command is asked about (`git push && curl -T …`
    asked instead of refusing). Check that Pi's strict refusal is not
    turned into a question by an earlier `ask`. Corpus
    `audit-strict-upload-after-git-push`.

## 5. To report back to claude-dockerized

Claude needs these answers from Pi's side. The first four are settled in
Claude for v0.1.0 ([DIVERT D-16](../../DIVERT.md), roadmap L7 step 47):
where Pi does the same, the entry is dropped; where it does not, Pi either
takes Claude's choice or keeps the divergence.

- `agent.rw` detection: Pi's `install.sh user` adds `agent.rw` for every
  unknown entry of its agent dir; Claude only lists them as comments
  (`install.sh` `readonly_claude_entries`), so a new entry stays read-only
  until the user names it.
- The test seam: Claude's needs `CLAUDE_GUARD_TEST=1` plus
  `CLAUDE_GUARD_TEST_ROOT`, never for root and never for a root-owned or the
  installed launcher. Pi's conditions.
- `install.sh check`: Claude exits 1 on any problem. Pi's exit code.
- The nested `.git` cap: Claude scans 4 levels deep (`GIT_SCAN_DEPTH`) and
  binds at most 64 (`GIT_MOUNT_MAX`), the project's own `.git` outside the
  cap (R-17, accepted). Pi's values.
- `HOME_SPELL`: does Pi assume the `/var/home/<u>/toolboxes/<n>` layout
  (R-12)?
- Pi's T-56: what it covers, so THREAT-MODEL can point to it.
- A user allow list under strict (`allowed_tools`, `allow.json`): does Pi
  keep one (DIVERT D-15)?
