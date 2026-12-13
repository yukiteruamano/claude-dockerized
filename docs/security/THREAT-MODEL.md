# Threat model — `claude-dockerized`

> Part of the security documentation set: [SECURITY.md](../../SECURITY.md)
> (index) · **THREAT-MODEL** (this file) · [RED](RED.md) (attack playbook) ·
> [BLUE](BLUE.md) (controls, detection, response) · [YELLOW](YELLOW.md)
> (secure development). Every threat id below is exercised by at least one
> test (`tests/threat-matrix.test.sh` enforces it).

## 1. Scope and assumptions

`claude-dockerized` runs an autonomous coding agent (Claude Code) inside a
Docker container on a developer workstation. The agent executes shell
commands, edits files and fetches URLs, and it can be steered by untrusted
content (prompt injection in a repo, an issue, a web page, an MCP tool
result). **The agent is treated as untrusted code execution inside the
container.**

Assumptions:

- The host OS, the Docker daemon and the user's account are trusted and
  patched. Rootless Docker or userns-remap further reduce a daemon escape.
- The container runtime enforces `--user`, `--cap-drop=ALL`,
  `no-new-privileges` and the default seccomp/AppArmor profiles.
- The user reviews what the agent changes in the project (it is read-write
  by design).
- Remote development flows (git over SSH, registries, remote MCP, APIs) must
  keep working in every policy mode: the design blocks destruction,
  exfiltration of secrets and escapes, not "talking to the network".

Out of scope: a malicious host user, kernel/runtime 0-days (container escape
through the kernel), a compromised Anthropic API, and data the user
deliberately mounts or puts in the env file.

## 2. Assets

| Asset | Where | Why it matters |
|-------|-------|----------------|
| Host account and files | outside the container | code execution as the user = full compromise |
| Provider credentials | the profile env file (`profiles/<name>/env`) → container env; `.credentials.json` of the profile home | account takeover, billing |
| Signing oracles | forwarded SSH / GnuPG agents (opt-in) | impersonation (signed commits, SSH auth) |
| MCP OAuth tokens | `.credentials.json` (native), generated-home `~/.mcp-auth` (`mcp-remote`) | access to connected services |
| Security layer | managed policy, hooks, policies, wrapper code | disabling it removes every soft control |
| Project source | the mounted project | integrity of the user's work, supply chain of their users |
| Future sessions | generated home (`~/.local/bin`, plugins, skills, MCP config) | persistence across sessions and projects |

## 3. Adversaries

| Actor | Capability |
|-------|------------|
| A1 Prompt-injected agent | arbitrary commands and file edits inside the container, within the guard |
| A2 Malicious dependency / tool | runs as the agent (npm/pip install scripts, a planted MCP server) |
| A3 Compromised upstream | pushes code or tags to the wrapper repo, or to an image input (base image, installers) |
| A4 Network attacker (MITM) | tampers with unauthenticated downloads |
| A5 Other local user (multi-user host) | races predictable paths in shared `/tmp` |

## 4. Trust boundaries

```
 upstream (A3) ──fetch──▶ [B4 update/build] ──▶ host: wrapper code, image
                                                   │
 host user ─────────────────────────────────── [B1 wrapper → docker run]
                                                   │  --user uid:gid, cap-drop=ALL,
                                                   │  no-new-privileges, managed ro mounts
                                                   ▼
                      ┌──────────── container (A1, A2) ────────────┐
                      │ Claude Code ──tool call──▶ [B2 guard hooks] │
                      │        │                                   │
                      │        ▼ writes                            │
                      │ project (rw) · generated home (rw/ro)       │
                      └──────────────┬─────────────────────────────┘
                                     ▼
            [B3 persistence: host git runs .git hooks; next session runs
             ~/.local/bin, plugins, MCP servers]
```

- **B1 host → container**: what the wrapper grants (user, capabilities,
  mounts, env, network).
- **B2 agent → tool**: what the guard lets a tool call do.
- **B3 container → host / future**: what outlives the session and is later
  executed by someone more trusted.
- **B4 upstream → host**: what an update or a build brings in.

## 5. STRIDE per boundary

| Boundary | S | T | R | I | D | E |
|----------|---|---|---|---|---|---|
| B1 | — | project settings relax the policy (T-03) | — | env secrets (T-19), metadata IP (T-25) | fork bomb / memory (T-23) | root in container (T-28), docker socket (T-20), setuid (T-21), writable rootfs (T-22), bad mounts (T-07), wrapper as root (T-27) |
| B2 | — | tamper with the guard's helpers (T-04) or policy data (T-11) | — | secret reads (T-10, T-26), allowlist shadowing (T-08), unrouted tools (T-09) | — | guard fail-open (T-11) |
| B3 | — | host-executed git config/hooks (T-01), host CLI (T-02) | integrity log (BLUE) | — | — | persistence into later sessions (T-05) |
| B4 | impostor release (T-12) | rewritten tags, unpinned inputs (T-24), CI actions (T-29), LSP installs (T-14) | release-verify workflow | — | bad update without rollback (T-13) | — |
| Host-side wrapper | — | layer drift/tampering (T-15), merge keeps `disableAllHooks` (T-16), env file in a mounted dir (T-18) | — | — | — | shared temp race (T-17) |
| Settings | false assurance from an inert sandbox (T-30) | — | — | — | — | — |
| Profiles | a project file picks the account (T-32), a global key overrides a profile login (T-33) | — | — | another account's home and secrets (T-31) | — | a profile weakens the global posture (T-34) or widens the guard with its own allow rules (T-36) |

Network exposure through `--network host` (T-06) spans B1 (information
disclosure of loopback services); since 0.5.0 it is opt-in (`bridge` is the
default).

## 6. Threat matrix

Status legend: **mitigated** (control in place, test green) · **detected**
(reported, not prevented) · **accepted** (documented residual risk) ·
**opt-in** (prevention available behind a setting).

| Id | Threat | Status | Evidence (tests) |
|----|--------|--------|------------------|
| T-01 | Host code execution via the project's `.git` (`hooks/`, `config`: `core.fsmonitor`, `core.hooksPath`, filters) and tool configs run by the host | mitigated for Bash writes (denied by the guard in every mode, also in `none`) · detected for any other route (default) · prevented for file tools (strict policy) and by strict hardening, which also overlays every existing submodule (`.git/modules/**`) and worktree (`config.worktree`) config/hooks read-only; the integrity check fingerprints them too, after every container entry point (`run`, `exec`, `mcp`, `plugin`, `debug`, `auth`, `doctor`); `git config` of executable keys (`core.hooksPath`, `core.fsmonitor`, `core.pager`, `*.helper`, `!` aliases…) and downloads/interpreter writes into protected paths are denied by the guard; a nested repo created in the working tree remains a residual risk | integrity `git hook`, `git config`, submodule config/hook; hardening `.git overlays`, submodule and worktree overlays; corpus `write-git-hook` (strict), `bash-redirect-into-git-hook`, `bash-tee-into-git-config`, `rm-rf-*`, `write-through-symlink-below-missing-dir` |
| T-02 | Host binary replacement through a read-write mount of a host CLI or token directory | mitigated (no host CLI or token directory is mounted; read-write mounts come only from the generated home and the project) | hardening `rw mounts only from the generated home or the project (T-02)` (default and strict) |
| T-03 | Managed policy override from the project: `.claude/settings.local.json`, `env` relaxing `CLAUDE_DOCKERIZED_POLICY`, startup variables (`BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`) that run project code before every tool command, or a forged `CLAUDE_PROJECT_DIR` widening the write root | mitigated (the managed `env` pins the startup variables empty; the file hook refuses an unset, relative, home, ancestor or system project dir and then allows `/tmp/claude` only) | managed policy at `/etc/claude-code/managed-settings.json` (tool-coverage, wrapper-args, dryrun); failure-modes `policy-mode file wins over env`; corpus `write-project-settings-local` (strict), `bash-redirect-into-user-settings`, `bash-redirect-into-project-settings`, `write-root-widened-by-env`; integrity `executable-keys` of the user settings |
| T-04 | Helper hijack: writable `~/.local/bin` first on PATH shadows `jq` / `node` / `claude` used by the guard | mitigated | failure-modes `fake jq/node on PATH`; entrypoint PATH order; integration planted `~/.local/bin/claude`, root-owned guard node; corpus `bash-env-startup-file`, `node-options-require` (the hooks run under `bash -p` and drop startup/preload variables), `bash-copy-into-local-bin` |
| T-05 | Cross-session persistence via read-write `.claude.json` (MCP stdio), plugins, skills, agents, commands, `.lsp.json` | detected (default) · prevented (skills: read-only in every profile; plugins/agents/commands: strict hardening; `.claude.json` stays writable) | integrity `MCP server`, `skill`, `~/.local/bin`; hardening read-only skills, plugins/agents/commands; corpus `write-user-skill` |
| T-06 | Host network exposure (`--network host`: loopback services, abstract sockets) | mitigated (bridge by default since 0.5.0; `host` is opt-in and a profile needs `--allow-loosen` for it) | dryrun `default network is bridge`; profiles `T-34: network=host over the bridge default is refused` |
| T-07 | Custom mount / project-dir validation bypass (non-canonical paths, symlinks, `$HOME`, `/`, config dirs, docker socket, arbitrary modes, shadowed managed or generated-home targets, `:`/`,` in the project path, missing host paths created by Docker as root, a forged worktree `.git`/`commondir` that mounts another host directory) | mitigated (a worktree's common dir is mounted only when the `git worktree add` back-links verify, and through the same validator) | `tests/mounts.test.sh` (canonical paths, sensitive dirs, modes, managed and generated-home targets, project dir, missing host paths, forged gitdir/commondir) |
| T-08 | Guard allowlist token (`.env.example`, `*.pub`) short-circuits every backstop or every vendored deny rule | mitigated (since guard v8 an allow rule exempts only the text it matches: the vendored rules still judge the rest, and `$(…)`, backticks and `<(…)` get no exemption; an allow rule matching the empty string fails closed) | corpus `allow-token-*`, `pub-suffix-*`, `authorized-keys-*`, `exemption-dir-*` (the file hook exempts the final path component only), `bare-ifs-*` |
| T-09 | Guard coverage gaps: `NotebookEdit` / `MultiEdit` not routed, `notebook_path` / `glob` fields ignored | mitigated | corpus `notebook-*`, `multiedit-*`, `grep-glob-*`; tool-coverage matcher |
| T-10 | Credential stores missing from the deny rules (`.credentials.json`, `.git-credentials`, `.netrc`, docker/gh configs) | mitigated | corpus `*-credentials-*`, `netrc-*`, `docker-config-*`, `gh-hosts-*`, `envrc-*`, `pgpass-*`, `aws-*`, `pkcs12-*`, `shell-history-*`, `claude-json-*`, `grep-claude-state-dir` |
| T-11 | Guard fails open: malformed payload (incl. a non-string `tool_name`), missing jq/node/timeout, corrupt or empty policy data, unknown mode, a command slow enough to outlast the hook timeout (catastrophic regex backtracking), an incomplete hooks-guard mirror | mitigated (commands over 64 KiB are denied, the policy engine runs under a 15 s deadline that denies on expiry, multi-wildcard vendored rules are linear; a session refuses to start while `guard_mirror_problem` reports the mirror) | `tests/guard-failure-modes.test.mjs`; corpus `empty-policy-mode-file-*`, `remote-override-*` (the remote-flow override never carries a chained, expanded or uploading command past the vendored rules); CI job without jq/python3 |
| T-12 | Unverified self-update: upstream compromise reaches host code, hooks and image | mitigated (after you pin a release key; the tags channel accepts only annotated signed tags whose signed name matches, never a lightweight tag on a signed commit) | `tests/self-update.test.sh` (signed / impostor / unsigned / rewritten / lightweight tags, origin pin, preview, confirmation); `install.sh` contract in supply-chain; release-verify workflow |
| T-13 | No rollback point for a bad update or failed rebuild | mitigated | self-update rollback point, `:prev` image, `rollback`; failed rebuild prints recovery |
| T-14 | Unpinned LSP/formatter installs executed on the host | mitigated | `tests/lsp-install.test.sh` (pinned, in-container, --ignore-scripts, no host npm/uv) |
| T-15 | Security-layer tampering undetected (`sync --check` compares version markers only) | mitigated | wrapper-args content-integrity (edited hook keeping its marker, tampered mirror, tampered managed policy) |
| T-16 | User settings keep security-disabling keys (`disableAllHooks`) | mitigated | migrate-settings `disableAllHooks is dropped (T-16)`; wrapper-args `sync must drop disableAllHooks`; `config sync --check` flags it |
| T-17 | Shared, predictable host temp dir (`/tmp/claude`) — race on multi-user hosts | mitigated | config-parse private temp dir (0700, symlink refused) |
| T-18 | Env file placed inside the mounted generated home | mitigated | mounts `env file inside the mounted generated home` |
| T-19 | Secrets visible through the process environment | accepted (mitigated by guard: `env`/`printenv` in any command position, `ps e`, `os.environ` and awk `ENVIRON` dumps, `/proc/*/environ` incl. globbed and backslash spellings, Grep/Glob roots under `/proc`, `/sys`, `/dev`; an interpreter can always read its own environment, so this list can never be complete) | claude-guard env-dump cases; corpus `proc-task-environ*`, `proc-dotdot-environ` |
| T-20 | Docker socket is root-equivalent on the host | accepted (opt-in, off by default; the guard denies the obvious escapes — host-root volumes in every `-v`/`--volume`/`--mount` spelling, `--privileged`, `--cap-add`, host namespaces, unconfined security options — but cannot make the socket safe) | dryrun `docker socket not mounted by default` |
| T-21 | Residual setuid/setgid binaries in the image | accepted (neutralized by no_new_privs) · opt-in `image_strip_setuid` | integration setuid inventory; CI hardened image build |
| T-22 | Writable root filesystem and group-writable toolchain | accepted (default) · opt-in read-only rootfs (strict hardening) | hardening `strict: read-only rootfs`; integration strict profile |
| T-23 | Resource exhaustion (no pids/memory limits by default) | accepted (default) · opt-in pids limit (standard/strict) | hardening `standard: pids limit` |
| T-24 | Image supply chain (base by tag, piped installers, unpinned tools) | mitigated (uv by tarball sha256; the default Claude release by its manifest sha256; other Claude versions TOFU, recorded for every built version and enforceable with `setting.require_claude_sha`; the Docker CLI, buildx and compose apt packages pinned to exact versions; the Claude installer script itself stays unpinned) | `tests/supply-chain.test.sh` (base digest, NVM commit, Node/uv/Claude versions, apt key fingerprint, Docker apt package pins); self-update `require_claude_sha refuses a version with no recorded sha256` |
| T-25 | Cloud metadata / link-local exfiltration | mitigated (dotted, decimal and mixed IPv4 forms and `fd00:ec2::254` since guard v8) | claude-guard metadata cases |
| T-26 | Secret file reads through tools (`.env`, keys, `auth.json`, symlink escapes, `~`-prefixed tool paths, backslash-escaped names) | mitigated (the file hook expands `~`/`$HOME` like Claude Code does; the backstops also see the command without quotes and backslashes) | claude-guard read cases; corpus `grep-home-root`, `grep-filesystem-root`, `glob-home-root` (recursive search roots over secret stores are refused); corpus `glob-*`, `quote-split-*` (shell globs and split quotes over secret names); denied since guard v7; known gaps `brace-expansion-env`, `variable-concat-env` in balanced/none |
| T-27 | Wrapper started as root on the host | mitigated | dryrun `root is refused` |
| T-28 | Privilege escalation inside the container (capabilities, setuid) | mitigated | dryrun rootless flags; integration caps/no_new_privs |
| T-29 | CI supply chain: mutable action tags (cf. CVE-2026-33634) | mitigated | `.github/workflows/ci.yml` SHA pins |
| T-30 | Inert `sandbox.enabled` gives false assurance (no bubblewrap in the image) | mitigated | tool-coverage `managed policy keeps the inert sandbox off` |
| T-31 | A session reads or writes another account profile's home (credentials, sessions, MCP) | mitigated (only the active profile's home is mounted; `share_skills` / `lsp_from` expose the default profile's skills and binaries read-only, and need `--allow-loosen` like any loosening) | profiles `the default home is not mounted next to it`, `nothing else of the default profile is mounted` |
| T-32 | The project picks the account of the next session (a file planted in the repo) | mitigated (the bind lives in `$CONFIG_DIR/profiles.map`, outside the project) | profiles `a file planted in the project cannot change the profile` |
| T-33 | A global secret (e.g. `ANTHROPIC_API_KEY`) overrides a profile's own login or leaks across accounts | mitigated (no global env file; only the profile's own env file is passed) | profiles `only the profile's own env file is passed` |
| T-34 | A profile weakens the global security posture silently (policy, hardening, docker socket, agents, network, integrity, memory/cpus limits, read-write mounts, an older Claude Code release), including through bytes the parser and the checks read differently (NUL, control characters) | mitigated (loosening needs `--allow-loosen`, which approves the exact value; an unapproved loosening is dropped; approvals that no longer match are pruned; the post-checks use the values the loader applied; a config, overlay, `permissions` or `profiles.map` with control bytes is ignored as a whole and a session with a refused config or overlay does not start; flagged in `list`, `doctor` and on every run) | profiles `an unapproved loosening in the overlay is dropped`, `network=host under global strict hardening is refused`, `editing the value after the approval voids it`, `a higher memory limit is refused`, `a read-write mount is refused without approval` |
| T-35 | A concurrent session deletes or corrupts another session's forwarded agent state (GnuPG mirror, keyboxd database, relay sockets) | mitigated (one mirror and one relay per session, named by PID and kind; a live session's directory is never removed, and a returned keyring is copied through a rename) | wrapper-args `concurrent sessions must not share the GnuPG mirror`, `a live session's mirror must survive another session's cleanup`, `the SSH relay must live under SOCKET_RELAY_DIR` |
| T-36 | A profile's own guard allow rules (`profiles/<name>/allow-patterns.json`) silently widen what its sessions may run, or shadow a global rule | mitigated (inert until `profile approve NAME allow-patterns` pins the file's sha256 in the overlay; editing the file voids it; `approve` hashes the copy it showed and the render merges a snapshot with the approved hash; validated like the evaluator builds rules, global ids cannot be reused, rules that match the empty string or a sample of attacks are refused, appended after the global rules; an allow rule only exempts the text it matches from the vendored deny rules, the built-in backstops still run; flagged on every run, in `list` and `doctor`; files outside every mount) | profiles `T-36: unapproved profile allow rules never reach the guard`, `T-36: editing the rules voids the approval`, `T-36: a global id cannot be shadowed` |
| T-37 | Host code execution through a host-side write that follows a symlink (or FIFO) planted by a session in a read-write part of the generated home (`settings.json(.bak)`, `.lsp.json`, `.lsp-versions`, credentials placeholder, GnuPG mirror of a reused PID) | mitigated (host writes into the generated home are staged in the unmounted `$CCODE_HOME/.wrapper-tmp` and renamed into place, which replaces a link instead of following it; only regular files are read; settings backups live in `$CONFIG_DIR/backups/user-settings`; a symlinked mount source is skipped; a reused per-PID mirror is rebuilt) | wrapper-dryrun `T-37: a planted settings.json.bak symlink is never written through`, `write_lsp_json never writes through a .lsp.json symlink`, `a FIFO settings.json is replaced by a regular file`; wrapper-args PID-reused GnuPG mirror |
| T-38 | Standalone guard on a host or toolbox install (`guard/install-guard.sh`, no container): the session runs as the user with the whole home reachable, so it can persist into the next login (shell startup files, autostart, systemd user units, cron/`at`, `authorized_keys`), leave the toolbox (`flatpak-spawn --host`), read the desktop secret stores (keyring, `pass`, browser profiles), replace the Claude Code binary, or rewrite its own guard (user-owned hooks, or the toolbox's `/etc` through the rootless container storage in `~/.local/share/containers`); in a toolbox `$HOME` is not the real home, so home-based checks miss it | partial (the guard and managed policy are installed root-owned in `/etc/claude-code`; `./homes` adds the real home to the file hook; the bash hook denies writes into those persistence paths, the Claude binaries, the container storage and `/etc/claude-code`, host escapes, user services, cron/`at` and secret-store tools; the file hook refuses those secret stores and recursive searches over `~/.local`/`~/.local/share`; no container boundary remains, so everything outside the text patterns — an interpreter writing a startup file, a passwordless privilege tool in the toolbox — stays reachable; the native sandbox is left to the user) | `tests/guard-install.test.sh` (root-owned layout, wiring, pins, drift, refusals); corpus `host-*` |

## 7. Residual risk (accepted)

- **Standalone guard (T-38).** Without the container the guard is the only
  control: the session can reach everything the user can, and an
  interpreter or a passwordless privilege tool inside a toolbox gets past
  text patterns. Prefer the container; on a host or toolbox install enable
  Claude Code's native sandbox and remove passwordless privilege escalation.

- **The guard is a heuristic, the container is the boundary.** Pattern
  matching over command text cannot be complete (quoting, encoding,
  interpreters). Everything the container can reach, a determined agent can
  reach; the controls that do not depend on text matching are B1 (user,
  capabilities, mounts) and B3 detection.
- **The project is read-write.** The agent can change or delete anything in
  it, including code that runs later on the host (tests, build scripts). Git
  hooks/config (also of submodules and worktrees) are detected by default and
  read-only under `setting.hardening=strict`; everything else needs human
  review. A session can still create a nested repository or gitlink in the
  working tree whose own `.git/config` (e.g. `core.fsmonitor`) a host
  `git status` would honour: neither overlays nor the integrity check scan the
  whole working tree.
- **Two sessions of the same profile** could swap a generated-home path
  between the wrapper's symlink check and its rename (T-37); the rename still
  replaces a link, so the window only lets the other session receive the
  wrapper's own file.
- **Provider credentials are visible to the session** (T-19): they configure
  the CLI. Keep unrelated secrets out of the env file.
- **Forwarded agents are signing oracles** while a session runs (opt-in).
- **Concurrent sessions share the profile home.** The agent state (GnuPG
  mirror and relay sockets) is per session (T-35), but two sessions of the
  same profile still share `.claude.json`, `settings.json` and the login, so
  preference writes and the OAuth refresh can race; the host `gpg-agent`
  answers one passphrase prompt at a time. Use one profile per concurrent
  session when that matters.
- **Tools without a hook.** `mcp__*` tools and `WebFetch` are not covered by the
  file/bash hooks (their payload has no common shape); `WebFetch` only has the
  metadata-domain deny rules. A recursive Grep/Glob inside the project can
  still read files the project itself holds; only roots that sweep the home or
  credential stores are refused.
- **Auto-allowed commands** (`config/user-settings.default.json`) are seeded
  only into a new user settings file; an existing one keeps its own list.
- **`setting.network=host` (opt-in, T-06)**: loopback services on the host
  are reachable. On the default bridge, services the host publishes on its
  Docker bridge interface stay reachable (`host.docker.internal`).
- **First-use trust.** The release key and the Claude binary hash are
  trusted on first use; verify the key fingerprint out of band. The first
  build of a Claude version (pinned or the Dockerfile default) warns and
  records its sha256; `setting.require_claude_sha=true` refuses it unless
  `--trust-first-use` accepts it explicitly.
