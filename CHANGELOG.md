# Changelog

Releases are signed annotated tags (`docs/security/YELLOW.md#releases`).

## 0.5.3

### Changed

- Claude Code is pinned to `2.1.341` (was `2.1.332`; `latest` channel), with the manifest checksums of that release.
- Image tools: Node.js `24.24.0` (stays on the 24 LTS line), uv `0.13.13`, pnpm `12.28.0`, Docker compose `5.8.1` (NVM `v0.41.0`, Docker CLI `29.10.1`, buildx `0.39.1` and the `debian:trixie-slim` digest are already current).
- Opt-in LSP/formatter pins: prettier `3.10.2` (typescript-language-server `6.1.0`, typescript `7.0.2`, pyright `1.1.414`, ruff `0.17.6` and gopls `v0.24.0` are already current).
- CI: `actions/setup-node` `v7.2.0` (pinned by SHA).

## 0.5.2

### Changed

- Claude Code is pinned to `2.1.332` (was `2.1.311`; `latest` channel), with the manifest checksums of that release.
- Image tools: Node.js `24.22.3`, uv `0.13.10`, pnpm `12.23.0`, NVM `v0.41.0`; Docker CLI `29.10.1`, buildx `0.39.1`, compose `5.8.0`; `debian:trixie-slim` digest refreshed.
- Opt-in LSP/formatter pins: ruff `0.17.6`, prettier `3.10.1`, typescript-language-server `6.1.0` (typescript `7.0.2`, pyright `1.1.414` and gopls `v0.24.0` are already current).

## 0.5.1

Documentation-only release on top of 0.5.0:

- `AGENTS.md`, `docs/security/YELLOW.md` and the threat matrix (T-12, T-24) state that releases must be annotated signed tags resolved as `refs/tags/vX.Y.Z` (lightweight tags are refused) and that the Docker CLI, buildx and compose apt packages are pinned.
- `update` messages name the full ref (`refs/tags/vX.Y.Z`) since 0.5.0.

No wrapper, hook, policy or test behavior changes.

## 0.5.0

### Changed (breaking)

- **The container network defaults to `bridge`** (T-06): services on the host's `localhost` are no longer reachable from the session. Services the host publishes on its Docker bridge answer at `host.docker.internal` (added on every bridge run). A config that sets `setting.network=host` keeps it (configs written by `install` always carry an explicit value); one without a network line moves to bridge and gets a one-time notice. A profile overlay that switches to `host` needs `--allow-loosen`. `hardening=strict` no longer changes the network (it is bridge already).

### Added

- Profiles can drop a global mount: `profile set NAME mount.<name> -` (an overlay line `mount.<name>=-`). Removing access needs no approval; a `-` mount in the global config is ignored with a warning.
- `profile edit NAME` checks the overlay on save like `profile set` does (unknown lines, settings a profile cannot override, invalid values or mounts, unapproved loosenings), offers to reopen it on a terminal, and exits 1 while problems remain.
- Per-profile session rules: `profile edit NAME rules` edits `profiles/<name>/CLAUDE.md`, appended after the global rules in the profile's read-only `CLAUDE.md` (never a replacement; outside every mount).
- Per-profile permission rules: `profile edit NAME permissions` edits `profiles/<name>/permissions` (`deny RULE` / `ask RULE` lines), merged into that profile's managed policy. There is no `allow`; invalid lines are skipped with a warning.
- Per-profile guard allow rules (T-36): `profile edit NAME allow-patterns` and `profile approve NAME allow-patterns [--yes]`. The rules stay inert until approved; the approval pins the file's sha256, so editing it voids the approval. They are validated like the evaluator builds rules, cannot reuse a global id, and are appended to the global rules in that profile's mirror only (new helper `lib/merge-allow-patterns.js`).
- Per-profile Claude Code release: `profile set NAME claude_version X.Y.Z` makes that profile's sessions run `claude-dockerized:claude-X.Y.Z`, built with `build --profile NAME` (sha256 recorded and enforced per version). `update`/`rollback` only touch the shared image; `clean` also removes the per-profile images.
- `profile edit` completes its file argument (`config env rules permissions allow-patterns`).
- `config show` and `profile show` mark where each value comes from: `[profile]`, `[profile, approved loosening]` or `[global; profile value dropped]` (unmarked = global config or default), and list the global mounts a profile drops.

### Internal

- The largest libraries are split by responsibility (`config-file-lib`, `mount-validate-lib`, `profile-overlay-lib`, `profile-migrate-lib`, `profile-edit-lib`), and the longest functions (`run_install_main`, `check_security_layer`, the wrapper's `main`) are split into one function per step or check. Functions moved verbatim; no behavior change.
- `install --only build` builds through the wrapper's `build` (image options and the Claude sha256 gate) instead of a bare `docker build`.

### Security

- **Host writes never follow a planted symlink (T-37, critical).** A session could make `~/.claude/settings.json.bak` (or `.lsp.json`, `~/.local/bin/.lsp-versions`, the credentials placeholder) a symlink to a host file such as `~/.bashrc`; the next wrapper command wrote through it. Host writes into the generated home are now staged in the unmounted `$CCODE_HOME/.wrapper-tmp` and renamed into place, only regular files are read (a FIFO no longer hangs the wrapper), and legacy settings backups move to `$CONFIG_DIR/backups/user-settings/`. A reused per-PID GnuPG mirror is rebuilt instead of written into.
- **Guard v8** (bash hook 8, file hook 5, `policies/VERSION` 3):
  - An allow rule (`.env.example`, a profile's approved rules) exempts only the text it matches; the vendored deny rules still judge the rest, and `$(…)`, backticks and `<(…)` get no exemption. Before, one allow token skipped every vendored rule, also in `strict`. Profile allow rules that match the empty string or a sample of attacks are refused.
  - The file hook expands `~`/`$HOME` like Claude Code does (`Write ~/.bashrc`, `Grep ~/.claude` were treated as project paths) and refuses Grep/Glob roots under `/proc`, `/sys` and `/dev`.
  - Commands over 64 KiB are denied, the policy engine runs under a 15 s deadline that denies on expiry, and 19 multi-wildcard vendored rules were rewritten to be linear (one 30 KB command took 70 s, past the 30 s hook timeout).
  - Backslash-escaped and globbed secret names (`.e\nv`, `/proc/self/env*`), more environment dumps (`env -0`, `/usr/bin/env`, `$(env)`, `ps e`, `os.environ`, awk `ENVIRON`), downloads and interpreter writes into protected paths, `git config` of executable keys, `git -c`/`--upload-pack`/`ext::`, docker `-v=`/`--volume=`/`--cap-add`/host namespaces/unconfined, `rm -rf ~/*`, `find ~ -delete`, and decimal/IPv6 metadata addresses are denied. The remote-flow override anchors registry hosts, needs an `/mcp` path segment and refuses clustered upload options.
  - `git push` in any spelling (`git -C . push`, `command git push`) asks for confirmation.
  - A non-string `tool_name` and an unset, relative, home or system `CLAUDE_PROJECT_DIR` fail closed.
- The managed policy also pins `BASH_ENV`, `ENV`, `NODE_OPTIONS` and `NODE_PATH` empty, so a project's settings cannot run code before every tool command.
- A forged worktree `.git`/`commondir` in the project could make the next session mount another host repository: the common dir is now mounted only when the `git worktree add` back-links verify, and through the mount validator.
- `hardening=strict` overlays submodule (`.git/modules/**`) and worktree config/hooks read-only too, and the integrity check fingerprints them; it now runs after every container entry point (`exec`, `mcp`, `plugin`, `debug`, `auth`, `doctor`), not only `run`.
- A session refuses to start while the hooks-guard mirror is incomplete (a missing hook script makes Claude Code skip it), or while the global config or the active profile overlay was ignored for control bytes.
- Profiles (T-34): a NUL byte in an overlay key (`setting.netw\0ork=host`) no longer bypasses the loosening guard; files with control bytes are refused as a whole; the post-checks use the loaded values; a per-profile `claude_version` other than the global one needs `--allow-loosen`; approvals that no longer match their value are pruned; `profile approve` and the guard render pin the content that was shown (T-36).
- The env file must be owned by the user with no group/other permission bits (an unreadable mode fails closed); custom mount sources must exist (Docker created them as root); project paths with `:` or `,` and container targets inside the generated home are refused.
- The host `~/.mcp-auth` is no longer created; the MCP store is `$CCODE_HOME/.mcp-auth`.
- `update` on the tags channel accepts only annotated signed tags whose signed name matches (T-12): a lightweight tag on a maintainer-signed commit no longer passes as a release.
- `install.sh` refuses a `CCODE_REF` that starts with `-` and says plainly that its signature check uses your own keyring, not the pinned trust store.
- Image supply chain (T-24): `docker-ce-cli`, `docker-buildx-plugin` and `docker-compose-plugin` are pinned to exact versions (`DOCKER_CLI_VERSION`, `DOCKER_BUILDX_VERSION`, `DOCKER_COMPOSE_VERSION`).

### Fixed

- `clean` no longer deletes the relay sockets of running sessions; a starting session's relay is no longer taken for stale.
- `doctor` probes the image the profile's sessions run (`claude_version`).
- `profile unbind` from a subdirectory no longer reports success while the ancestor bind stays; map paths with backslashes work (`awk` reads them through `ENVIRON`).
- `profile create --from` copies `permissions`, `CLAUDE.md` and `allow-patterns.json` (never approvals), so a clone is no looser than its source.
- `k=v=` keeps its trailing `=`; an empty `--profile=` is an error; `config show` no longer marks rejected overlay values `[profile]`.
- The install wizard's `save_config` keeps `claude_version`, `share_skills`, `lsp_from`, unknown keys and comments.
- A legacy `setting.env_file` outside the config dir is copied into `profiles/default/env` (0600) instead of being lost.
- Completions cover `profile migrate --no-backup --prune-backups --yes`, `logout --yes` and profile names after `profile set`.
- Documentation: `hardening=strict` does not force the bridge network (it honours an explicit `network=host`).

- **Guard v7** (`CLAUDE_DOCKERIZED_GUARD_VERSION=7`, all modes):
  - Secret names spelled with shell globs (`.en?`, `.en[v]`, `id_e*`, `.cred*`, `server.p?m`) are denied when a read/copy verb is present; a globbed word needs two literal characters, so `*`, `*.*`, `src/*.ts` stay allowed.
  - The backstops also see the command with its quotes removed, so split quotes (`.e""nv`, `id_ed"25519"`) no longer hide a secret name.
  - Bare code identifiers containing `_key_` (e.g. `grep -n profile_overlay_key_ok`) no longer trip the key-material rule; `server_key`, `deploy-key` and reading a `*_key_*` file stay denied.
  - Brace expansion and variable concatenation remain known gaps in `balanced`/`none` (corpus `brace-expansion-env`, `variable-concat-env`).
- Image supply chain (T-24): uv is installed from its GitHub release tarball checked against a pinned sha256 per architecture (no more `curl | sh` installer), and the default Claude Code release is checked against the `linux-x64`/`linux-arm64` checksums of its manifest, so the default build no longer relies on trust on first use. The Claude installer script stays the official, unpinned one; what it installs is verified.
- The Claude Code binary's sha256 is now recorded and enforced for every built version, including the Dockerfile default (before, only a version pinned with `update --claude-version` was). A build that trusts a version for the first time says so; the new opt-in `setting.require_claude_sha=true` refuses it unless `build --trust-first-use` (or `update --trust-first-use`) accepts it.

## 0.4.6

### Changed

- Documentation only: no code or behavior change.
  - `README.md` re-synced with the profile layout and the per-session agent state: accurate state tree (`profiles/<name>/{config,env,home/}` plus `profiles.map`, `trust`, `state`, `audit/`, `backups/`, `agent-relay/<pid>-<kind>/`), the relay paths, the current command list, working troubleshooting steps (no more `docker rm -f claude-dockerized`) and a complete File Reference.
  - Long run-on bullets became sub-sections and one-idea bullets; the examples are headings now; one mounts row used a `|` inside inline code and broke the table, which is fixed.
  - `SECURITY.md`, `docs/security/THREAT-MODEL.md` and `AGENTS.md` follow the matrix to T-35 and state the limits of concurrent sessions (shared profile home, one pinentry at a time).
  - Quick Start pins `CCODE_REF=v0.4.5` instead of the stale `v1.2.0`.

### Fixed

- The `0.4.4` heading was missing from this file, so its entry (LSP/formatter installs) appeared under `0.4.5`.

## 0.4.5

### Fixed

- Concurrent sessions (`gpg_agent_support` / `ssh_agent_support`) no longer interfere with each other:
  - The mirrored **public** GnuPG material is now per session (`profiles/<name>/home/.gnupg-sessions/<pid>`, `0700`, deleted when the session ends). A shared mirror let a second session delete the `keyboxd` database and the `S.gpg-agent` symlink of a running one, and the container's own keyboxd vanished with the first session. Mirrors left by a crash (or by a previous boot, which reuses PIDs) are purged by the next run; the pre-0.4.5 shared `home/.gnupg` is removed unless `GNUPGHOME` points at it.
  - Keyring files are copied through a temporary file and a rename, so a host `keyboxd` writing `pubring.kbx` while a session starts can no longer leave a torn keyring in the container.
  - Relay sockets are one directory per session **and** kind (`agent-relay/<pid>-gnupg`, `<pid>-ssh`) under the renamed `SOCKET_RELAY_DIR` (`GPG_RELAY_DIR` is still honored, its default moved from `gnupg-relay` to `agent-relay`).
  - `ssh_agent_support` relays `SSH_AUTH_SOCK` through the same mechanism when the socket lives on the per-user `/run` tmpfs (which Docker cannot bind), mounting it at `/home/coder/.ssh-agent/ssh` and pointing `SSH_AUTH_SOCK` there. Sessions keep sharing the one host agent.
  - An enabled GnuPG forwarding with no host `GNUPGHOME` no longer mounts an empty `~/.gnupg`.
- Documented the multi-session model (per-session agent state, the profile home still shared, one pinentry at a time) and added the threat it isolates (T-35).

## 0.4.4

### Fixed

- Opt-in LSP/formatter installs (`setting.lsp`, `setting.formatters`) now persist in the profile instead of reinstalling on every `run`:
  - The install script run in the throwaway container used `local` outside a function, which aborted it after `npm install` and before the links were created, so every run reported a failed install and retried (`bash: line 7: local: can only be used in a function`).
  - `tsserver` is no longer expected: `typescript@7` does not ship that bin, so the verification could never pass.
  - When any npm tool is missing, the whole wanted npm set is installed in one command (`npm install --no-save` prunes the rest of the prefix, which made ts, pyright and prettier wipe each other in a reinstall loop).

## 0.4.3

Supersedes `0.4.2`, whose tag was cut from a commit that does not descend from `master` (an install on `master` could not fast-forward to it). Same fixes, now on top of `master`.

### Fixed

- `update`:
  - A rebuild that fails after the code was fast-forwarded is now finished by the next `update` (it used to answer "Already up to date" and leave the old image); `update --check` reports the pending rebuild.
  - `rollback` restores `:prev` only when the last update rebuilt the image (a `--no-build` update used to be rolled back onto an older image), and an image-only rebuild (`--claude-version` with the code up to date) gets its own rollback point instead of moving the code back.
  - The rollback point is committed only after the fast-forward succeeds, so a refused merge keeps the previous one.
  - A release tag must carry its own name in the signed payload: a validly signed tag republished under another name is refused.
  - A checkout ahead of upstream is "up to date" (not "diverged"), and a newer release that does not descend from the checkout is reported as a divergence instead of being ignored.
  - A failed security-layer refresh after an update is reported (exit 1) instead of "Update complete"; a worktree checkout (`.git` as a file) can update; a pin that differs from the Dockerfile default is called out.

## 0.4.1

### Changed

- Claude Code is pinned to `2.1.311` (was `2.1.296`; `stable` channel).
- Image tools: Node.js `24.22.2`, uv `0.13.7`, pnpm `12.16.1`; `debian:trixie-slim` digest refreshed.
- Opt-in LSP/formatter pins: ruff `0.17.3`, prettier `3.9.10`, typescript-language-server `6.0.3`, gopls `v0.24.0`.
- `WRAPPER_VERSION` is `0.4.1`.

## 0.5.2

### Security

- **Guard v6** (`CLAUDE_DOCKERIZED_GUARD_VERSION=6`): fewer false positives in `balanced`, measured on a corpus mined from real sessions (`tests/fixtures/guard-fp-corpus.tsv`: 14 of 23 benign commands were denied, now 0; payload shapes stay denied, 2,500 fuzzed payloads per variant at 100%). `strict` is unchanged.
  - The payload check measures a path segment by segment, so an upper-case directory (`/WORK/…`), a long slug, a timestamped migration name or a path with a digest inside no longer reads as a base64 token; a token is a payload only when 32 or more of its characters are not explained by a path part or an id.
  - Hex ids of md5, sha224 and `0x` EVM address / transaction hash lengths join the digest lengths, and bech32 addresses (`bc1…`, `tb1…`, `ltc1…`) are recognised. `xxd` counts as a decoder only with `-r`.
  - `base64-decode-exec-en-1`, `base64-decode-exec-ru-1` (any `decode` before a later `run` in a chained command) and `xxd-exfil` are dropped in `balanced`. In their place a narrow check denies a decoder (`base64 -d`, `b64decode`, `atob(`) whose output is evaluated on the same line (`eval`, `source`, `sh -c`, `bash -c`), reported as `base64-decode-exec-line`.
  - Known gap: a base64url payload split with hyphens still passes in both modes (listed as XFAIL in `tests/guard-eval.test.mjs`).
- **Guard v5** (`CLAUDE_DOCKERIZED_GUARD_VERSION=5`):
  - `balanced` no longer applies the vendored `base64-payload-1` / `base64-payload-2`, which denied any 40+ character run before or after `run`/`exec` (container ids, commit hashes, long paths or script names next to `npm run` / `docker exec`). In their place `hooks/guard-eval.js` checks, in balanced only, for a whole-word `run`/`exec` and a base64-looking token on the same line, before or after it (reported under the same rule ids). Not a payload: a path or script name made of words (lower-case, camelCase or PascalCase, digits allowed), a hex run of a digest length (40/64/96/128) unless a decoder such as `pack`, `fromhex`, `xxd`, `hex` or `Buffer` is on the line. Hex of any other length, and random letters, still count as a payload. `strict` keeps the vendored rules unchanged. The vendored `policies/*.json` are untouched.
- **Guard v4** (`CLAUDE_DOCKERIZED_GUARD_VERSION=4`; installs refresh on the next run, the previous copy is kept as `.bak`):
  - Both hooks run under `#!/bin/bash -p` and drop startup/preload variables, so settings `env` can no longer make them exit 0 early; the managed policy pins the preload variable empty.
  - The balanced/none remote-flow override applies only to a single plain command: chained, expanded, redirected or uploading commands are judged by the vendored rules.
  - Bash writes (redirects, `tee`, `cp`, `mv`, `rm`, ...) to `.git/hooks`, `.git/config`, project/user `settings*.json`, `~/.local/bin` and skills are denied in every mode; `rm -rf` of `~`, `$HOME`, `.` and `..` is denied.
  - File hook: writes below a symlink over a directory that does not exist yet are caught (`realpath -m`); exemptions (`*.pub`, `.env.example`, `authorized_keys`, `public-keys.d/`) apply to the final path component only; relative reads resolve against the project; recursive Grep/Glob roots over `$HOME`, `/` and credential stores are refused; `CLAUDE_DOCKERIZED_PROJECT_DIR` no longer widens the write roots; strict mode also protects `.mcp.json`, `.gitmodules`, `.claude/commands` and `.claude/agents`.
  - More secret names: `.envrc`, `.pgpass`, `.aws/`, `*.p12|pfx|jks`, shell history, `.claude.json`, `/proc/**/environ` (also via `task/` and `..`), `$IFS` obfuscation, upper-case `.PEM`/`.KEY`.
- The project's own container path is validated like a custom mount (`~/usr`, `~/etc`, `~/bin` ... are refused); mount targets are normalised before the shadowing check.
- Mount sources: credential stores in `$HOME` (`.aws`, `.kube`, `.docker`, `.claude`, `.netrc`, `.npmrc`, ...), `/root`, `/run`, `/proc`, `/sys`, `/dev`, `/etc` secrets and every container runtime socket are refused.
- An env file readable by group/others is refused (was a warning); `GPG_RELAY_DIR` overrides must be inside the config dir or named `gnupg-relay*`.
- The session integrity check also fingerprints the command-running keys of the user `settings.json`.
- `check_security_layer` verifies the pinned `policy-mode`.
- New default user settings (new installs only) no longer auto-allow `find`, `pnpm *`, `npm run *`, `make *`, `uv run *` or `git commit`.

### Changed

- `lib/config-lib.sh` (3.6k lines) is split into `config-lib`, `mounts-lib`, `layer-lib`, `agent-lib`, `lsp-lib` and `wizard-lib` (function bodies unchanged); the session-rules template moved to `config/session-rules.md`; `ensure_claude_dockerized_config` and `load_config` are composed of small functions; `run`/one-off commands share `build_session_args` and `run_docker_session`.
- `exec` requires the message before any option.
- `run-simple.sh` builds through the wrapper (pinned version and build args apply).
- `WRAPPER_VERSION` is `0.3.0`; a test keeps it from falling behind the latest tag.

### Tests

- 46 new guard-corpus cases, a mount/target/env-file/relay matrix in `tests/mounts.test.sh`, user-settings integrity cases, and `tests/commands.test.sh` (models, stats, debug, exec, uninstall, upgrade/rollback, refusals).
- The hook tests execute the scripts directly (shebang included); `tests/run-all.sh` lists self-skipped suites and `--no-skip` fails on them.
