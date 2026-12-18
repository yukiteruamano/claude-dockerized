# Roadmap to v0.1.0

The path from the current `solo-guard` branch to the release tag `v0.1.0`:
behaviour parity with pi-dockerized (guard 22, `215c4eb`), the open risks of
[blueprint/RISKS.md](blueprint/RISKS.md) fixed or accepted, and the Fedora
toolbox the project is used in as the reference environment. After the tag,
pi-dockerized follows the same path to its own `v0.1.0` (batch L7, step 50).

Ground rules:

- **Parity is behaviour.** The shared corpus
  (`tests/fixtures/shared-corpus.json`, `scripts/import-pi-corpus.mjs`) is the
  acceptance test. Intended differences live in [../DIVERT.md](../DIVERT.md);
  every other difference is drift.
- **One batch, one commit.** Each batch: edit, add the test and its
  still-allowed neighbour, run the affected suite, run the full suite in the
  background, update the docs and [blueprint/PARITY.md](blueprint/PARITY.md),
  scan with gitleaks, commit. Pushes only on request.
- **Versions.** A hook whose behaviour changes bumps `CLAUDE_GUARD_VERSION`;
  the release tag sits on top (`claude-guard v0.1.0 (bash vN, file vM)`).
- **⟳ Reinstall points.** The installed guard judges the session that edits
  this repository. At the marked points the maintainer runs
  `./autoinstall.sh` (or `./install.sh install`) as themselves, outside the
  session (before L4: `sudo --preserve-env=HOME ./install.sh install`).

Status marks: `[ ]` to do, `[x]` done, `[~]` in progress, `[-]` dropped (with
the reason, or moved to DIVERT).

## L0 — Preparation (docs and tests, no behaviour change)

- [x] 1. This roadmap.
- [x] 2. [DIVERT.md](../DIVERT.md), D-1 to D-10, install modes highlighted.
- [x] 3. Shared corpus: `scripts/import-pi-corpus.mjs` imports Pi guard 22's
  `benign`, `hostile` and `tools` corpora in Claude Code's terms;
  `tests/guard-shared-corpus.test.mjs` runs it; every current difference is
  listed in `tests/fixtures/shared-corpus-xfail.json` with its batch or
  DIVERT id. The xfail list is the visible measure of the gap. Baseline
  (Pi `215c4eb`, bash v22 / file v16): 962 cases, 2588 case/mode checks
  pass, 276 differ (98 cases): 102 for L1 (steps 6, 12a), 142 for L2
  (steps 13, 13a, 14), 32 kept on purpose (DIVERT D-2, D-3, D-4).
- [x] 4. Corpus cases for a false positive found in this toolbox: a `->`
  inside a quoted string is read as a redirect, so
  `echo "x -> $(readlink -f ~/.local/bin/marksman)"` is refused as a write
  into a protected bin dir (bash v20 `L1498`, still in bash v22 `L1611`).
  Two `known_gap` cases (`quoted-arrow-*`) and two neighbours that must stay
  refused (a real redirect into `~/.golang/bin` and `~/.local/bin`) are in
  `tests/fixtures/guard-corpus.json`. Fixed in step 15.

## L1 — Hooks: security (bash v22→v23, file v16→v17)

- [x] 5. R-10: `python3 -I` in the three parsers; unset `PYTHONPATH` and
  `PYTHONHOME` in the hooks.
- [x] 6. R-24: more wrappers in `cmd_index`: `flock`, `strace`, `ltrace`,
  `chroot`, `firejail`, `bwrap`, `unshare`, `setsid` (strace and flock are
  installed in the reference image). Also `taskset`, `chrt`, `setpriv`,
  `fakeroot`, `busybox`, `screen`, and the command strings of `tmux`,
  `screen`, `flock -c` and `script -c` (`setsid` was already one).
- [x] 7. R-11: resolve `~user` in `target_kind` and `home_search_segment`.
- [x] 8. R-12: build `HOME_SPELL` from the installed `homes` file instead of
  a hardcoded `/toolboxes/`.
- [x] 9. R-14: the deny rule and `PROTECTED` follow `--prefix` (hook and
  renderer).
- [x] 10. R-25: remove the dead `pipe_to_shell`.
- [x] 11. Upload catalogue against the reference image: `wget2`, `wcurl`,
  `svn commit`/`import`, `rsync`/`scp`/`sftp`, `7z` with a password,
  `php -r`/`perl -e` with network, `bun`/`node` with fetch. Each with a
  hostile case and a benign neighbour. (`rsync`/`scp`/`sftp` were already
  judged. `7z -p` makes no upload by itself: the command that sends the
  archive is refused, so it gets no rule of its own.)
- [x] 12. A test for `~/.keychain` (already in `protected_source`).
- [x] 12a. (Done: the shared-corpus xfail list went from 276 to 174
  entries, none of them `ROADMAP L1`. The test home is now a real
  directory, which also showed that a home under `/tmp` counted as a
  scratch dir for the destructive rules; fixed.)
  What Pi guard 22 refuses and bash v22 / file v16 let through
  (shared corpus, `ROADMAP L1 step 12a` entries): reads of `~/.ssh`
  (`config`, `known_hosts`); a secret path with a trailing slash; home
  searches spelled `~/.`, `~/./`, `/home//user` or the whole `$HOME`; the
  global git hooks dir; reads of the guard's audit log; a script written
  and run in one command; a secret name read back from a file (`while
  read`, `xargs`); container escapes (docker socket, `--device`,
  `--privileged`, `podman`/`buildah unshare`) and the rootless container
  storage; shell and REPL histories; the D-Bus session bus (`dbus-send`,
  `busctl --user`); secret readers the scanner misses (`ag -g`, `grep -T`,
  brace lists); `jq import` with a search path; a symlink planted inside
  `~/.claude`; reads under `/run/host`; `WebFetch` to a cloud metadata
  endpoint (already denied by the managed policy; the hook should agree).

## L2 — Hooks: behaviour parity with Pi guard 22 (bash v23→v24, file v17→v18)

- [x] 13. Pi's false-positive fixes: `gh pr|issue|release|discussion` titles
  and bodies as data; `find -name '.env*'` without an action; `yq` field
  paths, and refuse `yq load()`; `*.env` only as a path word; GitHub MCP
  search tools as network tools; also `shutdown` as a script argument, the
  environment filtered to one variable or prefix (decide whether
  `env | grep ^CLAUDE_` goes to DIVERT: `CLAUDE_CODE_OAUTH_TOKEN` is a
  credential), `DOCKER_HOST`, secret names as words in appended text,
  `process.exit` in inline node, copying out of `~/.claude/skills`.
  **Decided:** `env | grep ^CLAUDE_` stays refused ([DIVERT D-11](../DIVERT.md#d-11--the-environment-filtered-to-the-agents-prefix-agent-specific));
  one named variable passes. *Done (bash v24, `guard-eval.js` excludes
  `node-e-json`, `env-direct-3`, `curl-upload-1/2` in balanced like Pi);
  GitHub MCP searches stay allowed because a prose query only names files
  by their paths.*
- [x] 13a. Behaviour Pi has and Claude lacks (shared corpus, `ROADMAP L2
  step 13a` entries): `name.env` files everywhere (`.prod.env`, `*.env`
  globs, reads from inline node/python/ruby, `curl -F f=@prod.env`, MCP
  search tools aimed at dotenv files); command text in the fields of a
  shell-like MCP tool; destructive MCP tools (delete with force) asked
  about; writes to what later sessions load from the project
  (`.claude/commands`, `agents`, `skills`, `workflows`) asked about,
  refused in strict; the agent changing itself from the session
  (`claude update`, `claude plugin install`). **Decided:** a nested
  `claude --bare` is refused in every mode (a plain `claude -p` stays, the
  managed policy judges it), and deleting a package's config under
  `~/.config` is refused like Pi. *Done (bash v24, file v18): Pi's
  `ENV_FILE_NAME`; MCP command values go through the Bash hook, short
  values naming a dotenv file are refused, tools that delete are asked
  about; `~/.config/claude-guard` is protected with Pi's package dirs.*
- [x] 14. More credential CLIs: `az`, `oc`, `heroku`, `fly`,
  `docker-credential-*`, `npm config get _authToken`,
  `gh auth status --show-token`, `aws ecr get-login-password`,
  `kubectl create token`, `vault print token`; a redirect to a file stays
  allowed. *Done (bash v24): most were already there; added
  `config view --flatten`, `oc whoami -t`, `doctl`, `gopass show`,
  `git credential-<helper> get`, `vault token lookup`, `keytool -list` of a
  keystore, and under strict a network client sending the output.*
- [x] 15. The false positive of step 4: the write-verb rule must not see a
  redirect inside a quoted string (drop the `known_gap` markers). *Done
  (bash v24): `write_match` judges the redirections the scanner saw; `>|`,
  `&>`, quoted targets and brace lists still count.*
- [x] 16. The shared corpus without L1/L2 xfail entries; what remains is
  justified in DIVERT. A Pi corpus refresh before the tag (re-run
  `scripts/import-pi-corpus.mjs`, triage with
  `GUARD_SHARED_CORPUS_BASELINE`). *Done: 174 → 35 entries, all DIVERT
  (D-2: 24, D-3: 6, D-4: 2, D-11: 3). Pi's `solo-guard` is still at
  `215c4eb` (fetched 2026-12-17), so the corpus is current; repeat the
  refresh at L8.*

⟳ **Reinstall 1.**

## L3 — Launcher: robustness and security (file v18→v19)

- [x] 17. R-9 (high: direnv is installed): validate `HOME` and
  `XDG_CONFIG_HOME` against passwd and the toolbox home before loading the
  config; test with a hostile `.envrc`. *Done: `validate_home` (passwd home
  or `./homes`, owned by the user) before the config and `--audit`;
  `CONFIG_DIR` is always `~/.config/claude-guard` (launcher and
  `install.sh user`), a different `XDG_CONFIG_HOME` is reported as ignored;
  config and env files must be the user's; `DISTROBOX_HOST_HOME` only when
  it holds `$HOME`; `GPG_TTY` only as a terminal device.*
- [x] 18. R-30: `bind_host_file` binds a copy of an `/etc` file the host
  replaced (`resolv.conf`).
- [x] 19. R-16: test the passwd bind before using it; warn instead of
  failing.
- [x] 20. R-31: session cache owner `PID STARTTIME PIDNS`; reap on every
  start; wait a day for a cache owned from another PID namespace.
- [x] 21. R-19: `HUP`/`TERM` traps in every mode, so the git and
  `~/.claude.json` reports always run. *Done: during the session the
  handlers only record the signal; the reports are also kept in
  `~/.cache/claude-guard/session-report.*` and shown by the next start.*
- [x] 22. R-23: `lock_check` and `verify_manifest` before `--audit`.
- [x] 23. R-18: whole-tree dotenv scan (depth 64, 2048 files), following
  links inside the project (never into `.git`), deduplicated, with a warning
  at the cap.
- [x] 24. R-29. **Decided:** nothing of `~/.claude` can be hidden: a
  `hide=` of `~/.claude`, an entry inside it or `~/.claude.json` is a
  configuration error ([DIVERT D-12](../DIVERT.md)).
- [x] 25. Report the dangerous keys of `settings.json` that changed during
  the session (`apiKeyHelper`, `statusLine`, `env`, `permissions`, `hooks`;
  mitigates R-2, DIVERT D-3). *Done: `SETTINGS_WATCHED` also has the AWS
  and OpenTelemetry helpers, `fileSuggestion`, `disableAllHooks`, plugins,
  marketplaces, MCP approvals and `forceLogin*`.*
- [x] 26. Accept a project under a toolbox home nested in a host dot
  directory. *Done in the launcher and in the file hook
  (`project_dir_problem`, file v19: the hook refused it too).*
- [x] 27. Protect `~/.local/{state,share}/pi-guard` (R-21, Claude side).
- [x] 28. Check `-O` on every candidate of `host_home_walk`.
- [x] 29. Preflight: check the `bwrap` version against the features used
  (`--overlay`, `--args`, `--perms`, `--ro-bind-data`) with a clear message.
  *Done: `bwrap_features` reads `bwrap --help` (the options, not a version
  table); overlays stay optional.*

⟳ **Reinstall 1b** (file v19: step 26 takes effect in the installed hook).

## L4 — Installer

- [x] 30. R-27: minimal root step. The user prepares the stage (render,
  self-test); root copies a closed list of files, runs no repository code,
  and swaps the tree with `mv --exchange` (coreutils ≥ 9.5; a fallback when
  missing). Done: `install-system.sh`, which reads the stage as its owner
  (`setpriv`); `install.sh install` and `uninstall` run as the user and
  call `sudo` for it.
- [-] 31. R-26: `user`/`check` verification under
  `~/.cache/claude-guard/verify.*`. Dropped (maintainer's decision): the
  launcher and the file hook refuse a project in `~/.cache`; the private
  `mktemp -d` in `$TMPDIR` stays, R-26 accepted ([DIVERT D-13](../DIVERT.md)).
- [x] 32. R-13: warn in `install` and `doctor` when the toolbox home is not
  in `homes`. The user-run install records it by construction.
- [x] 33. Guided `autoinstall.sh` (prerequisites, questions, floor-change
  confirmation, every option, `--help`), `autoinstall.sh --diff`,
  `install.sh --print-auto-conf`, `setting_defaults` and
  `CONFIG_LIST_KEYS` with a test that keeps them in step with
  `load_config_file`. Also `--dry-run` and `--accept-weaker`.
- [x] 34. `policies/.upstream-version` and `scripts/refresh-policies.sh`
  (with `scripts/policy-merge.mjs` and `tests/refresh-policies.test.sh`).

⟳ **Reinstall 2.**

## L5 — Configuration and toolchains (reference image)

- [x] 35. `config.ro`/`config.rw` with `CONFIG_NEVER`/`CONFIG_RW_NEVER` and
  detection (`config.ro=composer` when its `vendor/bin` is on PATH).
- [x] 36. `setting.tool_homes=ro|cache|rw`, default `cache`: `bin/` and the
  start-up files stay read-only; the download dirs (Cargo `registry/` and
  `git/`, Go `pkg/mod`, the pnpm store, bun `install/cache`) follow
  `setting.cache`: writable and kept under `persist` (balanced, none),
  empty and thrown away under `session` (strict). uv's interpreters and
  tools stay read-only. `[CORE]`, also for Pi.
- [x] 37. Ask the tool, not only the variables: `go env GOPATH` (covers
  `~/.golang`), `pnpm root -g` and `PNPM_HOME` even when off PATH, pip
  `--user` `site-packages` (read-only).
- [x] 38. Fix the stale "read-write" comment of `detect_auto_conf`.
- [x] 39. `doctor` warns when a read-only tool home will stop a download
  (dependencies not in the cache, `GOTOOLCHAIN` asking for another Go).
- [x] 40. `doctor_languages`/`doctor_tools` for the reference image: PHP
  (php, composer, intelephense), Solidity (solc), CMake (cmake-format,
  cmake-lint), Docker (hadolint, docker-langserver), Markdown
  (markdownlint-cli2, marksman), YAML (yamllint, yaml-language-server),
  Python (ruff, ty, pylint, pytest, debugpy), Go (gopls, golangci-lint),
  Rust (rust-analyzer), shell (shellcheck, shfmt, bash-language-server),
  JS/CSS (prettier, stylelint, typescript-language-server).
- [x] 41. `doctor_mcp`: check the command and index of home MCP servers
  (qmd).
- [x] 42. Fixture `tests/fixtures/toolbox-fedora45/`: a fake home with the
  image's layout (uv tools linked from `~/.local/bin`, `marksman`, pnpm
  global, `~/.cargo`, `~/.golang` with `shfmt`, `~/.bun`, pip `--user`,
  composer); `auto.conf` and the mounts checked with `--dry-run`, no real
  sandbox.
- [x] 43. Hook suites under node 24 (`/usr/bin/node`) and node 22.

⟳ **Reinstall 3** (launcher and `install.sh user` only, no hook change: the
L5 mounts and diagnostics take effect; one reinstall covers 2 and 3).

## L6 — Features with a pending decision

- [-] 44. The log's `answer` field: prototype a `PostToolUse` hook matched by
  `tool_use_id`. **Dropped:** Claude Code fires no event when the user
  rejects a prompt, so it would take a second managed hook on every call to
  log only the approvals ([DIVERT D-14](../DIVERT.md)).
- [-] 45. `setting.allowed_tools` and a user `allow.json` (strict).
  **Dropped:** strict asks about everything it does not refuse; balanced is
  the mode for fewer questions ([DIVERT D-15](../DIVERT.md)).

## L7 — Closing parity

- [x] 46. Threat ids T-53, T-54, T-55 and T-58 in
  [THREAT-MODEL.md](THREAT-MODEL.md) and the threat matrix; T-50, T-51,
  T-52 and T-57 point to DIVERT. (Pi's T-56 has no row in Claude's matrix,
  `[To be verified]`: asked in [PI-HANDOFF.md](blueprint/PI-HANDOFF.md) §5.)
- [x] 47. Small differences: `agent.rw` detection for unknown `~/.claude`
  entries, the test seam, `check`'s exit code, the nested `.git` cap. Each
  is aligned or moved to DIVERT. (Claude keeps the stricter choice of each,
  [DIVERT D-16](../DIVERT.md); Pi's side is asked in PI-HANDOFF §5.)
- [x] 48. R-7 (run by the maintainer): `claude-guarded --shell` and
  `findmnt -R /` in the toolbox; hide what is exposed for no reason.
  (Nothing exposed for no reason: what stays readable is recorded and
  accepted in [RISKS.md](blueprint/RISKS.md) R-7.)
- [x] 49. Accepted risks recorded as such in RISKS.md: R-1, R-3, R-4, R-5,
  R-6, R-8, R-15, R-17, R-28.
- [x] 50. The Pi list (for the pi-dockerized agent, after the tag), in
  [blueprint/PI-HANDOFF.md](blueprint/PI-HANDOFF.md):
  `exec_clean` through fd 7, `claude-guard` in `CACHE_HIDDEN`, absolute
  `TIMEOUT_BIN`, a complete `dotenv_key_forbidden`, `HUP`/`TERM` traps,
  `docker -v $HOME` and `/run/user` rules, the `settings.json` report (as
  far as it applies), `tool_homes=cache`, tool-based detection, the upload
  catalogue, and everything new in L1–L5.

## Audit after L7 (bash v24→v25, file v19→v20)

A review of the documentation against the code, with the code fixed where
it was wrong:

- [x] Strict refuses an upload of local data before any question
  (`git push && curl -T …` was asked about).
- [x] The project's `.claude/skills` is asked about (refused in strict), not
  refused in every mode; `~/.claude/skills` in a home stays refused.
- [x] The file hook names its real version in refusals (it said 18).
- [x] The launcher runs with `PATH=/usr/bin:/bin` (T-04: a direnv
  `PATH_add` planted its helpers); `DISPLAY`, `WAYLAND_*`, `XAUTHORITY`,
  `PERL5*`, `GIT_SSH*` and `*ASKPASS` are forbidden names; `lock_check`
  covers every file of `/etc/claude-code`; an env file writable by others
  is refused.
- [x] `autoinstall.sh` keeps the recorded homes and a non-default
  `--prefix` on an update.
- [x] The threat matrix test reads every corpus `known_gap` (per-mode maps
  too); T-26 is `partial`.
- [x] Docs brought in line: POLICY, INSTALL, CLAUDE-GUARDED, THREAT-MODEL
  (R-1 in §5), GUARD-RULES, the blueprint parts, PARITY and PI-HANDOFF,
  `share/config.example`, README, AGENTS, CLAUDE.md, SECURITY, CONTRIBUTING.
  Line numbers in the blueprint stay for step 53.

## Second audit (no hook change)

- [x] The synthetic gitconfig reads the user's global config with the git
  variables and `XDG_CONFIG_HOME` unset (`git_global`), and copies a global
  ignore file only from outside the project and the protected sources
  (`git_ignore_ok`, T-04).
- [x] The root step refuses a guard dir under a link or a directory that is
  not root's or that others can write (`check_prefix`); an update replaces
  only the guard's own managed files (an edit kept as `.edited`, a foreign
  file needs `--force`), and uninstall never puts a `.bak` over a file it
  kept.
- [x] The vendored set's license is installed with the policies.
- [x] The managed deny rules name only what is always a secret
  (`.env.local`, `.env.*.local`, `.env.production`, `credentials`,
  `credentials.json`) and `rm -rf /` itself; `.env.*`, `credentials*` and
  `rm -rf /*` took templates, `src/credentials.ts` and every absolute path
  from the tools before the hooks could judge them.
- [x] `install.sh user` and `autoinstall.sh` look for `bwrap` where the
  launcher does (`/usr/bin:/bin`); an env file mode check reads the octal
  mode.
- [x] Corpus cases retagged with the threat they test (`rm-rf-*`,
  `find-delete-*` T-41, `audit-home-skill-*` T-05,
  `host-rewrite-managed-dir` T-15); the threat matrix test checks that the
  cases a row cites carry its id.
- [x] Docs: POLICY (balanced uploads, `chmod` of `/`, what strict still
  asks), THREAT-MODEL, GUARD-RULES, SECURITY, README, DIVERT D-3/D-12,
  INSTALL, CLAUDE-GUARDED, the blueprint, PARITY and PI-HANDOFF.

## L8 — Release v0.1.0

- [x] 51. `VERSION` = `0.1.0`; `--check`, `summary` and `install.sh check`
  print `claude-guard v0.1.0 (bash vN, file vM, policies V)`.
- [x] 52. `CHANGELOG.md` with the v0.1.0 entry.
- [x] 53. Docs: INSTALL (the Fedora 45 reference image and the minimum
  packages), CLAUDE-GUARDED (where each tool lives and how it is mounted,
  what does not work inside the sandbox on purpose, `tool_homes`), POLICY,
  THREAT-MODEL, CLAUDE.md/AGENTS.md (ShellCheck from `/usr/bin`, uvx as a
  fallback), the blueprint with refreshed line numbers, PARITY at `=` or
  pointing to DIVERT, RISKS closed. *Done: every RISKS entry is fixed,
  accepted or a PARITY-CHECK for Pi (R-20, R-22); the PARITY `≠` rows are
  agent-specific, name a DIVERT entry or a PI-HANDOFF item, or stay
  PARITY-CHECK rows for the Pi side (the floors and `system.conf` keys of
  its two install modes, `persistence_fixed`'s agent paths).*
- [ ] 54. Validation: full suite, ShellCheck, staged install (agent); real
  install, `CLAUDE_GUARD_TEST_SANDBOX=1` and a real `claude-guarded`
  session (maintainer). No CI for the docs. *Agent part done: 13 suites
  passed (the in-sandbox checks skipped), syntax and ShellCheck file by
  file, a staged install and its check, links and the 500-line limit. The
  maintainer's part is open.*
- [ ] 55. Annotated tag `v0.1.0` on `solo-guard` and push of the tag, with
  the maintainer's approval. Hand-over to the Pi agent: this roadmap,
  PARITY, DIVERT and the shared corpus.

## Reference environment

The project is developed for, and tested in, a Fedora 45 toolbox. Every
package installed with DNF lives under `/usr` and is visible in the sandbox
through `--ro-bind / /`. Tools under the home (`~/.local/bin`, uv tools, pnpm
globals, `~/.cargo`, `~/.golang`, `~/.bun`) need a mount, found by
`install.sh user` (`detect_auto_conf`) and checked by `claude-guarded
--check`. What does not work inside the sandbox on purpose: `sudo`/`pkexec`
(`no_new_privs`), `flatpak-spawn` and D-Bus (`/run` hidden), tools that need
capabilities (`tcpdump`, `perf`, `mtr`), GUI programs (no display), and
debuggers outside the sandbox's own PID namespace. Services on localhost
(`httpd`, `php-fpm`) are reachable (R-4).
