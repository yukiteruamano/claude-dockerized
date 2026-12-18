# Blueprint — parity with `pi-dockerized`

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). Tags are
defined in the index (§0.2).

A **≠** row kept on purpose has an entry in [DIVERT.md](../../DIVERT.md)
(install modes, guard mechanism, writable `settings.json`, …); the others
are drift, scheduled in [ROADMAP-v0.1.0.md](../ROADMAP-v0.1.0.md). The
behaviour of the two guards is compared by the shared corpus
(`tests/fixtures/shared-corpus.json`).

## 1. Classification for synchronization

Legend of the "State vs pi" column:

| Mark | Meaning |
|---|---|
| **=** | identical except names |
| **≈** | minor differences |
| **≠** | real divergence |
| **A** | only in claude |
| **B** | only in pi |

Pi line numbers are from `bin/pi-guarded` (2884 lines) at `215c4eb`
("guard 22, read-only toolchain homes, session caches, autoinstall.sh").
Claude line numbers were refreshed against `bin/claude-guarded` for v0.1.0
(L8 step 53) and drift with every later change: search for the function
name.

### 1.1 Launcher

| Component (`claude-guarded`) | Line | Class | pi-guarded | State | Sync note |
|---|---|---|---|---|---|
| `strip_ctl`/`info`/`warn`/`die`, `expand_tilde`/`canonical`/`within` | 146-169 | CORE | 99-120 | = | |
| `host_home_detect`/`host_home_walk` | 182-223 | CORE | 139-178 | ≈ | Both check `-O` on every candidate of the walk (Claude since L3). Claude also takes `DISTROBOX_HOST_HOME` only when it holds `$HOME` or is in `./homes` (`installed_home`, R-9) |
| `validate_home`/`config_path_safe` (R-9) | 626-651 | PARITY-CHECK | — | A | Claude (L3): `HOME` must be the passwd home or a recorded one; `CONFIG_DIR` ignores `XDG_CONFIG_HOME`; config and env files must be the user's. Pi reads `XDG_CONFIG_HOME` and trusts `HOME` (to port, step 50) |
| `HIDDEN_ALWAYS`, `RUN_KEEP` | 246-250 | CORE | 179-183 | = | |
| `persistence_fixed` | 258 | PARITY-CHECK | 190 | ≠ | Claude adds `~/.local/share/claude`, `CLAUDE_REAL` and `.claude.json`; Pi exempts `config.rw` |
| `persistence_target` | 282 | CORE | 216 | = | |
| `protected_source` | 298 | PARITY-CHECK | 299 | ≈ | Each protects the other's state: Claude `~/.local/{state,share}/pi-guard` (since L3), Pi `~/.local/state/claude-guard` (R-21) |
| `config_name_refused`/`config_mount_dir`, `CONFIG_NEVER`, `config.ro`/`config.rw` | 1895-1945 | PARITY-CHECK | 237-298 | ≈ | Both since L5: one directory of `~/.config` by name, never one that holds logins or runs at login; `install.sh user` writes `config.ro=NAME` for a PATH directory inside it |
| Trusted launcher `PATH` (`TRUSTED_PATH`, T-04) | 69-74 | CORE | — | A | Claude (audit after L7): a run launcher sets `PATH=/usr/bin:/bin` before its first external program; a direnv `PATH_add` of a project directory planted `readlink`/`getent`/`id` before. Pi: to check whether `pi-guarded` resolves its helpers from the caller's `PATH` (PI-HANDOFF) |
| Config layers (`load_config*`, `trim`, `bool_setting`, `clean_path_setting`) | 497-661 | CORE | 472-673 | = | |
| `setting_defaults`, `CONFIG_LIST_KEYS` | 543-560 | CORE | 645-661 | ≈ | The defaults `autoinstall.sh --diff` compares a config with; `claude-guarded.test.sh` keeps them in step with `load_config_file` (both since L4). Claude spells the computed defaults `@installed`/`@policy` |
| `policy_value` (`off`→`none`) | 505 | PARITY-CHECK | inline | ≈ | Canonical word `none` (Claude) vs `off` (Pi) |
| `load_system_floors`/`apply_system_floors` | 688-740 | PARITY-CHECK | 588-644 | ≠ | Claude: floors always and `system.conf` mandatory. Pi: floors only in system mode (`[ "$SYSTEM_MODE" = true ] \|\| return 0`, L589) |
| `setting.tool_homes` (`TOOL_HOMES_MODE`) | `tool_download_dirs`, `add_home_mounts` | CORE | 460, 529, 1550 | ≠ | Claude (L5): `ro\|cache\|rw`, default `cache` (download dirs follow `setting.cache`). Pi `215c4eb`: `ro\|rw`, default `ro`; takes `cache` in L7. `bin/` and start-up files stay RO under `rw` in both |
| `config.ro`/`config.rw` extras (`CONFIG_RW_NEVER`, `CONFIG_SECRETS`, a link refused) | `config_name_refused`, `config_mount_dir` | CORE | — | ≈ | `config.ro`/`config.rw` exist in both (row above). Claude's extras (L5) are to port; `install.sh user` adds `config.ro=composer` |
| `git_global`, `git_ignore_ok` (T-04) | before `synth_gitconfig` | CORE | — | A | Claude (second audit): the synthetic gitconfig reads the user's global config with the git variables and `XDG_CONFIG_HOME` unset, and copies a global ignore file only from outside the project and the protected sources; to port |
| `VERSION`, `guard_version_line` | `summary` | AGENT-SPECIFIC | — | A | Claude (L8): the release number, installed with the guard, in `--check` and `install.sh check` |
| Tool-based detection (`go env GOPATH`, `pnpm root -g`, pip `--user` site) | `install.sh` `ask_tool`, `detect_auto_conf` | CORE | — | ≠ | New in Claude (L5); Pi pending (L7) |
| Diagnostics: downloads, toolchains, shims, MCP index (`doctor_downloads`, `shim_target`, `doctor_mcp_data`) | `doctor` | CORE | — | ≠ | New in Claude (L5); Pi pending (L7) |
| `setting.cache`: `resolve_cache_mode`, `proc_start`, `remove_tree`, `cache_session_reap`, `cache_session_dir`, `session_bind`, `cache_session_cleanup` | 745, 1149-1226 | CORE / PARITY-CHECK | `cache_default` 1438, `process_id` 1444, `remove_session_dir` 1457, `clean_stale_session_caches` 1471, `prepare_session_cache` 1495, `remove_session_cache` 1514 | ≈ | Same defaults (`session` under strict), same deletion of read-only trees and, since L3, the same owner (`PID STARTTIME PIDNS`, a day for another namespace) and reaping at every start (R-31). Layout differs: `session-cache.XXXXXX` + `.owner` next to it (Claude) vs `session-cache/<random>/owner` (Pi) |
| `env_key_forbidden` | 753 | CORE (+ AGENT names) | 674 | ≈ | Common part identical; `CLAUDE_*` vs `PI_*`/`JITI_*`. Claude (audit after L7) adds `DISPLAY`, `WAYLAND_DISPLAY`, `WAYLAND_SOCKET`, `XAUTHORITY` and the wildcards `PERL5*`, `GIT_SSH*`, `*ASKPASS`; to port |
| `dotenv_key_forbidden` | 782 | PARITY-CHECK | 699 | ≠ | Pi still lets `ANTHROPIC_API_KEY`/`OPENAI_API_KEY` through from the `.env`: its provider block refuses only endpoint names (`*_BASE_URL`, `*_HOST`…), L716-722 (R-22) |
| `check_env_config` | 818 | CORE | 732 | = | Claude calls it inside the preflight |
| `parse_args` | 903 | AGENT-SPECIFIC | 806 | ≠ | Each agent refuses its own flags (Pi: `--no-extensions`, `--agent-dir`, `--session-dir`, L836) |
| `lock_check` | 950 | PARITY-CHECK | 853 | ≈ | Both before `--audit` (Claude since L3, with `verify_manifest`, R-23). Pi: only in system mode. Claude (audit after L7) also checks every file of `/etc/claude-code` and the directory itself; Pi has no managed dir |
| `verify_manifest` | 989 | CORE | inline 892-905 | ≈ | Claude also checks `managed.sha256` and the wiring |
| `hook_rc`/`self_test` | 1018-1038 | AGENT-SPECIFIC | inline 906-920 (`selftest.mjs`) | ≠ | |
| `preflight` | 1065 | CORE + AGENT | 881 | ≠ | Claude: `~/.claude.json`, `CLAUDE_CONFIG_DIR`, autoupdate. Pi: `git`, `settings.json`, packages |
| `bwrap_features` | 1050 | CORE | — | A | Claude (L3): the bwrap options the sandbox needs, read from `bwrap --help`, with the version in the message (bubblewrap 0.5+, 0.10 for overlays). To port to Pi |
| `seed_state` | 1096 | AGENT-SPECIFIC | 960 | ≠ | |
| `mask_bind` | 1117 | CORE | 993 | ≈ | Pi does not check `-O` on `empty` |
| `resolve_project` | 1229 | CORE + AGENT | 1009 | ≈ | Both accept a project under a session home nested in a host dot directory (Claude since L3, also in the file hook's `project_dir_problem`, file v19). Pi adds `.pi` and the `verify.*` exception |
| `setup_ssh_agent`/`setup_gpg_agent` | 1274/1310 | PARITY-CHECK | 1057/1117 | ≈ | **Pi still runs `timeout` from PATH** (L1067, L1128), not `TIMEOUT_BIN` |
| `find_known_hosts`/`add_known_hosts_binds`/`add_agent_binds`/`user_socket` | 1272-1371 | CORE | 1046-1154 | = | |
| `overlay_works` | 1386 | CORE | 1331 | ≈ | Test seam in Claude |
| `add_git_readonly`/`add_worktree_common`/`hidden_in_project` | 1405-1498 | CORE | 1338-1437 | ≈ | Claude also applies `hide` to the root `.git` and to dotenv files |
| `add_claude_dir` | 1505 | AGENT-SPECIFIC | inline 1796-1857 | ≠ | Pi: `settings.json` always RO; the guard is mounted inside the agent dir |
| `hide=` inside the agent dir | `check_hide_config` 668 | AGENT-SPECIFIC | inline 1860-1888 | ≠ | [DIVERT D-12](../../DIVERT.md): Claude refuses any `hide=` of `~/.claude`, inside it or `~/.claude.json` (exit 2); Pi re-applies `hide` on top of the agent binds and refuses only the agent dir, `settings.json`, `AGENTS.md` and the guard (R-29) |
| `add_passwd_bind` | 1564 | CORE | 1175 | = | Both test the bind first (`bind_works`, Claude since L3, R-16) |
| `ssh_include_files`/`add_ssh_config_binds` | 1626-1712 | CORE | 1236-1330 | = | |
| `bind_host_file` (an `/etc` link target the host replaced) | 1666 | CORE | 1279-1295, used at L1787 | = | Both bind a copy from the state dir's `host-etc` when the target has 0 links (Claude since L3, R-30) |
| `build_bwrap_args` (base flags, tmpfs, `/etc`→`/run/host`, TZ, order) | 1714 | CORE | 1725 | ≈ | Only the agent binds, `bind_host_file` and the agent-dir `hide` change; `add_git_ignore` is in a different place (Pi L1895) |
| `dotenv_name` | 1828-1842 | CORE | 1923-1943 | ≈ | Both recognize `.env*` and `name.env` (Pi since `215c4eb`), with the same template words |
| `find_dotenv_files` | 1848 | CORE | 1944-1973 | = | Both since L3: depth 64, 2048 files, a link stands for the project file it points at (never into `.git`), each file once, no `dist`/`build` pruning, a warning at the cap (R-18) |
| `add_file_masks` | 1877 | CORE | 1974 | ≈ | |
| `add_home_mounts` | 1980 | PARITY-CHECK | 1522 | ≈ | Tool homes now match. `CACHE_HIDDEN` differs: Pi's (L403) lacks `claude-guard` (R-21) |
| `reapply_inside_project`/`mounted_mode`/`sandbox_visible` | 2136-2188 | CORE | 1676-1724 | ≈ | Pi has a `session` mode in `MOUNT_MODE` |
| `resolve_claude` | 2193 | AGENT-SPECIFIC | — (`$AGENT_REAL/bin/pi`, L2848) | ≠ | |
| `synth_gitconfig`/`git_signing`/`GIT_SAFE_KEYS` | 2221-2364 | CORE | 1992-2122 | = | |
| `read_caller_env`/`collect_env_pass` | 2382-2423 | CORE | 2125-2167 | ≈ | Pi also passes a toolchain variable that names a session cache |
| `launch_env` | 2427 | CORE + AGENT | 2169 | ≠ | Each agent's own guard variables |
| `exec_clean` (fd 7, `exec -c`) | 2494 | **PARITY-CHECK (security)** | 2233-2241 | ≠ | Pi still runs `exec /usr/bin/env -i "${vars[@]}" "$@"`: the values are on `env`'s argv (R-20) |
| `git_watch_reason`/`git_watch_report` | 2507-2543 | CORE | 2244-2281 | = | Pi only creates `GIT_MARK` with hardening |
| `claude_json_*`, `json_key_digest` | 2552-2615 | AGENT-SPECIFIC | — | A | Pi keeps `mcp.json` forced RO |
| `settings_digest`/`settings_report` (`SETTINGS_WATCHED`) | 2584-2599 | AGENT-SPECIFIC | — | A | L3 step 25: `settings.json` stays writable here (DIVERT D-3), so the keys that run commands or grant permissions are reported; Pi forces it RO |
| `summary` | 2627 | CORE + AGENT | 2282 | ≈ | Pi prints the tool-home and cache mode (`Tools:`, `Cache:`) |
| `doctor*`, `sandbox_which`, `mount_hint`, `project_has` | 2679-3132 | CORE (+ MCP AGENT) | 2329-2731 | ≈ | Pi: per-package diagnostics |
| `e2e_key`/`e2e_run`/`e2e_check` | 3146-3202 | AGENT (mechanism CORE) | 2732-2797 | ≠ | |
| `main`: traps, reports, `--audit`, `--shell`, `--dry-run`; `session_reports`/`pending_reports` | 3205-3358 | PARITY-CHECK | 2798 | ≠ | Claude (L3): `HUP`/`TERM` traps in every mode, reports kept after a signal and shown by the next start (R-19). Pi: an `EXIT` trap only. See [SANDBOX.md §6](SANDBOX.md#6-lifecycle-signals-and-cleanup-main-3249-3309--core--parity-check) |

### 1.2 Installer, policy and guard

| Component | Class | State vs pi | Note |
|---|---|---|---|
| Root step: `install-system.sh` (closed list, `copy_in`, `claim_file`, marker, manifests, `mv --exchange`), `check_owner`/`check_ancestors`, `hook-path`, `check_trusted_tools` | CORE | ≈ | Both since L4 (R-27): the user stages, root copies a closed list and swaps the tree. Claude reads the stage as its owner through `setpriv` and checks `hook-path`, `policy-mode`, `system.conf`, `homes` and the managed policy on the root-owned copies |
| `collect_homes`/`homes` (aliases `/home`↔`/var/home`, `/run/host`) | PARITY-CHECK | ≠ | Pi records `agentHome` in `site.json` |
| `system.conf` (keys) | PARITY-CHECK | ≠ | Pi includes `security_policy`; it has no `--git-hardening-optional` |
| `detect_auto_conf` (toolchains, version managers, pipenv, PATH, rw→ro) | CORE | ≈ | Variable source: `~/.claude.json` vs `mcp.json`/`models.json`; Pi adds `agent.rw` for every unknown directory. Pi's comment in `auto.conf` now says the tool homes are read-only |
| `install.sh --print-auto-conf` | CORE | = | Prints the detection and nothing else (used by `autoinstall.sh --diff`); Claude since L4 |
| `autoinstall.sh` | CORE | ≈ | Both a guided front end (prerequisites, questions, floor-change confirmation, every `install.sh` option, `--help`) and `--diff`, a read-only report of the user config against the defaults (Claude since L4, ~490 lines against Pi's 1037). Claude adds `--dry-run`, and under `--yes` a lowered floor needs `--accept-weaker`; the verification project stays in `$TMPDIR` ([DIVERT D-13](../../DIVERT.md)) |
| `managed-settings.json`, renderer, `/etc/claude-code`, `CLAUDE.md` | AGENT-SPECIFIC | — | Pi uses an extension + `site.json` + `AGENTS.md` |
| Env pins (`LD_PRELOAD`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`, D-Bus) | PARITY-CHECK | — | Check the equivalent in Pi's process |
| Bash engine (`NORM`, `sh_scan`, `sh_mark_data`, `normalize_path_words`, secrets word by word, `absolute_forms`) | CORE | ≈ | The comments cite Pi as the origin. Pi is at **guard 22** (`policy.mjs:83`); Claude at bash 25 / file 20 (file 19: a project under a home nested in another home's dot-directory, L3 step 26; bash 25 / file 20: the first documentation audit) |
| L1 of the v0.1.0 roadmap (bash 23 / file 17): wrappers that run their arguments, text written to a file and run or read back, `~/.ssh/config`/`known_hosts`, D-Bus clients, container escapes (socket, `--device`, `nerdctl`, `unshare`, storage), REPL histories, the audit log, the global git hooks dir, a link in `~/.claude`, `jq import`, `grep -T`/`ag -g`/brace lists, `/run/host` reads, WebFetch metadata, trailing slashes | CORE | ≈ | Matched against Pi guard 22's corpus (the `ROADMAP L1` entries of `shared-corpus-xfail.json` are gone). Claude does it by command position where Pi matches raw text: `echo 'auth.json' > notes` alone stays text in Claude, refused in Pi ([DIVERT D-2](../../DIVERT.md)) |
| L2 of the v0.1.0 roadmap (bash 24 / file 18): Pi guard 22's false-positive fixes (gh titles and bodies, `find -name` that lists, appended text, `yq` fields and `load()`, script arguments, a narrowed `env \| grep`, a remote `DOCKER_HOST`, copying out of `~/.claude/skills`, the balanced exclusions `node-e-json`, `env-direct-3`, `curl-upload-1/2`), quoted `->`, MCP values (`unknownToolValues`, `scanTargets`, destructive tool names), project agent files, `claude update\|plugin\|--bare`, `~/.config/<package>` | CORE | ≈ | Matched against Pi guard 22's corpus (the `ROADMAP L2` entries of `shared-corpus-xfail.json` are gone). An MCP command value goes through the Bash hook as a whole (Pi runs its shell backstops in-process). `env \| grep ^CLAUDE_` stays refused ([DIVERT D-11](../../DIVERT.md)) |
| Uploads under strict: `wget2`, `wcurl`, `svn commit`/`import`, interpreter code that sends a body | CORE | A | Claude only (step 11). Pi's `uploadReason` has the curl/wget/nc/scp/cloud list; port these to Pi |
| Printing a stored credential: `credential_cli_segment` / `secret-print` (Claude) vs `backstop/credential-print` (Pi, `backstops.mjs:830`) | CORE | ≈ | Both since guard 22 / bash 22; Claude has Pi's whole list since bash 24 (`--flatten`, `oc whoami -t`, `doctl`, `gopass`, `git credential-<helper> get`, `vault token lookup`). Claude adds `keytool -list` of a keystore and, under strict, a network client sending the output |
| `name.env` dotenv files | CORE | ≈ | Both, with Pi's `ENV_FILE_NAME` (a leading dot, globs) since bash 24 / file 18. The word only as a path (`config.env` in inline code, `--set app.env=prod` and `{.data.env}` pass), a quoted name in inline code, and `yq load(".env")` refused |
| `home_search_segment`, `container-home` (`docker -v $HOME`, `/run/host`, `/run/user`) | CORE | ≈ / A | Pi refuses recursive readers aimed at the home or root because they reach its agent dir (`backstops.mjs:1532`); a `docker -v $HOME` rule was not found there `[To be verified]` |
| Process hook for subagents, `backstop/agent-dir` | AGENT / CORE | B | Pi T-50/T-51 |
| The log's `answer` field | AGENT | ≠ | Not in Claude: no hook event for a rejected prompt ([DIVERT D-14](../../DIVERT.md), L6) |
| A user allow list under strict (`allowed_tools`, `allow.json`) | CORE | ≠ | Not in Claude: strict asks about everything ([DIVERT D-15](../../DIVERT.md), L6) |
| `guard-eval.js` + `policies/` (VERSION 3) | CORE | ≈ | Both keep `.upstream-version` and `scripts/refresh-policies.sh` (Claude since L4: `opencode-policy` 0.1.4 with its sha512, and a three-way merge by rule id in `scripts/policy-merge.mjs` that keeps the 22 local edits). Pi: VERSION 2 |
| Audit log (format, redaction, 5 MiB rotation, 2000 characters) | CORE | ≈ | Location `…/claude-guard/` vs `…/pi-guard/`; override by file (Claude) vs environment variable (Pi) |
| `HOME_SPELL` with `/toolboxes/` hardcoded | PARITY-CHECK | A | Claude (bash 23) adds `$HOME` and every home of `./homes`; check whether Pi makes the same assumption `[To be verified]` |
| Guard dir under `install.sh --prefix` | AGENT-SPECIFIC | — | Claude (bash 23): the renderer adds the `Edit(…)` deny rule and `PROTECTED` names the hook's own dir (R-14); Pi installs to its own fixed places |
| Threat ids | PARITY-CHECK | ≈ | Only Claude: T-03, T-04, T-08, T-17. T-53 (dotenv), T-54 (wrong home), T-55 (log) and T-58 (writes outside the project) are in Claude's matrix since L7; T-50/T-51 and T-52/T-57 point to DIVERT D-2 and D-8; Pi's T-56 `[To be verified]` ([PI-HANDOFF.md](PI-HANDOFF.md) §5) |
| Everyday corpus | PARITY-CHECK | ≈ | Claude keeps guard 15's as a regression suite and imports guard 22's (`benign`, `hostile`, `tools`) as the shared corpus (`scripts/import-pi-corpus.mjs`); the differences are listed in `shared-corpus-xfail.json` |
| `CHANGELOG.md` | — | B | Pi keeps one per guard version; Claude relies on commit messages |

### 1.3 Pending drift in each direction

**Claude → Pi (missing in Pi):** the full list, in porting order and with
the commits, functions and tests to read, is
[PI-HANDOFF.md](PI-HANDOFF.md) (L7 step 50): `exec_clean` through fd 7
(R-20), a complete `dotenv_key_forbidden` (R-22), `claude-guard` in
`CACHE_HIDDEN` (R-21), an absolute `TIMEOUT_BIN`, `validate_home` (R-9),
`HUP`/`TERM` traps (R-19), `bwrap_features`, `tool_homes=cache`,
Claude's `config.ro`/`config.rw` extras, `git_global`, the L5 diagnostics
and detection, the toolbox
fixture, node 22/24, the bash v23 upload catalogue and wrapper tables, the
bash v24 rules, and the bash v22 `docker -v $HOME`/`/run/user` rules
`[To be verified]`.

Done in Pi since `c6e3165`: `setting.cache=session|persist`, read-only
toolchain homes, `name.env` files, printing a stored credential.

**Pi → Claude (missing in Claude):** nothing left. Done in Claude in L7: the
threat ids T-53, T-54, T-55 and T-58 (T-56 `[To be verified]`). Done in L5:
`config.ro`/`config.rw` (Pi had them first). Kept out on purpose in L6: the `answer` field in
the log (DIVERT D-14). The small differences of L7 step 47 are settled; Pi confirms them in its
answers ([PI-HANDOFF.md](PI-HANDOFF.md) §5); Claude's choices are in
[DIVERT D-16](../../DIVERT.md).

Done in Claude in L4: the minimal root step with `mv --exchange` (R-27,
`install-system.sh`), the guided `autoinstall.sh` with `--diff`,
`install.sh --print-auto-conf`, `setting_defaults`/`CONFIG_LIST_KEYS`, and
`policies/.upstream-version` with `scripts/refresh-policies.sh`. Pi's
`verify.*` exception for the verification project was not taken
([DIVERT D-13](../../DIVERT.md)).

Done in Claude in L3: the passwd bind test (R-16), `bind_host_file` (R-30),
the whole-tree dotenv scan (R-18), the session cache owner with the PID
namespace and reaping at every start (R-31), a project under a session home
nested in a host dot directory, `lock_check` before `--audit` (R-23), Pi's
state protected (R-21). `hide=` inside `~/.claude` went its own way
([DIVERT D-12](../../DIVERT.md)).

Done in Claude in the audit after L7 (bash 25 / file 20): the trusted
launcher `PATH`, the display and askpass names, `lock_check` over the whole
managed dir, an env file writable by others refused, `autoinstall.sh`
keeping the recorded homes and `--prefix` on an update, the strict upload
refusal ahead of any question, and the project's `.claude/skills` asked
about instead of refused (like `commands` and `agents`).

## 2. Behavior differences: Toolbx vs bare host

| Aspect | In Toolbx (custom `$HOME`) | On the host (`$HOME` = passwd) | Code |
|---|---|---|---|
| `HOST_HOME_REAL` | real home ≠ `HOME_REAL`: **two** tmpfs | equal to `HOME_REAL`: one tmpfs | `:182`, `:1734-1735` |
| `add_passwd_bind` | passwd copy with home = `$HOME` | does nothing | `:1569` |
| Real-home dot dirs in `protected_source` | refused as a block | not applicable (the explicit list protects) | `:336-339` |
| `/etc/*` → `/run/host/*` | bound again, TZ by name. A target the host replaced (0 links) is bound from a copy (`bind_host_file`, R-30) | usually no links to `/run/host` | `build_bwrap_args` |
| `RUN_KEEP` | markers mounted | they do not exist | `:1784` |
| ssh `known_hosts` | the toolbox's (thanks to the passwd copy); outside the sandbox ssh uses the real home's | the home's | `:1298` |
| gpg-agent socket | shared with the host (THREAT-MODEL) | its own | — |
| `homes` | toolbox + real + `/home` and `/run/host` aliases | one home (+ `/home` with ostree) | `install.sh:209-242` |
| `install.sh check` / "root-owned" | root = the host user (rootless) | real root | `check_owner` |
| Network | the host's (Toolbx `--network host`) | the host's | `:1725` |
| `/tmp` | shared with the host, hidden in the sandbox | the host's, hidden in the sandbox | `:246` |
| The hook's `HOME_SPELL` | recognizes `/var/home/u/toolboxes/<n>` | recognizes `/var/home/u` | bash `:2033` |
| A toolbox home inside a host dot directory (`~/.local/share/toolbox-homes/dev`) | a project under it is accepted, by the launcher and the file hook (like Pi) | not applicable | `resolve_project`, file hook `project_dir_problem` |
| `~` in the managed policy's deny rules | the toolbox home (the real one only through the hooks) | the home | [INSTALL-LAYER.md §2](INSTALL-LAYER.md#2-managed-policy-configmanaged-settingsjson--librender-managed-settingsjs--agent-specific) |
