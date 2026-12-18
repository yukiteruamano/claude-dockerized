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
Claude line numbers are from `bin/claude-guarded` at `2a72ae3`.

### 1.1 Launcher

| Component (`claude-guarded`) | Line | Class | pi-guarded | State | Sync note |
|---|---|---|---|---|---|
| `strip_ctl`/`info`/`warn`/`die`, `expand_tilde`/`canonical`/`within` | 113-134 | CORE | 99-120 | = | |
| `host_home_detect`/`host_home_walk` | 147-181 | CORE | 139-178 | ≈ | Pi checks `-O` on every candidate of the walk |
| `HIDDEN_ALWAYS`, `RUN_KEEP` | 192-196 | CORE | 179-183 | = | |
| `persistence_fixed` | 204 | PARITY-CHECK | 190 | ≠ | Claude adds `~/.local/share/claude`, `CLAUDE_REAL` and `.claude.json`; Pi exempts `config.rw` |
| `persistence_target` | 228 | CORE | 216 | = | |
| `protected_source` | 244 | PARITY-CHECK | 299 | ≠ | Claude does not protect `~/.local/{state,share}/pi-guard`; Pi does protect `~/.local/state/claude-guard` (R-21) |
| `config_dir_listed`/`config_name_refused`, `config.ro`/`config.rw` | — | PARITY-CHECK | 237-298 | B | Claude cannot expose a subdirectory of `~/.config` |
| Config layers (`load_config*`, `trim`, `bool_setting`, `clean_path_setting`) | 414-518 | CORE | 472-673 | = | |
| `setting_defaults`, `CONFIG_LIST_KEYS` | — | CORE | 645-661 | B | The defaults `autoinstall.sh --diff` compares a config with; a test keeps them in step with `load_config_file` |
| `policy_value` (`off`→`none`) | 422 | PARITY-CHECK | inline | ≈ | Canonical word `none` (Claude) vs `off` (Pi) |
| `load_system_floors`/`apply_system_floors` | 528-580 | PARITY-CHECK | 588-644 | ≠ | Claude: floors always and `system.conf` mandatory. Pi: floors only in system mode (`[ "$SYSTEM_MODE" = true ] \|\| return 0`, L589) |
| `setting.tool_homes` (`TOOL_HOMES_MODE`, default `ro`) | 393, 486, 1623-1747 | CORE | 460, 529, 1550 | = | Both read-only by default in every mode since Pi `215c4eb`; `bin/` and start-up files stay RO under `rw` |
| `setting.cache`: `resolve_cache_mode`, `proc_start`, `remove_tree`, `cache_session_reap`, `cache_session_dir`, `session_bind`, `cache_session_cleanup` | 585, 946-1019 | CORE / PARITY-CHECK | `cache_default` 1438, `process_id` 1444, `remove_session_dir` 1457, `clean_stale_session_caches` 1471, `prepare_session_cache` 1495, `remove_session_cache` 1514 | ≈ | Same defaults (`session` under strict) and same deletion of read-only trees. Differences in §1.3 |
| `env_key_forbidden` | 593 | CORE (+ AGENT names) | 674 | ≈ | Common part identical; `CLAUDE_*` vs `PI_*`/`JITI_*` |
| `dotenv_key_forbidden` | 622 | PARITY-CHECK | 699 | ≠ | Pi still lets `ANTHROPIC_API_KEY`/`OPENAI_API_KEY` through from the `.env`: its provider block refuses only endpoint names (`*_BASE_URL`, `*_HOST`…), L716-722 (R-22) |
| `check_env_config` | 658 | CORE | 732 | = | Claude calls it inside the preflight |
| `parse_args` | 735 | AGENT-SPECIFIC | 806 | ≠ | Each agent refuses its own flags (Pi: `--no-extensions`, `--agent-dir`, `--session-dir`, L836) |
| `lock_check` | 782 | PARITY-CHECK | 853 | ≠ | Pi: only in system mode, and also before `--audit` |
| `verify_manifest` | 814 | CORE | inline 892-905 | ≈ | Claude also checks `managed.sha256` and the wiring |
| `hook_rc`/`self_test` | 843-863 | AGENT-SPECIFIC | inline 906-920 (`selftest.mjs`) | ≠ | |
| `preflight` | 869 | CORE + AGENT | 881 | ≠ | Claude: `~/.claude.json`, `CLAUDE_CONFIG_DIR`, autoupdate. Pi: `git`, `settings.json`, packages |
| `seed_state` | 899 | AGENT-SPECIFIC | 960 | ≠ | |
| `mask_bind` | 920 | CORE | 993 | ≈ | Pi does not check `-O` on `empty` |
| `resolve_project` | 1022 | CORE + AGENT | 1009 | ≠ | Pi adds `.pi`, the `verify.*` exception, and since `215c4eb` accepts a project under a session home nested in a host dot directory (L1025-1029). Claude refuses it as "inside `~/.local`" |
| `setup_ssh_agent`/`setup_gpg_agent` | 1063/1099 | PARITY-CHECK | 1057/1117 | ≈ | **Pi still runs `timeout` from PATH** (L1067, L1128), not `TIMEOUT_BIN` |
| `find_known_hosts`/`add_known_hosts_binds`/`add_agent_binds`/`user_socket` | 1061-1158 | CORE | 1046-1154 | = | |
| `overlay_works` | 1173 | CORE | 1331 | ≈ | Test seam in Claude |
| `add_git_readonly`/`add_worktree_common`/`hidden_in_project` | 1182-1275 | CORE | 1338-1437 | ≈ | Claude also applies `hide` to the root `.git` and to dotenv files |
| `add_claude_dir` | 1282 | AGENT-SPECIFIC | inline 1796-1857 | ≠ | Pi: `settings.json` always RO; the guard is mounted inside the agent dir |
| `hide=` inside the agent dir | — (lost: R-29) | PARITY-CHECK | inline 1860-1888 | B | Pi re-applies `hide` on top of the agent binds and refuses hiding the agent dir, `settings.json`, `AGENTS.md` or the guard. In Claude the `--tmpfs` of `add_claude_dir` (L1306) covers an earlier `hide` of a directory inside `~/.claude` |
| `add_passwd_bind` | 1341 | PARITY-CHECK | 1175 | ≈ | **Pi tests the bind** (L1204: `bwrap --ro-bind / / --ro-bind passwd dest true`); Claude does not (R-16) |
| `ssh_include_files`/`add_ssh_config_binds` | 1397-1457 | CORE | 1236-1330 | = | |
| `bind_host_file` (an `/etc` link target the host replaced) | — (`ro_bind`, L1526) | PARITY-CHECK | 1279-1295, used at L1787 | B | Pi binds a copy from `~/.cache/pi-guard/host-etc` when the target has 0 links (systemd-resolved rewrote `resolv.conf`). Claude binds the deleted file and bwrap fails to start (R-30) |
| `build_bwrap_args` (base flags, tmpfs, `/etc`→`/run/host`, TZ, order) | 1459 | CORE | 1725 | ≈ | Only the agent binds, `bind_host_file` and the agent-dir `hide` change; `add_git_ignore` is in a different place (Pi L1895) |
| `dotenv_name` | 1573-1587 | CORE | 1923-1943 | ≈ | Both recognize `.env*` and `name.env` (Pi since `215c4eb`), with the same template words |
| `find_dotenv_files` | 1588-1599 | PARITY-CHECK | 1944-1973 | ≠ | Claude: depth 4, 64 files, regular files only, prunes `dist`/`build`, **stops silently**. Pi: depth 64, 2048 files, follows a link to a file of the project (never into `.git`), deduplicates, does not prune `dist`/`build`, **warns** at the cap (R-18) |
| `add_file_masks` | 1604 | CORE | 1974 | ≈ | |
| `add_home_mounts` | 1623 | PARITY-CHECK | 1522 | ≈ | Tool homes now match. `CACHE_HIDDEN` differs: Pi's (L403) lacks `claude-guard` (R-21) |
| `reapply_inside_project`/`mounted_mode`/`sandbox_visible` | 1752-1804 | CORE | 1676-1724 | ≈ | Pi has a `session` mode in `MOUNT_MODE` |
| `resolve_claude` | 1809 | AGENT-SPECIFIC | — (`$AGENT_REAL/bin/pi`, L2848) | ≠ | |
| `synth_gitconfig`/`git_signing`/`GIT_SAFE_KEYS` | 1837-1955 | CORE | 1992-2122 | = | |
| `read_caller_env`/`collect_env_pass` | 1973-2014 | CORE | 2125-2167 | ≈ | Pi also passes a toolchain variable that names a session cache |
| `launch_env` | 2018 | CORE + AGENT | 2169 | ≠ | Each agent's own guard variables |
| `exec_clean` (fd 7, `exec -c`) | 2085 | **PARITY-CHECK (security)** | 2233-2241 | ≠ | Pi still runs `exec /usr/bin/env -i "${vars[@]}" "$@"`: the values are on `env`'s argv (R-20) |
| `git_watch_reason`/`git_watch_report` | 2098-2134 | CORE | 2244-2281 | = | Pi only creates `GIT_MARK` with hardening |
| `claude_json_*` | 2140-2175 | AGENT-SPECIFIC | — | A | Pi keeps `mcp.json` forced RO |
| `summary` | 2177 | CORE + AGENT | 2282 | ≈ | Pi prints the tool-home and cache mode (`Tools:`, `Cache:`) |
| `doctor*`, `sandbox_which`, `mount_hint`, `project_has` | 2220-2491 | CORE (+ MCP AGENT) | 2329-2731 | ≈ | Pi: per-package diagnostics |
| `e2e_key`/`e2e_run`/`e2e_check` | 2505-2561 | AGENT (mechanism CORE) | 2732-2797 | ≠ | |
| `main`: traps, reports, `--audit`, `--shell`, `--dry-run` | 2564 | PARITY-CHECK | 2798 | ≠ | See [SANDBOX.md §6](SANDBOX.md#6-lifecycle-signals-and-cleanup-main-2600-2651--core--parity-check), R-19 and R-23 |

### 1.2 Installer, policy and guard

| Component | Class | State vs pi | Note |
|---|---|---|---|
| `put_file`/`make_dir`/`claim_file`/marker, manifests, `check_owner`/`check_ancestors`, `hook-path`, `check_trusted_tools` | CORE | ≈ | Pi swaps the whole tree with `mv --exchange`; its root step runs no repository code |
| `collect_homes`/`homes` (aliases `/home`↔`/var/home`, `/run/host`) | PARITY-CHECK | ≠ | Pi records `agentHome` in `site.json` |
| `system.conf` (keys) | PARITY-CHECK | ≠ | Pi includes `security_policy`; it has no `--git-hardening-optional` |
| `detect_auto_conf` (toolchains, version managers, pipenv, PATH, rw→ro) | CORE | ≈ | Variable source: `~/.claude.json` vs `mcp.json`/`models.json`; Pi adds `agent.rw` for every unknown directory. Pi's comment in `auto.conf` now says the tool homes are read-only |
| `install.sh --print-auto-conf` | CORE | B | Prints the detection and nothing else (used by `autoinstall.sh --diff`) |
| `autoinstall.sh` | CORE | ≠ | Claude: 133 lines, install + user + `--check`. Pi: 1037 lines, a guided front end (prerequisites, questions, floor-change confirmation, every `install.sh` option, `--help`) and `--diff`, a read-only report of the user config against the defaults |
| `managed-settings.json`, renderer, `/etc/claude-code`, `CLAUDE.md` | AGENT-SPECIFIC | — | Pi uses an extension + `site.json` + `AGENTS.md` |
| Env pins (`LD_PRELOAD`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`, D-Bus) | PARITY-CHECK | — | Check the equivalent in Pi's process |
| Bash engine (`NORM`, `sh_scan`, `sh_mark_data`, `normalize_path_words`, secrets word by word, `absolute_forms`) | CORE | ≈ | The comments cite Pi as the origin. Pi is at **guard 22** (`policy.mjs:83`); Claude at bash 24 / file 18 |
| L1 of the v0.1.0 roadmap (bash 23 / file 17): wrappers that run their arguments, text written to a file and run or read back, `~/.ssh/config`/`known_hosts`, D-Bus clients, container escapes (socket, `--device`, `nerdctl`, `unshare`, storage), REPL histories, the audit log, the global git hooks dir, a link in `~/.claude`, `jq import`, `grep -T`/`ag -g`/brace lists, `/run/host` reads, WebFetch metadata, trailing slashes | CORE | ≈ | Matched against Pi guard 22's corpus (the `ROADMAP L1` entries of `shared-corpus-xfail.json` are gone). Claude does it by command position where Pi matches raw text: `echo 'auth.json' > notes` alone stays text in Claude, refused in Pi ([DIVERT D-2](../../DIVERT.md)) |
| L2 of the v0.1.0 roadmap (bash 24 / file 18): Pi guard 22's false-positive fixes (gh titles and bodies, `find -name` that lists, appended text, `yq` fields and `load()`, script arguments, a narrowed `env \| grep`, a remote `DOCKER_HOST`, copying out of `~/.claude/skills`, the balanced exclusions `node-e-json`, `env-direct-3`, `curl-upload-1/2`), quoted `->`, MCP values (`unknownToolValues`, `scanTargets`, destructive tool names), project agent files, `claude update\|plugin\|--bare`, `~/.config/<package>` | CORE | ≈ | Matched against Pi guard 22's corpus (the `ROADMAP L2` entries of `shared-corpus-xfail.json` are gone). An MCP command value goes through the Bash hook as a whole (Pi runs its shell backstops in-process). `env \| grep ^CLAUDE_` stays refused ([DIVERT D-11](../../DIVERT.md)) |
| Uploads under strict: `wget2`, `wcurl`, `svn commit`/`import`, interpreter code that sends a body | CORE | A | Claude only (step 11). Pi's `uploadReason` has the curl/wget/nc/scp/cloud list; port these to Pi |
| Printing a stored credential: `credential_cli_segment` / `secret-print` (Claude) vs `backstop/credential-print` (Pi, `backstops.mjs:830`) | CORE | ≈ | Both since guard 22 / bash 22; Claude has Pi's whole list since bash 24 (`--flatten`, `oc whoami -t`, `doctl`, `gopass`, `git credential-<helper> get`, `vault token lookup`). Claude adds `keytool -list` of a keystore and, under strict, a network client sending the output |
| `name.env` dotenv files | CORE | ≈ | Both, with Pi's `ENV_FILE_NAME` (a leading dot, globs) since bash 24 / file 18. The word only as a path (`config.env` in inline code, `--set app.env=prod` and `{.data.env}` pass), a quoted name in inline code, and `yq load(".env")` refused |
| `home_search_segment`, `container-home` (`docker -v $HOME`, `/run/host`, `/run/user`) | CORE | ≈ / A | Pi refuses recursive readers aimed at the home or root because they reach its agent dir (`backstops.mjs:1532`); a `docker -v $HOME` rule was not found there `[To be verified]` |
| Process hook for subagents, the log's `answer` field, `backstop/agent-dir` | AGENT / CORE | B | Pi T-50/T-51 |
| `guard-eval.js` + `policies/` (VERSION 3) | CORE | ≈ | Pi: VERSION 2 + `.upstream-version` + `scripts/refresh-policies.sh` |
| Audit log (format, redaction, 5 MiB rotation, 2000 characters) | CORE | ≈ | Location `…/claude-guard/` vs `…/pi-guard/`; override by file (Claude) vs environment variable (Pi) |
| `HOME_SPELL` with `/toolboxes/` hardcoded | PARITY-CHECK | A | Claude (bash 23) adds `$HOME` and every home of `./homes`; check whether Pi makes the same assumption `[To be verified]` |
| Guard dir under `install.sh --prefix` | AGENT-SPECIFIC | — | Claude (bash 23): the renderer adds the `Edit(…)` deny rule and `PROTECTED` names the hook's own dir (R-14); Pi installs to its own fixed places |
| Threat ids | PARITY-CHECK | ≠ | Only Claude: T-03, T-04, T-08, T-17. Only Pi: T-50…T-58 (T-53 dotenv, T-54 wrong home, T-55 log, T-58 writes outside the project also apply to Claude). Pi's T-10 and T-53 now name the `*.env` spelling and the whole-tree mask |
| Everyday corpus | PARITY-CHECK | ≈ | Claude keeps guard 15's as a regression suite and imports guard 22's (`benign`, `hostile`, `tools`) as the shared corpus (`scripts/import-pi-corpus.mjs`); the differences are listed in `shared-corpus-xfail.json` |
| `CHANGELOG.md` | — | B | Pi keeps one per guard version; Claude relies on commit messages |

### 1.3 Pending drift in each direction

**Claude → Pi (missing in Pi):**

1. `exec_clean` through fd 7 with no values on argv (`5a6ecf5`; R-20).
2. `claude-guard` in Pi's `CACHE_HIDDEN` (R-21).
3. Absolute `TIMEOUT_BIN` in the SSH/GPG agents.
4. A complete `dotenv_key_forbidden` for provider keys (R-22).
5. Explicit `HUP`/`TERM` traps around the session cache. Pi sets only
   `trap remove_session_cache EXIT` (L1507) and relies on the next start to
   delete what a killed launcher left. Whether bash runs the `EXIT` trap on
   an untrapped `SIGHUP` was not tested here: the guard refuses a test that
   signals its own shell (`policy/kill-ppid-2`) `[To be verified]`.
6. `docker -v $HOME`/`/run/user` rules of bash v22, if Pi lacks them
   `[To be verified]`.
7. The upload catalogue of bash v23 (`wget2`, `wcurl`, `svn`, interpreter
   code that sends a body) and the wrapper arity tables (`wrapper_skip`).
8. Bash v24: `DOCKER_HOST` aimed at this machine (`tcp://127.0.0.1`,
   `localhost`), `keytool -list` of a keystore, a strict refusal of a
   network client that sends a credential program's output, the launcher's
   own settings dir as a protected path, and a credential-named prefix in
   a narrowed `env | grep` (`^GITHUB_TOKEN`).

Done in Pi since `c6e3165`: `setting.cache=session|persist`, read-only
toolchain homes, `name.env` files, printing a stored credential.

**Pi → Claude (missing in Claude):**

1. `config.ro`/`config.rw`.
2. The passwd bind test (R-16).
3. `bind_host_file`: an `/etc` link target the host replaced is bound from
   a copy (R-30).
4. `hide=` inside `~/.claude`, applied after the entry binds, and a
   configuration error for what the session is judged by (R-29).
5. The whole-tree dotenv scan (depth 64, 2048 files) with links into the
   project and a warning at the cap (R-18).
6. Session cache ownership with the PID namespace: Pi's `owner` holds
   `PID STARTTIME PIDNS` and waits a day before deleting a cache owned from
   another PID namespace. Claude's `.owner` holds `PID STARTTIME` only, so a
   launcher in another PID namespace that shares the same `STATE_DIR` would
   see a live owner as gone (R-31). Pi also reaps stale caches on every
   start (`add_home_mounts`, L1528); Claude only when it makes a new session
   cache (`cache_session_dir`, L991).
7. A project under a session home nested in a host dot directory
   (`resolve_project`).
8. `lock_check` before `--audit` (R-23).
9. The `answer` field in the log.
10. A minimal root step with `mv --exchange` (R-27).
11. Ids T-53…T-58.
12. Protect `~/.local/{state,share}/pi-guard` (R-21).
13. `autoinstall.sh --diff`, `install.sh --print-auto-conf`, and the
    `setting_defaults` list they rely on.
14. Pi guard 22's false-positive fixes (`gh` titles and bodies, `find`
    without an action, `yq` field paths, GitHub MCP search tools): to be
    checked against bash v22, ideally by refreshing the everyday corpus.

## 2. Behavior differences: Toolbx vs bare host

| Aspect | In Toolbx (custom `$HOME`) | On the host (`$HOME` = passwd) | Code |
|---|---|---|---|
| `HOST_HOME_REAL` | real home ≠ `HOME_REAL`: **two** tmpfs | equal to `HOME_REAL`: one tmpfs | `:147`, `:1479-1480` |
| `add_passwd_bind` | passwd copy with home = `$HOME` | does nothing | `:1346` |
| Real-home dot dirs in `protected_source` | refused as a block | not applicable (the explicit list protects) | `:281-284` |
| `/etc/*` → `/run/host/*` | bound again, TZ by name. A target the host replaced (0 links) makes bwrap fail (R-30) | usually no links to `/run/host` | `:1519-1528` |
| `RUN_KEEP` | markers mounted | they do not exist | `:1529` |
| ssh `known_hosts` | the toolbox's (thanks to the passwd copy); outside the sandbox ssh uses the real home's | the home's | `:1087` |
| gpg-agent socket | shared with the host (THREAT-MODEL) | its own | — |
| `homes` | toolbox + real + `/home` and `/run/host` aliases | one home (+ `/home` with ostree) | `install.sh:198-231` |
| `install.sh check` / "root-owned" | root = the host user (rootless) | real root | `check_owner` |
| Network | the host's (Toolbx `--network host`) | the host's | `:1470` |
| `/tmp` | shared with the host, hidden in the sandbox | the host's, hidden in the sandbox | `:192` |
| The hook's `HOME_SPELL` | recognizes `/var/home/u/toolboxes/<n>` | recognizes `/var/home/u` | bash `:1603` |
| A toolbox home inside a host dot directory (`~/.local/share/toolbox-homes/dev`) | a project under it is refused (Pi accepts it) | not applicable | `resolve_project` `:1032-1037` |
| `~` in the managed policy's deny rules | the toolbox home (the real one only through the hooks) | the home | [INSTALL-LAYER.md §2](INSTALL-LAYER.md#2-managed-policy-configmanaged-settingsjson--librender-managed-settingsjs--agent-specific) |
