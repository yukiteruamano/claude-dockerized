# Blueprint — hook layer, tests and CI

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The rule
catalog itself is in [docs/GUARD-RULES.md](../GUARD-RULES.md); read it before
changing a hook.

## 1. Common startup (bash `:1-107`, file `:1-87`) — `[CORE]`

- **What:** the fail-closed startup both hooks share.
- **How:**
  - `#!/bin/bash -p`: privileged mode does not read `BASH_ENV`/`ENV`.
  - `set -u`. `VERDICT_REACHED=false`, with an EXIT trap that turns any code other than 0/2 into 2, and a 0 without a verdict into 2.
  - `HOOK_DIR` = the script's directory. `PATH` = the first line of `./hook-path`.
  - `unset BASH_ENV ENV NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONSAFEPATH PYTHONUSERBASE` (bash `:61`); `python3` also runs with `-I`.
  - Sources `guard-log.sh`; if it is missing: deny.
  - `POLICY_MODE`: `./policy-mode` wins over `CLAUDE_GUARD_POLICY`, and an unknown value is treated as `strict`.
  - `CLAUDE_GUARD_SESSION_POLICY` only tightens.
- **Why:** T-03, T-04 and T-11. A hook that crashes under `set -u` must not let the call through.

## 2. Bash hook (`hooks/claude-guard-bash.sh`, v25)

| Phase | Functions / blocks (line) | What | Why |
|---|---|---|---|
| Input | `extract_command` (114: jq → python3 `-I` → node; without a parser the raw text is used), 64 KiB limit (146; counted in characters, `${#CMD}`) | Gets `tool_input.command` | T-11 |
| Normalization | `NORM` (159) | `${IFS}`, `$IFS$9`, `$'\t'` → space; drops empty expansions (`$()`, `$1`, `$@`, `${1:+x}`) | `.e$()nv` runs as `.env` (T-26) |
| Lexical analysis | `sh_scan` (1101), `sh_follow` (810) with `code_runs_inline` (783), `sh_mark_data` (610), `sh_quoted_subst` (924), `sh_heredoc_split` (960), `cmd_index` (326) with `wrapper_skip` (264), `git_sub` (386), `grep_pattern_index` (499), `jq_filter_index` (407), `gh_data_words` (457), `reread_written` (1446) | Quote-aware tokenizer (`SH_TOKEN_RE`), heredocs, decoded `$'…'`, nested command lines (`sh -c`, `eval`, `trap`, `ssh host cmd`, `find -exec`, `env -S`, `tmux`/`screen`/`flock -c`/`script -c` strings), wrappers stepped past with their options (`flock`, `strace`, `bwrap`, …), data words blanked in `DATA_TEXT` (grep patterns, jq/yq filters, git messages, gh titles and bodies, a lone `echo`, `cat`/`tee` heredocs) unless the same command runs the file they were written to or reads names from it; only inline code counts as code (`python -c`, not `python manage.py`) | The program that runs is judged, not a word in prose |
| Vendored rules | 1543-1600 → `guard-eval.js` under `timeout -s KILL 15` | `deny\|review\|upload\|allow\|pass\|error` | Broad catalog. `remote_flow_ok` (1398) overrides them in balanced for git over SSH, npm/pypi registries and `/mcp` endpoints |
| Text backstops | 1602-2600 | `rm -rf /`, `/proc/*/environ`, IMDS in every form, docker/podman/nerdctl escapes (socket, `--device`, `unshare`, storage, `DOCKER_HOST` aimed at this machine), D-Bus escape names (`org.freedesktop.Flatpak`, `HostCommand`, `secrets`), `pkexec\|doas\|run0\|su`, `systemctl --user enable`, crontab/at, keyrings and browsers, credential names (brace lists expanded one level), `keytool -list`, the audit log, jq modules from outside the project, globs that spell secrets, **protected writes** (`PROTECTED` 1999-2044, with `HOME_SPELL` 2033 and the hook's own dir; judged with `write_match` 1989 on the redirections the scanner saw, `REDIRS` 1971, and excused for a copy out with `copy_out_only` 2052), the project's agent files (asked), `.git` and `git config` (whitelist `GIT_CONFIG_SAFE`, 2149), key tools, environment dumps (`env_narrowed` 2266 excuses one name prefix), `secret-print`, `container-home`, `/run/host`, `/run/user/N/*`, agent control, killing guard processes | Where naming the target is already the danger |
| Per segment | `judge_segments` (3715) | Privileged or escape programs and the D-Bus clients (deny), `ln_into_claude_home` (3438), `env_dump_segment` (2232), `secret_print_segment` (2337), `credential_cli_segment` (2391) + `cred_cli_verdict` (3467), jq `env`, crontab, `git_verdict` (3042), `claude_self_segment` (3122) and `claude_mcp_segment` (3099) **[AGENT]**, `container_prune_segment`, download → shell, decoded data → shell, `exfil_segment` (3195, strict only; also a network client sending a credential program's output), `secret_leak_segment` (2805), `dotenv_read` (2938) with `is_named_env` (2906), `home_search_segment` (3506) + `search_root_broad` (3484), `destructive_segment` (3594) with `target_kind` (3352) | Judged by command position |
| Verdict | 3949-3989 | Download handed to a shell → `refuse_in_strict`; `GIT_FOUND_DENY` → deny with hardening; `DESTRUCTIVE` → ask (deny in strict); `git push`/`rebase` → ask; in strict a vendored upload match not aimed at this machine (`STRICT_UPLOAD`) → deny before any question (v25), and everything not refused → ask | Questions collected with `ask_later`/`refuse_in_strict` (1527/1534) |

Homes in the Bash hook:

- `DESTR_HOMES` = `$HOME` + `./homes` (3320). What lies in a home is never a scratch dir, even under `/tmp`.
- `~`, `~user`, `$HOME` and `${HOME…}` inside words expand **only with `$HOME`** (`target_kind`, `home_search_segment`).
- `HOME_SPELL` recognizes `~`, `$HOME`, `${HOME}`, `/(var/)?home/<u>(/toolboxes/<n>)?`, `$HOME` as a path and every home of `./homes` (R-12, fixed in v23).

## 3. File hook (`hooks/claude-guard-file.sh`, v20)

| Block (line) | What | Why |
|---|---|---|
| `JQ_PROG`/`PY_PROG`/`NODE_PROG`/`parse_payload` (117-306) | Three parsers that must be identical. They walk the *whole* input and extract `tool`/`write`/`read`/`target`/`search`/`glob`/`other`, and WebFetch's `url`; values ≤4096 characters, ≤64 paths. For `mcp__*` tools they also print each value as `exec` (a payload for the Bash hook) or `text`, with Pi's key lists `MCP_DK`/`MCP_PK`/`MCP_EK` and `MCP_XT` (157-160); ≤512 values, ≤32 `exec` | T-09: a new field does not escape |
| URL loop (344) | WebFetch to a metadata service: link-local, the metadata host names, numeric/hex/octal/IPv4-mapped forms | T-25 |
| `DENY_RE` (442-451), `dotenv_name` (468), `check_deny_read` (493) | Secret reads (case-insensitive), REPL histories and the audit log, dotenv files by any name (`.prod.env`, `*.env`); exceptions `*.pub`, `authorized_keys`, dotenv templates, `.envrc`, the project's `.npmrc`. A trailing slash is dropped before the name rules | T-10 / T-26 |
| `HOMES`/`SESSION_HOME` (530), `absolute_forms` (564) | `~` expands with **every** home in `./homes`; `@x` and `file://` are judged where they land; `~user` becomes `/home/<user>` | In a toolbox, `~/.ssh/id_rsa` is judged as `/var/home/u/toolboxes/dev/.ssh/id_rsa` **and** as `/var/home/u/.ssh/id_rsa` |
| `project_dir_problem` (609), `nested_home_holds` | `CLAUDE_PROJECT_DIR` cannot be a home, an ancestor, one of ten dot dirs of a home (the launcher's `resolve_project` list: `.claude`, `.config`, `.local`, `.cache`, the key and cloud directories) or a system dir; under a home kept inside another home's dot dir (a toolbox home in `~/.local/share`) only that home's list applies (file v19) | T-03 |
| read loop (673) with `host_side` (310) | Reads under `/run/host` and `/run/user`, lexical or resolved; `/etc/<name>` linked to `/run/host/etc/<name>` stays readable | T-38 |
| globs (819) | Grep `glob` tested against secret names | |
| `search_root_too_broad` (853) | Searches over `/`, `/proc`, `/run`, homes and their direct children | T-10 |
| `ROOTS` (903) | Writes only to `/tmp/claude`, the project (literal and real path) and `/tmp/claude-<uid>` if it is a real dir owned by the uid (T-17) | Confinement |
| `is_claude_state` (951) **[AGENT]** | `SESSION_HOME/.claude/settings.json` (asks), `plans/*.md`, `projects/<seg>/memory/*.md` | Do not break Claude Code features |
| MCP values (1036-1111) | `text`: a short value naming a dotenv file, one path-like word on the read deny list → deny (`dotenv_in_text` 1036); `exec`: run through `claude-guard-bash.sh`, whose refusal refuses and whose question asks; a tool name that deletes → ask (deny in strict) | T-09 (Pi guard 22's `unknownToolValues`) |
| `OTHER` paths (1113) | MCP/Artifact/WebFetch: `.git` → ask; an existing path outside the project → ask | |
| target loop (1141-1197) | A write with `.git` or `.gitmodules` in the path → deny in every mode; **hard links** (`stat -c %h` > 1) → deny; `.mcp.json`, `.claude/settings.json` and the project's `.claude/commands\|agents\|skills\|workflows` → ask (deny in strict, `is_protected` 1012); overwriting a dotenv file → ask (deny in strict) | T-01 (aliases of `.git/config`), T-03, T-05, T-41 |
| `finish` (398) | In strict asks about every project write and every MCP/Artifact/WebFetch call (not LSP) | T-42 |

## 4. `guard-log.sh`, `guard-eval.js`, `guard-audit.js` — `[CORE]`

**`guard-log.sh`**

- **What:** log helpers shared by both hooks.
  - `audit_path` (38): only if `$HOME` is an exact line of `./homes` (`grep -qxF`), or if `./audit-log` (test seam) names an absolute path. The directory must be real, not a symlink, and owned.
  - `audit_redact` (80-92): `Bearer`/`Basic`, `-u user:pass`, `--token x`, `NAME=value` for secret names, prefixes `ghp_`/`github_pat_`/`glpat-`/`sk-`/`xox?-`/`AKIA`, credentials in URLs, signed query strings.
  - Input cut at 2000 characters. Rotation at 5 MiB (`.1`). `umask 077`.
  - Self-test calls are skipped. No logging failure changes the verdict.
- **Why:** it serves to tune the guard, not as forensic evidence (T-15).
- **Toolbox:** if the toolbox `$HOME` is not listed in `homes`, **there is no log, silently** (R-13).

**`guard-eval.js`**

- **What:** the evaluator of the vendored rules.
- **How:**
  - Receives `CGB_DATA` (without data words), `CGB_LITERAL` (for the injection rules), `CGB_POLICY_MODE` and `CGB_POLICIES_DIR`.
  - A rule that does not compile, or an allow that matches `""`, gives `error`, and the hook denies.
  - Exemptions from `allow-patterns.json` only cover their own text, and never with `;&|` or substitutions (T-08).
  - In balanced, 111 listed ids are excluded, plus the rules marked `admin_bypass` (20, 18 of them not in the list): 129 of the 282 vendored rules.
  - In strict, a rule outside the *core* set gives `review|…`, and the upload rules give `upload|…`.
- **Why:** the 15 s deadline is enforced by the hook.

**`guard-audit.js`**

- **What:** the log reader: `--log FILE`, `--since`, `--rule`, `--verdict`, `--hook`, `--mode`, `--project`, `--top`, `--json`, `--export-corpus`.
- **`[PARITY-CHECK]`:** unlike `guard-log.sh`, the reader does not validate the log location against `./homes`.

## 5. Tests and CI — `[CORE]`

| Suite | Covers |
|---|---|
| `claude-guard.test.mjs` | Regressions per mode (T-19/25/26) |
| `guard-bypass-corpus.test.mjs` + `fixtures/guard-corpus.json` | ~985 cases × 3 modes; `known_gap` = XFAIL |
| `guard-shared-corpus.test.mjs` + `fixtures/shared-corpus.json` | 962 cases (70 more skipped) imported from pi-dockerized (`scripts/import-pi-corpus.mjs`), the behaviour contract between the guards; the differences are listed in `shared-corpus-xfail.json` |
| `guard-everyday-corpus.test.mjs` + `fixtures/everyday-corpus.json` | 674 cases ported from pi-dockerized's **guard 15** corpus (false positives, T-41). Pi is at guard 22 (`tests/corpus/{benign,hostile,tools}.json`); refreshing would bring its guard 22 false-positive cases (`gh` titles and bodies, `find -name '.env*'`, `yq` field paths) |
| `guard-eval.test.mjs` | Policy data integrity, output format, FP corpus |
| `guard-failure-modes.test.mjs` | Fail-closed (T-03/04/11), parser parity |
| `guard-tool-coverage.test.mjs` | Rendered matchers vs tools (T-09) |
| `guard-audit.test.mjs` | Log, redaction, rotation, location |
| `guard-install.test.sh` | Installer in staging: layout, `homes`, render, `check`, `--prefix`, `--force` |
| `claude-guarded.test.sh` | Launcher: `install.sh user`, layers, floors, environment, refusals, bwrap argv (`--dry-run`); with `CLAUDE_GUARD_TEST_SANDBOX=1`, checks inside a real sandbox |
| `threat-matrix.test.sh` | `THREAT-MODEL.md` ↔ tests traceability (ids, statuses, evidence, open `known_gap`s) |
| `refresh-policies.test.sh` | `scripts/refresh-policies.sh` and `policy-merge.mjs` on local fixtures (no network) |
| `toolbox-fixture.test.sh` | The launcher against a recorded Fedora toolbox (`fixtures/toolbox-fedora45`) |

Test seams:

- `CLAUDE_GUARD_TEST=1` + `CLAUDE_GUARD_TEST_ROOT`.
- `CLAUDE_GUARD_TEST_NO_SANDBOX=1`: no overlay and no e2e.
- `CLAUDE_GUARD_TEST_SANDBOX=1`.
- `./audit-log` and `./engine-seconds` next to the staged hooks.

CI (`.github/workflows/ci.yml`, actions pinned by SHA):

- `shell`: syntax and ShellCheck.
- `tests`: Node 22 and 24, every suite (`run-all.sh --verbose`).
- `sandbox`: a real bwrap.
- `hooks-minimal`: a container without jq or python3, running the four hook suites `claude-guard`, `guard-failure-modes`, `guard-audit` and `guard-bypass-corpus`.
