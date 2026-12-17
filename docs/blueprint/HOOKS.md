# Blueprint — hook layer, tests and CI

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). The rule
catalog itself is in [docs/GUARD-RULES.md](../GUARD-RULES.md); read it before
changing a hook.

## 1. Common startup (bash `:1-104`, file `:1-88`) — `[CORE]`

- **What:** the fail-closed startup both hooks share.
- **How:**
  - `#!/bin/bash -p`: privileged mode does not read `BASH_ENV`/`ENV`.
  - `set -u`. `VERDICT_REACHED=false`, with an EXIT trap that turns any code other than 0/2 into 2, and a 0 without a verdict into 2.
  - `HOOK_DIR` = the script's directory. `PATH` = the first line of `./hook-path`.
  - `unset BASH_ENV ENV NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT` (bash `:59`).
  - Sources `guard-log.sh`; if it is missing: deny.
  - `POLICY_MODE`: `./policy-mode` wins over `CLAUDE_GUARD_POLICY`, and an unknown value is treated as `strict`.
  - `CLAUDE_GUARD_SESSION_POLICY` only tightens.
- **Why:** T-03, T-04 and T-11. A hook that crashes under `set -u` must not let the call through.

## 2. Bash hook (`hooks/claude-guard-bash.sh`, v22)

| Phase | Functions / blocks (line) | What | Why |
|---|---|---|---|
| Input | `extract_command` (111-133: jq → python3 → node; without a parser the raw text is used), 64 KiB limit (143-145) | Gets `tool_input.command` | T-11 |
| Normalization | `NORM` (156-164) | `${IFS}`, `$IFS$9`, `$'\t'` → space; drops empty expansions (`$()`, `$1`, `$@`, `${1:+x}`) | `.e$()nv` runs as `.env` (T-26) |
| Lexical analysis | `sh_scan` (865), `sh_follow` (600), `sh_mark_data` (462), `sh_quoted_subst` (690), `sh_heredoc_split` (726), `cmd_index` (249), `git_sub` (305), `grep_pattern_index` (375), `jq_filter_index` (326) | Quote-aware tokenizer (`SH_TOKEN_RE`), heredocs, decoded `$'…'`, nested command lines (`sh -c`, `eval`, `trap`, `ssh host cmd`, `find -exec`, `env -S`), data words blanked in `DATA_TEXT` (grep patterns, jq filters, git messages, a lone `echo`, `cat`/`tee` heredocs) | The program that runs is judged, not a word in prose |
| Vendored rules | 1230-1282 → `guard-eval.js` under `timeout -s KILL 15` | `deny\|review\|upload\|allow\|pass\|error` | Broad catalog. `remote_flow_ok` (1158) overrides them in balanced for git over SSH, npm/pypi registries and `/mcp` endpoints |
| Text backstops | 1291-2012 | `rm -rf /`, `/proc/*/environ`, IMDS in every form, docker/podman escapes, D-Bus escape names (`org.freedesktop.Flatpak`, `HostCommand`, `secrets`), `pkexec\|doas\|run0\|su`, `systemctl --user enable`, crontab/at, keyrings and browsers, credential names, globs that spell secrets, **protected writes** (`PROTECTED`, with `HOME_SPELL`, 1603), `.git` and `git config` (whitelist `GIT_CONFIG_SAFE`, 1664), key tools, environment dumps, `secret-print`, `container-home`, `/run/host`, `/run/user/N/*`, agent control, killing guard processes | Where naming the target is already the danger |
| Per segment | `judge_segments` (2990) | Privileged or escape programs (deny), `env_dump_segment`, `secret_print_segment` (1785), `credential_cli_segment` (1839) + `cred_cli_verdict` (2744), jq `env`, crontab, `git_verdict` (2416), `claude_mcp_segment` (2473) **[AGENT]**, `container_prune_segment`, download → shell, decoded data → shell, `exfil_segment` (2515, strict only), `secret_leak_segment` (2217), `dotenv_read` (2334), `home_search_segment` (2783) + `search_root_broad` (2761), `destructive_segment` (2869) with `target_kind` (2661) | Judged by command position |
| Verdict | 3184-3228 | Download handed to a shell → `refuse_in_strict`; `GIT_FOUND_DENY` → deny with hardening; `DESTRUCTIVE` → ask (deny in strict); `git push`/`rebase` → ask; in strict everything not refused → ask | Questions collected with `ask_later`/`refuse_in_strict` (1209/1216) |

Homes in the Bash hook:

- `DESTR_HOMES` = `$HOME` + `./homes` (2629-2635).
- `~` and `$HOME` inside words expand **only with `$HOME`** (2671-2672, 2825-2826).
- `HOME_SPELL` recognizes `~`, `$HOME`, `${HOME}` and `/(var/)?home/<u>(/toolboxes/<n>)?` (**the `/toolboxes/` path is hardcoded**: R-12 in [RISKS.md](RISKS.md)).

## 3. File hook (`hooks/claude-guard-file.sh`, v16)

| Block (line) | What | Why |
|---|---|---|
| `JQ_PROG`/`PY_PROG`/`NODE_PROG`/`parse_payload` (115-226) | Three parsers that must be identical. They walk the *whole* input and extract `tool`/`write`/`read`/`target`/`search`/`glob`/`other`; values ≤4096 characters, ≤64 paths | T-09: a new field does not escape |
| `DENY_RE` (333-339), `dotenv_name` (356), `check_deny_read` (377) | Secret reads (case-insensitive); exceptions `*.pub`, `authorized_keys`, dotenv templates, `.envrc`, the project's `.npmrc` | T-10 / T-26 |
| `HOMES`/`SESSION_HOME` (414-432), `absolute_forms` (441) | `~` expands with **every** home in `./homes`; `@x` and `file://` are judged where they land; `~user` becomes `/home/<user>` | In a toolbox, `~/.ssh/id_rsa` is judged as `/var/home/u/toolboxes/dev/.ssh/id_rsa` **and** as `/var/home/u/.ssh/id_rsa` |
| `project_dir_problem` (477) | `CLAUDE_PROJECT_DIR` cannot be a home, an ancestor, a home dot dir or a system dir | T-03 |
| globs (568-675) | Grep `glob` tested against secret names | |
| `search_root_too_broad` (710) | Searches over `/`, `/proc`, `/run`, homes and their direct children | T-10 |
| `ROOTS` (760-780) | Writes only to `/tmp/claude`, the project (literal and real path) and `/tmp/claude-<uid>` if it is a real dir owned by the uid (T-17) | Confinement |
| `is_claude_state` (808) **[AGENT]** | `SESSION_HOME/.claude/settings.json` (asks), `plans/*.md`, `projects/<seg>/memory/*.md` | Do not break Claude Code features |
| `OTHER` paths (883-909) | MCP/Artifact/WebFetch: `.git` → ask; an existing path outside the project → ask | |
| target loop (911-961) | A write with `.git` or `.gitmodules` in the path → deny in every mode; **hard links** (`stat -c %h` > 1) → deny; `.mcp.json` and `.claude/settings.json` → ask (deny in strict); overwriting a dotenv file → ask (deny in strict) | T-01 (aliases of `.git/config`), T-03, T-41 |
| `finish` (289) | In strict asks about every project write and every MCP/Artifact/WebFetch call (not LSP) | T-42 |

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
  - In balanced, ~95 ids are excluded.
  - In strict, a rule outside the *core* set gives `review|…`, and the upload rules give `upload|…`.
- **Why:** the 15 s deadline is enforced by the hook.

**`guard-audit.js`**

- **What:** the log reader: `--since`, `--rule`, `--verdict`, `--hook`, `--mode`, `--project`, `--top`, `--json`, `--export-corpus`.
- **`[PARITY-CHECK]`:** unlike `guard-log.sh`, the reader does not validate the log location against `./homes`.

## 5. Tests and CI — `[CORE]`

| Suite | Covers |
|---|---|
| `claude-guard.test.mjs` | Regressions per mode (T-19/25/26) |
| `guard-bypass-corpus.test.mjs` + `fixtures/guard-corpus.json` | 772 cases × 3 modes; `known_gap` = XFAIL |
| `guard-everyday-corpus.test.mjs` + `fixtures/everyday-corpus.json` | 674 cases ported from pi-dockerized's **guard 15** corpus (false positives, T-41). Pi is at guard 22 (`tests/corpus/{benign,hostile,tools}.json`); refreshing would bring its guard 22 false-positive cases (`gh` titles and bodies, `find -name '.env*'`, `yq` field paths) |
| `guard-eval.test.mjs` | Policy data integrity, output format, FP corpus |
| `guard-failure-modes.test.mjs` | Fail-closed (T-03/04/11), parser parity |
| `guard-tool-coverage.test.mjs` | Rendered matchers vs tools (T-09) |
| `guard-audit.test.mjs` | Log, redaction, rotation, location |
| `guard-install.test.sh` | Installer in staging: layout, `homes`, render, `check`, `--prefix`, `--force` |
| `claude-guarded.test.sh` | Launcher: `install.sh user`, layers, floors, environment, refusals, bwrap argv (`--dry-run`); with `CLAUDE_GUARD_TEST_SANDBOX=1`, checks inside a real sandbox |
| `threat-matrix.test.sh` | `THREAT-MODEL.md` ↔ tests traceability |

Test seams:

- `CLAUDE_GUARD_TEST=1` + `CLAUDE_GUARD_TEST_ROOT`.
- `CLAUDE_GUARD_TEST_NO_SANDBOX=1`: no overlay and no e2e.
- `CLAUDE_GUARD_TEST_SANDBOX=1`.
- `./audit-log` and `./engine-seconds` next to the staged hooks.

CI (`.github/workflows/ci.yml`, actions pinned by SHA):

- `shell`: syntax and ShellCheck.
- `tests`: Node 22, every suite.
- `sandbox`: a real bwrap.
- `hooks-minimal`: a container without jq or python3.
