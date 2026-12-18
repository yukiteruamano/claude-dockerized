# Architecture Blueprint — claude-dockerized (`solo-guard`)

> Technical dissection of `claude-guard` / `claude-guarded`, written to keep
> this project in sync with its sibling `pi-dockerized` (`pi-guard` /
> `pi-guarded`). Reference document: it changes no behavior.

| Item | Value |
|---|---|
| Branch / state analysed | `solo-guard` after L7 (`43e78d0`) and the documentation audit that followed it (first analysed at `2a72ae3`) |
| Bash hook | `hooks/claude-guard-bash.sh`, `CLAUDE_GUARD_VERSION=25` (L19) |
| File hook | `hooks/claude-guard-file.sh`, `CLAUDE_GUARD_VERSION=20` (L25) |
| Policy data | `policies/VERSION` = `3` (vendored opencode-policy 0.1.4 + local `allow-patterns.json`) |
| Launcher | `bin/claude-guarded`, ~3300 lines, ~120 functions |
| Sibling compared | `pi-dockerized` `solo-guard` @ `215c4eb` ("guard 22, read-only toolchain homes, session caches, autoinstall.sh"); first compared at `c6e3165` (guard 21) |
| Date of the analysis | 2026-12-17, refreshed 2026-12-18 (sibling re-checked on 2026-12-17) |

Line numbers are those of the state above (`file:Lnnn`) and drift as the
code changes: search for the function name. What the code does not let us
assert is marked **`[Not implemented / To be verified]`**.

User-facing documentation lives elsewhere: [README.md](../README.md),
[docs/INSTALL.md](INSTALL.md), [docs/POLICY.md](POLICY.md),
[docs/CLAUDE-GUARDED.md](CLAUDE-GUARDED.md),
[docs/THREAT-MODEL.md](THREAT-MODEL.md), [docs/GUARD-RULES.md](GUARD-RULES.md).

## Parts

| Part | Content |
|---|---|
| This file | Premises, tag legend, component map, isolation layers, lifecycle and install flow |
| [blueprint/INSTALL-LAYER.md](blueprint/INSTALL-LAYER.md) | `install.sh` (install, check, user, uninstall) and the managed policy |
| [blueprint/LAUNCHER.md](blueprint/LAUNCHER.md) | `bin/claude-guarded`: paths and `$HOME`, config layers, floors, env filters, preflight, project, e2e, diagnostics |
| [blueprint/SANDBOX.md](blueprint/SANDBOX.md) | The `bwrap` command flag by flag, `~/.claude`, home mounts and caches, environment and fds, lifecycle and signals, filesystem surface, namespaces |
| [blueprint/SANDBOX-EXTRAS.md](blueprint/SANDBOX-EXTRAS.md) | SSH, GnuPG, passwd and ssh_config workarounds; read-only git; dotenv masking |
| [blueprint/HOOKS.md](blueprint/HOOKS.md) | The hook layer (bash, file, log, evaluator, audit reader) and tests/CI |
| [blueprint/PARITY.md](blueprint/PARITY.md) | `[CORE]` / `[AGENT-SPECIFIC]` / `[PARITY-CHECK]` classification against `pi-guarded`, drift in both directions, Toolbx vs bare host |
| [blueprint/PI-HANDOFF.md](blueprint/PI-HANDOFF.md) | What pi-dockerized lacks, for its agent after the tag, and the questions it answers back |
| [blueprint/RISKS.md](blueprint/RISKS.md) | Blind spots and risks R-1…R-32, how this was verified, what is pending |
| [../DIVERT.md](../DIVERT.md) | Intended divergences from pi-dockerized (D-1 install modes, …) |
| [ROADMAP-v0.1.0.md](ROADMAP-v0.1.0.md) | The steps to the `v0.1.0` release |

---

## 0. Execution premises and conventions

### 0.1 The three premises

1. **Toolbx.** The guard is installed *inside* a Toolbx container (rootless
   podman). That container shares with the host the network, `/tmp` and the
   real home (mounted at the same path), and exposes the host root at
   `/run/host`. Its `/etc` links several files to `/run/host/etc/…`
   (resolv.conf, hosts, localtime…). The container's uid 0 is the host user.
2. **Custom `$HOME`.** Inside the toolbox `HOME` is e.g.
   `/var/home/u/toolboxes/dev`. The container's `/etc/passwd` entry still
   names the real home `/var/home/u`. The code handles **three distinct
   homes** (see [LAUNCHER.md](blueprint/LAUNCHER.md#2-paths-and-home)):

   | Name in the code | Typical value in a toolbox | Source |
   |---|---|---|
   | `HOME_REAL` (`bin/claude-guarded:136`) | `/var/home/u/toolboxes/dev` | `readlink -m "$HOME"` (the caller's environment) |
   | `PASSWD_HOME_REAL` (`:139-141`) | `/var/home/u` | `getent passwd $(id -un)` field 6 |
   | `HOST_HOME_REAL` (`:182`, `host_home_detect`) | `/var/home/u` | passwd ≠ HOME → `/run/host/etc/passwd` → `DISTROBOX_HOST_HOME` → walk up to `^(/var)?/home/[^/]+$` |

   Inside the sandbox `HOME` is `HOME_REAL` again (`launch_env`, `:2051`).
   The visible `passwd` is rewritten so it names `HOME_REAL` as well
   (`add_passwd_bind`, `:1341`).
3. **bubblewrap.** The agent finally runs as
   `bwrap --args 7 <BWRAP…> -- claude …`, unprivileged. bwrap is not setuid
   on Fedora, so it creates its own user namespace in which only the user's
   uid is mapped. `--clearenv` is not used: the environment is emptied with
   `exec -c` and rebuilt from `--setenv` arguments read from fd 7
   ([SANDBOX.md](blueprint/SANDBOX.md#5-environment-exec_clean-and-file-descriptors)).

### 0.2 Sync tags (see [PARITY.md](blueprint/PARITY.md))

| Tag | Meaning |
|---|---|
| **`[CORE]`** | Agent-agnostic logic. Should be identical (names aside) in `claude-guarded` and `pi-guarded`. |
| **`[AGENT-SPECIFIC]`** | Exists because of how Claude Code works: `~/.claude`, `~/.claude.json`, `/etc/claude-code`, `PreToolUse` hooks, `DISABLE_AUTOUPDATER`, etc. |
| **`[PARITY-CHECK]`** | A subtle decision, workaround or exception to audit by hand in the sibling, because it may have drifted. |

---

## 1. Component map and overall flow

### 1.1 Project files

| File | Responsibility (one line) | Class |
|---|---|---|
| `install.sh` (~1020) | Run as the user: `install` renders and self-tests a stage, then calls `sudo install-system.sh`; `check`, `uninstall`, `user` (link, `~/.config/claude-guard`, `auto.conf`) and `--print-auto-conf` | CORE + AGENT |
| `install-system.sh` (~370) | The root step alone (R-27): copies the stage's closed list with the stage owner's privileges, checks the config files, writes the manifests, swaps the guard dir in (`mv --exchange`); `uninstall` | CORE (Pi's `install-system.sh` model) |
| `autoinstall.sh` (~500) | Guided front end: prerequisites, questions (the current install's choices, homes and guard dir as defaults), floor-change confirmation, `--dry-run`, then install + user + `--check`; `--diff` reports the config against `setting_defaults` and `auto.conf` against `--print-auto-conf` | CORE |
| `scripts/refresh-policies.sh` + `policy-merge.mjs` | Three-way merge, by rule id, of the vendored rule sets with a newer `opencode-policy` release (base: `policies/.upstream-version`) | CORE |
| `scripts/import-pi-corpus.mjs` | Builds the shared corpus (`tests/fixtures/shared-corpus.json`) from a pi-dockerized checkout, reading its JSON only | CORE |
| `bin/claude-guarded` (~3300) | Launcher: config layers, fail-closed preflight, `bwrap` construction, clean environment, e2e, diagnostics, post-session reports | CORE + AGENT |
| `bin/claude-guarded-e2e` (136) | Runs *inside* the sandbox: managed-policy wiring, allow/ask/deny canaries, hidden keys, ssh, `claude --version` | AGENT |
| `hooks/claude-guard-bash.sh` (~4000) | Bash `PreToolUse` hook: quote-aware analysis, vendored rules, text backstops, destructive catalog, git hardening, exfiltration (strict) | CORE (engine) + AGENT (Claude paths) |
| `hooks/claude-guard-file.sh` (~1200) | `PreToolUse` hook for Read/Edit/Write/Glob/Grep/NotebookEdit/MultiEdit and the local paths of LSP/Artifact/WebFetch/`mcp__*`: secret reads, write confinement | CORE + AGENT |
| `hooks/guard-log.sh` (148) | Helpers shared by both hooks: `ask` (JSON), `audit_log`, `audit_redact`, rotation | CORE |
| `hooks/guard-eval.js` (338) | Evaluator for the vendored patterns (JS RegExp semantics, balanced exclusions, `review`/`upload` in strict) | CORE |
| `hooks/guard-audit.js` (219) | Audit-log reader (`claude-guarded --audit`) | CORE |
| `policies/*.json`, `VERSION`, `README.md`, `LICENSE.opencode-policy` | Vendored patterns (`unsafe-tool-patterns.json` 255 rules, `prompt-injection-patterns.json` 27) + local `allow-patterns.json` (2 rules) | CORE |
| `config/managed-settings.json` (113) | Template of Claude Code's managed policy: hooks with `onFailure: block`, deny rules, pinned env | AGENT |
| `config/session-rules.md` (128) | Rules for the model, installed as `/etc/claude-code/CLAUDE.md` | AGENT (content mostly CORE) |
| `lib/render-managed-settings.js` (89) | Renders the template per mode/flags | AGENT |
| `lib/ui-lib.sh` (65) | `print_info/success/warning/error`, color only on a TTY | CORE |
| `share/config.example` (~235) | User config template (`~/.config/claude-guard/config`) | CORE + AGENT |
| `tests/*.test.{mjs,sh}`, `tests/lib/*`, `tests/fixtures/*` | Regression suites, bypass, everyday and shared corpora, installer, launcher, threat matrix | CORE |
| `.github/workflows/ci.yml` | Syntax, ShellCheck, suites, a real sandbox in CI, hooks without jq/python3 | CORE |
| `docs/*.md`, `SECURITY.md`, `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CLAUDE.md`, `DIVERT.md` | Documentation (`DIVERT.md`: the intended differences from pi-dockerized) | — |

What gets installed, and where:

```
/opt/claude-guard/                  (root:root 755; files 644/755; manifest)
├── claude-guard-bash.sh  claude-guard-file.sh  guard-log.sh   (755)
├── guard-eval.js  guard-audit.js                                  (644)
├── policies/{unsafe-tool-patterns,prompt-injection-patterns,allow-patterns}.json, VERSION
├── bin/claude-guarded  bin/claude-guarded-e2e                     (755)
├── hook-path   (/usr/bin:/bin)    policy-mode (strict|balanced|none)
├── homes       (protected homes, one per line)
├── system.conf (floors: git_readonly, git_hardening, network)
├── config.example   .installed-by-claude-guard (commit)
└── manifest.sha256  managed.sha256
/etc/claude-code/
├── managed-settings.json   CLAUDE.md   .claude-guard (path of the guard dir)
~/.local/bin/claude-guarded -> /opt/claude-guard/bin/claude-guarded   (install.sh user)
~/.config/claude-guard/{config (0600), env (0600), auto.conf (0600, regenerated)}   (dir 0700)
~/.cache/claude-guard/        (STATE_DIR 0700: empty, passwd, ssh-config/, gitignore, e2e.stamp, git-mark.*, session-cache.*)
~/.local/state/claude-guard/audit.jsonl   (audit log, 0700)
```

### 1.2 Isolation layers

```
┌────────────────────────────── HOST (Fedora Atomic) ───────────────────────────────┐
│ real home: /var/home/u   (/home -> /var/home)                                      │
│ ┌──────────────────────── TOOLBX (rootless podman, host network) ────────────────┐ │
│ │ HOME=/var/home/u/toolboxes/dev   passwd: u -> /var/home/u                       │ │
│ │ /run/host = host root · shared /tmp · /etc/* -> /run/host/etc/*                 │ │
│ │ /opt/claude-guard + /etc/claude-code  (container root = u on the host)          │ │
│ │ ┌──────────── claude-guarded (bash, outside the sandbox) ────────────────────┐  │ │
│ │ │ config → floors → preflight → bwrap args → env (fd 7) → exec -c bwrap      │  │ │
│ │ │ ┌──────────── bwrap (userns, pid/ipc/uts/cgroup ns, cap-drop ALL) ──────┐  │  │ │
│ │ │ │ / ro · $HOME tmpfs · host home tmpfs · /run,/tmp tmpfs · project rw    │  │  │ │
│ │ │ │ Claude Code ──(PreToolUse)──> /opt/claude-guard/claude-guard-*.sh      │  │  │ │
│ │ │ │      └─> Bash/Read/Write/MCP… (when the hook allows / the user agrees) │  │  │ │
│ │ │ └────────────────────────────────────────────────────────────────────────┘  │  │ │
│ │ │ post-session: git, ~/.claude.json, settings.json reports; cache cleanup      │  │ │
│ │ └──────────────────────────────────────────────────────────────────────────────┘  │ │
│ └──────────────────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

There are two independent defenses:

- **Hooks + managed policy.** Always on, also for a plain `claude` without a
  sandbox. They judge the text of every tool call.
- **`claude-guarded`.** Optional. Puts an operating-system boundary (bwrap)
  around the session.

### 1.3 Full lifecycle (`main`, `bin/claude-guarded:2564-2652`)

```mermaid
flowchart TD
    A["User on the host: toolbox enter dev"] --> B["Toolbx: HOME=/var/home/u/toolboxes/dev"]
    B --> C["claude-guarded ARGS via the ~/.local/bin link"]
    C --> D{"SELF is GUARD_DIR/bin/claude-guarded? L2574"}
    D -- "no: a repo copy" --> D2["exec the installed copy"] --> D
    D -- "yes" --> E["parse_args L735: --check, --shell, --dry-run, --policy, --audit; refuses --dangerously-skip-permissions, update, install, plugin"]
    E --> VH["validate_home: HOME is the passwd home or in ./homes; config files the user's"]
    VH -- "--audit" --> AU["lock_check, verify_manifest, node_clean guard-audit.js ARGS, no sandbox, then exit"]
    VH --> F["load_config: auto.conf, config → check_hide_config → load_system_floors: policy-mode, system.conf → --policy → apply_system_floors → resolve_cache_mode"]
    F --> G["resolve_project L1022: canonical PWD; refuses homes, protected places, dot dirs, PATH, the guard"]
    G --> H["preflight: absolute bwrap and timeout, bwrap_features, node, lock_check, verify_manifest, self_test, check_env_config, ~/.claude.json"]
    H --> I["seed_state → setup_ssh_agent → setup_gpg_agent → synth_gitconfig"]
    I --> J["trap cache_session_cleanup EXIT; HUP → exit 129; TERM → exit 143; cache_session_reap"]
    J --> K["build_bwrap_args"]
    K --> L["collect_env_pass → resolve_claude → summary → pending_reports"]
    L -- "--check" --> CK["doctor → e2e_check always → preflight passed → exit 0"]
    L -- "--dry-run" --> DR["printf %q bwrap … → exit 0"]
    L --> M["e2e_check changed, MODE=run only: bwrap + claude-guarded-e2e when the key changed"]
    M --> N["GIT_MARK=mktemp; CLAUDE_JSON_BEFORE, SETTINGS_BEFORE=digests; trap : INT; HUP/TERM only recorded"]
    N --> O["subshell: exec 9< gitconfig; exec 8< gpg pubkey; launch_env; exec_clean → exec -c bwrap --args 7 BWRAP -- claude ARGS"]
    O --> P["Sandbox: Claude Code + PreToolUse hooks"]
    P --> Q["bwrap ends with a status (or with the terminal)"]
    Q --> R["trap - INT; session_reports: git, ~/.claude.json, settings.json; after a signal also kept for the next start"]
    R --> S["return status, or 129/143 after HUP/TERM → EXIT trap deletes the session cache, if any"]
```

Step by step, in the real order of `main`:

1. **Help.** `--help-guarded` prints the header (`usage`, `:734`).
2. **Install present.** If `GUARD_DIR` does not exist: `die 5` (`:2569`).
3. **Re-exec into the installed copy.** If the script is not
   `/opt/claude-guard/bin/claude-guarded`, it `exec`s that one
   (`:2572-2576`). A repo copy never starts a sandbox with its own code.
4. **Arguments and home.** `parse_args`, then `validate_home` (R-9); with
   `--audit` it checks the install (`lock_check`, `verify_manifest`) and
   stops there.
5. **Configuration and floors.** `load_config` and `check_hide_config`,
   then `load_system_floors`; then `--policy` is applied, then
   `apply_system_floors`, and finally `resolve_cache_mode`.
6. **Project.** `resolve_project`, the canonical current directory.
7. **Preflight.** `preflight`: any integrity failure is exit 5.
8. **Preparation.** `seed_state`, SSH and GPG agents (opt-in) and
   `synth_gitconfig`.
9. **Cleanup traps.** `EXIT`, `HUP` and `TERM` in every mode, then
   `cache_session_reap` (what dead launchers left).
10. **Sandbox.** `build_bwrap_args`, `collect_env_pass`, `resolve_claude`,
    `summary`, and the reports a session ended by a signal left
    (`pending_reports`).
11. **Early exits.** `--check` runs `doctor` + `e2e_check always` and exits.
    `--dry-run` prints the command and exits.
12. **e2e.** `e2e_check changed`, only in `run` mode.
13. **Run.** Git mark, `~/.claude.json` and `settings.json` digests,
    `trap ':' INT` and `HUP`/`TERM` handlers that only record the signal;
    then the subshell with `exec_clean` → bwrap.
14. **Reports and exit.** `session_reports` (git, `~/.claude.json`,
    `settings.json`); after a signal they are also kept in the state dir
    for the next start. The bwrap status is the launcher's status (129 or
    143 after `HUP`/`TERM`).

### 1.4 Install flow (as the user; root for one step)

```mermaid
flowchart LR
    U["user in the toolbox"] -->|"./install.sh install (or ./autoinstall.sh)"| I1["require_user, check_trusted_tools with PATH=/usr/bin:/bin"]
    I1 --> I2["collect_homes → homes"]
    I2 --> I3["build_stage in ~/.cache/claude-guard/stage.*: files, render-managed-settings.js"]
    I3 --> I4["selftest_stage: parse, JSON, the four canary calls"]
    I4 -->|"sudo"| R1["install-system.sh: closed list read via setpriv, config files checked"]
    R1 --> R2["manifests from the root-owned copies; mv --exchange; managed files renamed in"]
    R2 --> I6["remove a previous guard dir, legacy or another --prefix, if it is ours; install.sh check"]
    U -->|"./install.sh user, no root"| U1["~/.local/bin link, config and env once, auto.conf always"]
    U1 --> U2["claude-guarded --check in a temporary project; then --version inside bwrap"]
```

Details of each stage: [INSTALL-LAYER.md](blueprint/INSTALL-LAYER.md),
[LAUNCHER.md](blueprint/LAUNCHER.md), [SANDBOX.md](blueprint/SANDBOX.md),
[HOOKS.md](blueprint/HOOKS.md).
