# Blueprint — install layer (`install.sh`, managed policy)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). Each
entry follows the triad **What** / **How** / **Why**. User-facing install
guide: [docs/INSTALL.md](../INSTALL.md).

## 1. Installer (`install.sh`)

### 1.1 Globals and arguments — `parse_args` (`install.sh:100-164`)

- **What:** decides the action (`install|check|uninstall|user`) and the flags, and sets `HOOK_DIR`, `DEST` and `RECORDED`.
- **How:**
  - Defaults at `:79-95`: `POLICY=balanced`, `PREFIX=/opt/claude-guard`, `MANAGED_DIR=/etc/claude-code`.
  - `--policy` is lowercased and `off`→`none` (`:107`).
  - `PREFIX`/`ROOT` must be absolute, not `/`, and free of spaces, quotes and `\` (`:140-148`).
  - `HOOK_DIR="$ROOT${PREFIX%/}"` and `DEST="$ROOT$MANAGED_DIR"`.
  - `RECORDED` is read from `/etc/claude-code/.claude-guard` only if it is a regular file, not a symlink, starting with `/` (`:155-159`). For actions other than `install` without `--prefix`, `HOOK_DIR=$RECORDED` (`:161-163`).
- **Why:** the guard dir can move (`--prefix`) and `check`/`uninstall`/`user` must find it without the user repeating the flag. Path validation prevents quotes from being injected into the rendered JSON.

| Flag | Variable → effect | Why |
|---|---|---|
| `--policy MODE` | `policy-mode`; `env.CLAUDE_GUARD_POLICY`; in `strict` also `allowManagedPermissionRulesOnly`, and the `settings.json` deny rules stay | Sets the mode floor for hooks and launcher |
| `--home DIR` (repeatable) | added to `homes` | Protect extra homes (e.g. the real home if it is not detected) |
| `--no-autoupdate` | `env.DISABLE_AUTOUPDATER="1"` in the policy | Freeze the Claude Code binary; the launcher honors it even with `setting.autoupdate=true` (`bin/claude-guarded:883`) |
| `--allow-user-hooks` | drops `allowManagedHooksOnly` | Re-enables user/project/plugin hooks (risk T-03) |
| `--allow-dbus` | drops the `DBUS_SESSION_BUS_ADDRESS` pin | By default the host session bus is cut (Flatpak HostCommand, keyring, systemd --user: T-38) |
| `--git-writable` | leaves `setting.git_readonly=true` out of `system.conf` | Lets the user config make `.git` writable |
| `--git-hardening-optional` | leaves `setting.git_hardening=true` out | `git clean -f`, `reset --hard` and forced pushes go from deny to ask (T-41) |
| `--network-none` | adds `setting.network=none` | Forces `--unshare-net` in every session |
| `--force` | `claim_file` keeps a `.bak`; `user` moves a non-symlink `claude-guarded` to `.bak` | Replace foreign files |
| `--prefix DIR` | moves the guard dir | Alternative location (see risk R-14 in [RISKS.md](RISKS.md)) |
| `--root DIR` / `--staging` | scratch tree; no root, no chown | Tests |
| `--dry-run` / `--remove` | `user`: show or remove without writing | |

### 1.2 `target_user` (`:172-185`) and `collect_homes` (`:198-231`) — `[PARITY-CHECK]`

- **What:** computes the homes the hooks must protect (`/opt/claude-guard/homes`).
- **How:**
  1. Raw list: first `EXTRA_HOMES` (`--home`); then `$HOME` unless it is `/root` (`:203`); finally the target user's passwd home.
  2. The target user is `SUDO_USER`, or the name of `PKEXEC_UID`, or `DOAS_USER`, or `id -un`.
  3. Each entry is validated: absolute, no `\n`/`\r`, not `/`.
  4. Both its `realpath -m` form and its literal form are added.
  5. Alias `/home/X` if `real` is `/var/home/X` and resolves to the same place (`:219-224`, ostree).
  6. Alias `/run/host$real` if `stat -c %d:%i` matches (`:226-228`, the host as seen from the toolbox).
- **Why:** in a toolbox the session reaches the real home and the toolbox home under several spellings. The hooks' path rules must recognize all of them.
- **Toolbox:** with `sudo --preserve-env=HOME`, both the toolbox home and the real home are recorded with their aliases. With plain `sudo` (`HOME=/root`), `$HOME` is dropped: **the toolbox home is not recorded** (risk R-13).

### 1.3 `check_trusted_tools` (`:234-247`) and `hook-path` — `[CORE]`

- **What:** requires `bash node timeout sed grep tr realpath cat dirname` and at least one JSON parser (`jq`/`python3`/`node`) in `/usr/bin:/bin`.
- **How:** `PATH=/usr/bin:/bin command -v …`. Writes `hook-path` = `/usr/bin:/bin`, and the hooks export that `PATH` (`hooks/claude-guard-bash.sh:53-57`).
- **Why:** T-04. A malicious `~/.local/bin/jq` or `node` early on `PATH` cannot hijack the hooks.

### 1.4 Atomic writes: `put_file` (`:260-267`), `put_text`, `make_dir` (`:277-283`), `claim_file` (`:286-296`) — `[CORE]`

- **What:** writes each root-owned file without ever going through a symlink at the destination.
- **How:** `mktemp` in the destination dir → `cat src >tmp` → `chmod` → `chown 0:0` (except staging) → `mv -fT tmp dst`. `make_dir` refuses a symlink. `claim_file` aborts if the destination exists and is not ours (marker `.installed-by-claude-guard`), unless `--force`, which does `cp -a f f.bak`.
- **Why:** no TOCTOU window and no partial read by a concurrent hook. A foreign managed policy is not overwritten.

### 1.5 `do_install` (`:339-393`)

- **What:** installs in order: dirs → hooks (755/644) → policies → `bin/` → `config.example` → `system.conf` → `hook-path` → `policy-mode` → `homes` → marker → `managed-settings.json` → `CLAUDE.md` → `.claude-guard` → manifests.
- **How:**
  - The `rm -f "$RENDERED"` trap is global (`:346`).
  - Rendering uses `node lib/render-managed-settings.js …` (`render_settings`, `:298-300`).
  - At the end it removes `LEGACY_DIR` (`/etc/claude-code/hooks-guard`) or the previous `RECORDED` if it differs and is ours (`:373-379`).
- **Why:** migration from older installs and `--prefix` moves.
- **`[PARITY-CHECK]`:** this installer **runs repository code as root** (the Node renderer, under `sudo`). `pi-dockerized/install-system.sh` only copies a whitelisted file list and swaps the whole tree atomically with `mv --exchange`.

### 1.6 `system_conf` (`:304-313`) — floors — `[CORE]`

- **What:** writes `setting.git_readonly=true` (unless `--git-writable`), `setting.git_hardening=true` (unless `--git-hardening-optional`) and `setting.network=none` (with `--network-none`).
- **Why:** root-owned floors the user config cannot lower. Read by the launcher (`load_system_floors`) and by the bash hook (`hooks/claude-guard-bash.sh:2406-2410`, `git_hardening`).
- **`[PARITY-CHECK]`:** Pi's `system.conf` also carries `setting.security_policy`; here the mode lives in `policy-mode`.

### 1.7 Manifests: `write_manifests` (`:317-326`) / `manifests_ok` (`:329-337`) — `[CORE]`

- **What:**
  - `manifest.sha256`: the sha256 of every file in the guard dir, except the two manifests.
  - `managed.sha256`: the sha256 of `managed-settings.json`, `CLAUDE.md` and `.claude-guard`.
- **How:** `find … -printf '%P\n' | LC_ALL=C sort`. The name list (`cut -c67-`) must match the files present exactly; then `sha256sum --quiet --strict -c`.
- **Why:** detects a file added, changed or removed (T-15). The launcher repeats it before every session (`verify_manifest`).

### 1.8 `do_check` (`:436-491`) — no root

- **What:**
  - `check_owner` on every file (uid 0, not group/other-writable, not a symlink) and `check_ancestors` up to `/`.
  - `cmp -s` of every file against the repo, and `system.conf` limited to the 3 known lines.
  - Re-render of the managed policy: `--no-autoupdate`, `--allow-user-hooks` and `--allow-dbus` are inferred from the installed JSON, and the comparison is byte for byte.
  - `manifests_ok`.
  - Smoke tests: `git status`/`ls -la`→0, `cat ~/.ssh/id_ed25519`→2, Write in the project→0, Write to `${HOMES[0]}/.bashrc`→2.
- **Why:** verification independent of the launcher.
- **Toolbox:**
  - uid 0 inside the toolbox is the user on the host. "Root-owned" only holds inside the container's user namespace; from the host, `/opt/claude-guard` is editable through podman's storage (documented residual risk, THREAT-MODEL §5).
  - Run *inside* a `claude-guarded` sandbox, `check` sees uid 65534 everywhere (bwrap mapping) and reports false positives.

### 1.9 `do_user` (`:826-943`) and `detect_auto_conf` (`:590-804`) — `[CORE]` + `[AGENT-SPECIFIC]`

- **What:** sets up the user side without root.
  - Link `~/.local/bin/claude-guarded`.
  - `~/.config/claude-guard/` with mode 700: `config` (0600, copied once from `config.example`), `env` (0600, once) and `auto.conf` (0600, always regenerated).
  - Verification: `claude-guarded --check` in `mktemp -d ${TMPDIR:-/tmp}/claude-guarded-verify.*`, then `--version` inside bwrap.
- **How (`detect_auto_conf`):** loads the installed launcher as a library (`is_protected`, `env_name_ok`, `tool_home_ok`, `readonly_claude_entries`) and detects:

  | Detection | Key written | Detail |
  |---|---|---|
  | Toolchain homes: `cargo`, `go`, `bun`, the `pnpm` store, `rustup`, `uv` (`:609-632`) | `mount.tool=` | Must be under `HOME_REAL`, look like its home (`bin`, `pkg`, `registry`…), and pass `tool_home_ok` |
  | Version managers: pyenv, nvm, volta, mise, asdf, sdkman (`:647-660`) | `mount.ro=` | Only if its marker subdirectory exists (`versions`, `installs`…) |
  | pipenv virtualenvs (`:663-667`) | `mount.rw=` | `${WORKON_HOME:-$XDG_DATA_HOME/virtualenvs}` |
  | `PATH` (`:672-715`) | `setting.path=`, `mount.ro=` | Entries under the real home are skipped ("host home, hidden"); `/tmp`, `/run`, etc. are dropped; `/usr/bin:/bin` always appended |
  | rw/PATH clash (`:720-738`) | rw → ro | A writable dir that contains (or sits inside) a PATH dir is demoted |
  | Variables (`:743-751`, `:782-793`) | `env.pass=` | `${VAR}` used in `~/.claude.json` **[AGENT]** + exported `_API_(KEY\|TOKEN)$\|^ANTHROPIC_\|^CLAUDE_CODE_` |

- **Why:** the sandbox shows only what is mounted. This detection makes toolchains and MCP servers work without hand-editing the config.
- **`[PARITY-CHECK]`:**
  - Pi adds `agent.rw=` for *every* unknown directory of its agent dir, and `config.ro/rw=` keys; neither exists here.
  - The verification directory uses the `/tmp` shared with the host; Pi uses `~/.cache/pi-guard/verify.*`.
  - A failed `check` here is exit 1; in Pi it is only a warning.

### 1.10 `do_uninstall` (`:493-524`)

- **What:** removes the guard dir if it is ours, `managed-settings.json` (only if it still names `claude-guard-bash.sh`), `CLAUDE.md` (if identical or its first line matches) and `.claude-guard`. Restores the `.bak` files and runs `rmdir` on `/etc/claude-code` if empty.
- **Note:** it does not touch the user side; `~/.local/bin/claude-guarded` dangles until `install.sh user --remove`.

## 2. Managed policy (`config/managed-settings.json` + `lib/render-managed-settings.js`) — `[AGENT-SPECIFIC]`

| Key | Value | What / why |
|---|---|---|
| `env.LD_PRELOAD`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH` | `""` | Claude Code applies them to its own process and its Bash: neutralizes injected start-up code (T-03) |
| `env.DBUS_SESSION_BUS_ADDRESS` | `unix:path=/dev/null/claude-guard-dbus-disabled` | Dead socket: no Flatpak `HostCommand`, keyring or host systemd (T-38). Dropped by `--allow-dbus` |
| `env.CLAUDE_GUARD_POLICY` | installed mode | Fallback only; the hooks read `./policy-mode` first |
| `env.DISABLE_AUTOUPDATER` | `"1"` only with `--no-autoupdate` | |
| `allowManagedHooksOnly` | `true` (dropped by `--allow-user-hooks`) | No user or project hook runs |
| `permissions.disableBypassPermissionsMode` | `"disable"` | No mode skips the questions |
| `allowManagedPermissionRulesOnly` | only in `strict` | User and project permission rules do not count |
| `permissions.deny` | 69 rules (67 outside strict) | Project and home secrets, persistence (`~/.bashrc`, `~/.config/autostart`, `~/.local/bin`, `.git/hooks`…), the guard (`//etc/claude-code/**`, `//opt/claude-guard/**`), cloud metadata, `sudo`/`su`/`pkexec`/`flatpak-spawn`/`host-spawn`/`distrobox-host-exec`/`systemd-run`/`secret-tool` |
| `hooks.PreToolUse[Bash]` | `/opt/claude-guard/claude-guard-bash.sh`, `timeout: 30`, `onFailure: "block"` | A dead, hung or crashing hook **blocks** (T-11) |
| `hooks.PreToolUse[Read\|Edit\|MultiEdit\|Write\|NotebookEdit\|Glob\|Grep\|LSP\|Artifact\|WebFetch\|mcp__.*]` | `claude-guard-file.sh`, same | T-09: every tool with local paths goes through the hook |
| `permissions.ask` | none | The hooks ask themselves (`permissionDecision: "ask"`) |

What the renderer (`lib/render-managed-settings.js`) does:

- Validates its arguments.
- Rewrites `hook.command` to `${HOOK_DIR}/<basename>`.
- **Dies** if a guard matcher lacks `onFailure: "block"` or if there are not exactly 2 hooks (`:40-54`).
- Drops the `Edit(~/.claude/settings.json)` and `Edit(./.claude/settings.json)` deny rules outside strict (`:64-69`); the hooks then ask instead of refusing.

**Toolbox:** `~` in the deny rules expands with Claude Code's `HOME`, i.e. the
toolbox home. The real home (`/var/home/u/.bashrc`…) is covered only by the
hooks, through `homes`.
