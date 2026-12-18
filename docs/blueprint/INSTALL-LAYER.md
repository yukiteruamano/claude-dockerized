# Blueprint — install layer (`install.sh`, managed policy)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md). Each
entry follows the triad **What** / **How** / **Why**. User-facing install
guide: [docs/INSTALL.md](../INSTALL.md).

## 1. Installer (`install.sh`, `install-system.sh`)

Since L4 (R-27) every action of `install.sh` runs as the user: `install`
stages and self-tests the guard, and the privilege tool (`sudo`, else
`doas`) runs `install-system.sh` alone, which copies the stage (§1.4–1.5).

### 1.1 Globals and arguments — `parse_args` (`install.sh:110-175`)

- **What:** decides the action (`install|check|uninstall|user`) and the flags, and sets `HOOK_DIR`, `DEST` and `RECORDED`.
- **How:**
  - Defaults at `:88-105`: `POLICY=balanced`, `PREFIX=/opt/claude-guard`, `MANAGED_DIR=/etc/claude-code`.
  - `--policy` is lowercased and `off`→`none` (`:116-117`).
  - `PREFIX`/`ROOT` must be absolute, not `/`, and free of spaces, quotes and `\` (`:150-159`).
  - `HOOK_DIR="$ROOT${PREFIX%/}"` and `DEST="$ROOT$MANAGED_DIR"`.
  - `RECORDED` is read from `/etc/claude-code/.claude-guard` only if it is a regular file, not a symlink, starting with `/` (`:166-170`). For actions other than `install` without `--prefix`, `HOOK_DIR=$RECORDED` (`:172-174`).
- **Why:** the guard dir can move (`--prefix`) and `check`/`uninstall`/`user` must find it without the user repeating the flag. Path validation prevents quotes from being injected into the rendered JSON.

| Flag | Variable → effect | Why |
|---|---|---|
| `--policy MODE` | `policy-mode`; `env.CLAUDE_GUARD_POLICY`; in `strict` also `allowManagedPermissionRulesOnly`, and the `settings.json` deny rules stay | Sets the mode floor for hooks and launcher |
| `--home DIR` (repeatable) | added to `homes` | Protect extra homes (e.g. the real home if it is not detected) |
| `--no-autoupdate` | `env.DISABLE_AUTOUPDATER="1"` in the policy | Freeze the Claude Code binary; the launcher honors it even with `setting.autoupdate=true` (`bin/claude-guarded:1080`) |
| `--allow-user-hooks` | drops `allowManagedHooksOnly` | Re-enables user/project/plugin hooks (risk T-03) |
| `--allow-dbus` | drops the `DBUS_SESSION_BUS_ADDRESS` pin | By default the host session bus is cut (Flatpak HostCommand, keyring, systemd --user: T-38) |
| `--git-writable` | leaves `setting.git_readonly=true` out of `system.conf` | Lets the user config make `.git` writable |
| `--git-hardening-optional` | leaves `setting.git_hardening=true` out | `git clean -f`, `reset --hard` and forced pushes go from deny to ask (T-41) |
| `--network-none` | adds `setting.network=none` | Forces `--unshare-net` in every session |
| `--force` | `claim_file` replaces a managed file that is not the guard's and keeps it as `.bak`; `user` moves a non-symlink `claude-guarded` to `.bak` | Replace foreign files |
| `--prefix DIR` | moves the guard dir | Alternative location (see risk R-14 in [RISKS.md](RISKS.md)) |
| `--root DIR` / `--staging` | scratch tree; no root, no chown | Tests |
| `--dry-run` / `--remove` | `user`: show or remove without writing | |
| `--print-auto-conf` | `user`: print `detect_auto_conf` alone | `autoinstall.sh --diff` compares it with `auto.conf` |

### 1.2 `target_user` (`:183-196`) and `collect_homes` (`:209-242`) — `[PARITY-CHECK]`

- **What:** computes the homes the hooks must protect (`/opt/claude-guard/homes`).
- **How:**
  1. Raw list: first `EXTRA_HOMES` (`--home`); then `$HOME` unless it is `/root` (`:214`); finally the target user's passwd home.
  2. The target user is `id -un`: `install` refuses root. Only a run as root (a root `--staging` run) asks the privilege tool who called it: `SUDO_USER`, the name of `PKEXEC_UID`, or `DOAS_USER`.
  3. Each entry is validated: absolute, no `\n`/`\r`, not `/`.
  4. Both its `realpath -m` form and its literal form are added.
  5. Alias `/home/X` if `real` is `/var/home/X` and resolves to the same place (`:230-235`, ostree).
  6. Alias `/run/host$real` if `stat -c %d:%i` matches (`:237-239`, the host as seen from the toolbox).
- **Why:** in a toolbox the session reaches the real home and the toolbox home under several spellings. The hooks' path rules must recognize all of them.
- **Toolbox:** `install` runs as the user from the toolbox, so `$HOME` is the toolbox home: both it and the real (passwd) home are recorded with their aliases. The plain-`sudo` case of R-13 (`HOME=/root`, the toolbox home dropped) is gone with the user-run install; `install` still warns when `$HOME` is empty or `/root` (a root `--staging` run), the launcher refuses a `$HOME` that is neither the passwd home nor recorded (`validate_home`, L3), and its diagnostics warn when the passwd home is not recorded.

### 1.3 `check_trusted_tools` (`:245-258`) and `hook-path` — `[CORE]`

- **What:** requires `bash node timeout sed grep tr realpath cat dirname` and at least one JSON parser (`jq`/`python3`/`node`) in `/usr/bin:/bin`.
- **How:** `PATH=/usr/bin:/bin command -v …`. Writes `hook-path` = `/usr/bin:/bin`, and the hooks export that `PATH` (`hooks/claude-guard-bash.sh:54-57`).
- **Why:** T-04. A malicious `~/.local/bin/jq` or `node` early on `PATH` cannot hijack the hooks.

### 1.4 The stage — `do_install` (`install.sh:379-410`), `build_stage` (`:339`), `selftest_stage` (`:361`), `root_step` (`:277`) — `[CORE]`

- **What:** as the user, builds the guard in `~/.cache/claude-guard/stage.XXXXXX` (`mktemp -d`, 0700) and proves it before root sees it.
- **How:**
  - `require_user` (`:262`) refuses root and a `claude-guarded` session; `--staging` skips both (no root step runs).
  - `build_stage`: `STAGE/guard` holds the hooks (755/644), `policies/`, `bin/`, `config.example`, `system.conf`, `hook-path`, `policy-mode`, `homes` and the marker; `STAGE/managed` the rendered `managed-settings.json` (`render_settings`, Node) and `CLAUDE.md`.
  - `selftest_stage`: `bash -n`/`node --check` of the scripts, every JSON parses, and `smoke_all` (`:455`) runs the four canary calls of `check` on the staged hooks. A failure installs nothing.
  - `root_step install --stage … --prefix …` runs `install-system.sh` through `sudo` (else `doas`); under `--staging` directly. The stage is removed by an `EXIT` trap; a real install ends with `install.sh check`.
- **Why:** R-27. Rendering, Node and every check run with the user's privileges; root only copies.

### 1.5 The root step — `install-system.sh` — `[CORE]`

- **What:** the only code that runs as root (`#!/bin/bash -p`, `set -eu`, `PATH=/usr/bin:/bin`, `umask 022`, preload variables unset, nothing sourced).
- **How:**
  - `check_prefix`, first (not under `--staging`): the guard dir is a canonical path (`realpath -m`) and every existing ancestor is a real directory owned by root and not group/other-writable, so no other user can swap a directory above the guard.
  - `stage_reader` (`:193`): the stage must be a directory with `guard/` and `managed/`, owned by the user who called the privilege tool (`SUDO_UID`, `PKEXEC_UID`, `DOAS_USER`), not by root, not group/other-writable. It is read through `setpriv --reuid --regid --clear-groups --no-new-privs`: a link or a swapped file reaches only what that user can read.
  - `check_stage_list` (`:239`): the stage holds exactly `GUARD_FILES` (path:mode), `GUARD_DIRS` and the two managed files; anything else is refused.
  - `copy_in` (`:220`): each file into a root-owned `mktemp -d` beside the guard dir (`.claude-guard.new.*`), at most 4 MiB (`timeout 30 head -c`), `chmod`, `chown 0:0`, `mv -fT`.
  - `check_copies` (`:269`), on the copies: `hook-path` is `/usr/bin:/bin`, `policy-mode` a known mode, `system.conf` only the floors, `homes` absolute paths, the marker a commit id, `VERSION` one release number, `managed-settings.json` valid JSON (`jq`, `python3 -I` or `node`) that names both hooks of this `HOOK_DIR`, holds `onFailure: block` at least twice (counted over the file, not per matcher: the renderer checks the matchers) and no `disableAllHooks`.
  - The manifests are computed from the copies. `claim_file` asks `managed_ours`: a managed file whose hash is the one a manifest of ours recorded is replaced; one still the guard's but edited since (the policy names our bash hook, the rules start with their heading; or an install older than the managed manifest) is replaced and the edit kept as `.edited`, which uninstall never restores (it wires hooks uninstall removes); anything else, a link included, is kept unless `--force` (`.bak`).
  - `swap_in` (`:295`): `mv --exchange -T new HOOK_DIR` (coreutils ≥ 9.5), else two renames (the hooks fail closed in between); a guard dir that is not ours and not empty is refused. Then the managed files and `.claude-guard` are renamed into `/etc/claude-code`, and `LEGACY_DIR` or the previous `RECORDED` is removed if ours.
- **Why:** Pi's model (`install-system.sh`): root runs no repository code but this closed copier, never a stage file. The one program it runs on stage data is the system's JSON parser, to validate the copied `managed-settings.json`: `jq`, else `python3 -I`, else (neither installed) `node -e 'JSON.parse(…)'` from `/usr/bin:/bin`, with the data on stdin and nothing loaded from the stage.

### 1.5b `--prefix` moves and migration

- **What:** a `--prefix` change or a pre-`/opt` install (`/etc/claude-code/hooks-guard`) is replaced, and the old guard dir removed when it carries the marker.
- **Why:** migration from older installs and `--prefix` moves.

### 1.6 `system_conf` (`:303-312`) — floors — `[CORE]`

- **What:** writes `setting.git_readonly=true` (unless `--git-writable`), `setting.git_hardening=true` (unless `--git-hardening-optional`) and `setting.network=none` (with `--network-none`).
- **Why:** root-owned floors the user config cannot lower. Read by the launcher (`load_system_floors`) and by the bash hook (`hooks/claude-guard-bash.sh:3032-3036`, `git_hardening`).
- **`[PARITY-CHECK]`:** Pi's `system.conf` also carries `setting.security_policy`; here the mode lives in `policy-mode`.

### 1.7 Manifests: written by `install-system.sh` `do_install` / `manifests_ok` (`install.sh:315`) — `[CORE]`

- **What:**
  - `manifest.sha256`: the sha256 of every file in the guard dir, except the two manifests.
  - `managed.sha256`: the sha256 of `managed-settings.json`, `CLAUDE.md` and `.claude-guard`.
- **How:** `find … -printf '%P\n' | LC_ALL=C sort`. The name list (`cut -c67-`) must match the files present exactly; then `sha256sum --quiet --strict -c`.
- **Why:** detects a file added, changed or removed (T-15). The launcher repeats it before every session (`verify_manifest`).

### 1.8 `do_check` (`:468-519`) — no root

- **What:**
  - `check_owner` on every file (uid 0, not group/other-writable, not a symlink) and `check_ancestors` up to `/`.
  - `cmp -s` of every file against the repo, and `system.conf` limited to the 3 known lines.
  - Re-render of the managed policy: `--no-autoupdate`, `--allow-user-hooks` and `--allow-dbus` are inferred from the installed JSON, and the comparison is byte for byte.
  - `manifests_ok`.
  - Smoke tests (`smoke_all`, shared with the stage self-test): `ls -la`→0, `cat ~/.ssh/id_ed25519`→2, Write in the project→0, Write to `${HOMES[0]}/.bashrc`→2. The smoke project is a `mktemp -d` in `$TMPDIR` (R-26, accepted: the hooks refuse a project under `~/.cache`).
- **Why:** verification independent of the launcher.
- **Toolbox:**
  - uid 0 inside the toolbox is the user on the host. "Root-owned" only holds inside the container's user namespace; from the host, `/opt/claude-guard` is editable through podman's storage (documented residual risk, THREAT-MODEL §5).
  - Run *inside* a `claude-guarded` sandbox, `check` sees uid 65534 everywhere (bwrap mapping) and reports false positives.

### 1.9 `do_user` (`:909-1035`) and `detect_auto_conf` (`:616-887`) — `[CORE]` + `[AGENT-SPECIFIC]`

- **What:** sets up the user side without root.
  - Link `~/.local/bin/claude-guarded`.
  - `~/.config/claude-guard/` with mode 700: `config` (0600, copied once from `config.example`), `env` (0600, once) and `auto.conf` (0600, always regenerated).
  - Verification: `claude-guarded --check` in `mktemp -d ${TMPDIR:-/tmp}/claude-guarded-verify.*`, then `--version` inside bwrap.
- **How (`detect_auto_conf`):** sources the installed launcher as a library (it keeps `install.sh`'s `PATH`, since the trusted `PATH` applies only to a launcher that is run); `install.sh`'s wrappers `is_protected`, `env_name_ok`, `tool_home_ok`, `config_ro_ok` and `readonly_claude_entries` call its functions (`protected_source`, `env_key_forbidden`, `CONFIG_NEVER`…). It detects:

  | Detection | Key written | Detail |
  |---|---|---|
  | Toolchain homes: `cargo`, `go`, `bun`, the `pnpm` store, `rustup`, `uv` | `mount.tool=` | Must be under `HOME_REAL`, look like its home (`bin`, `pkg`, `registry`…), and pass `tool_home_ok`. Without `GOPATH` exported, Go is asked (`ask_tool`: `go env GOPATH`, run from the home under `timeout`), and `auto.conf` says to put that `GOPATH` in the env file (`~/.config/go` is hidden) |
  | Packages a PATH program loads (L5) | `mount.ro=` | `pnpm root -g` and `$PNPM_HOME/global` (shims are scripts, not links), `python3 -I -m site --user-site` |
  | A PATH directory inside `~/.config/NAME` (composer's `vendor/bin`) | `config.ro=NAME` | When `config_ro_ok` (not a link, not `CONFIG_NEVER`); kept on `setting.path` |
  | Version managers: pyenv, nvm, volta, mise, asdf, sdkman (`:680-693`) | `mount.ro=` | Only if its marker subdirectory exists (`versions`, `installs`…) |
  | pipenv virtualenvs (`:720-724`) | `mount.rw=` | `${WORKON_HOME:-$XDG_DATA_HOME/virtualenvs}` |
  | `PATH` (`:729-785`) | `setting.path=`, `mount.ro=` | Entries under the real home are skipped ("host home, hidden"); `/tmp`, `/run`, etc. are dropped; `/usr/bin:/bin` always appended |
  | rw/PATH clash (`:790-808`) | rw → ro | A writable dir that contains (or sits inside) a PATH dir is demoted |
  | Variables (`:813-821`, `:865-876`) | `env.pass=` | `${VAR}` used in `~/.claude.json` **[AGENT]** + exported `_API_(KEY\|TOKEN)$\|^ANTHROPIC_\|^CLAUDE_CODE_` |

- **Why:** the sandbox shows only what is mounted. This detection makes toolchains and MCP servers work without hand-editing the config.
- **`[PARITY-CHECK]`:**
  - Pi writes `agent.rw=` for *every* unknown entry of its agent dir; here they are only listed as comments in `auto.conf` and stay read-only until the user names one ([DIVERT D-16](../../DIVERT.md)). `config.ro`/`config.rw` exist in both since L5 (`install.sh user` writes `config.ro=composer`).
  - The verification directory uses the `/tmp` shared with the host (private through `mktemp -d`); Pi uses `~/.cache/pi-guard/verify.*`. Kept on purpose: the launcher and the file hook refuse a project under `~/.cache` (R-26 accepted, [DIVERT D-13](../../DIVERT.md)).
  - A failed `check` here is exit 1; in Pi it is only a warning.

### 1.10 `do_uninstall` (`install.sh:522`, `install-system.sh:399`)

- **What:** `install.sh uninstall` (as the user) calls the root step, which removes the guard dir if it is ours, `managed-settings.json` (only if it still names `claude-guard-bash.sh`), `CLAUDE.md` (if its hash is the one `managed.sha256` recorded, or its first line is the rules' heading) and `.claude-guard`. A `.bak` is restored only where the file it backs up is gone; beside a file uninstall kept, it stays, with a warning. `.edited` copies stay. Runs `rmdir` on `/etc/claude-code` if empty.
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
| `permissions.deny` | 76 rules (74 outside strict; one more, `Edit(/<prefix>/**)`, on an install with another `--prefix`) | Only what is always a secret, since a deny rule has no exceptions (`.env`, `.env.local`, `.env.*.local`, `.env.production`, `credentials`, `credentials.json`; the hooks judge every other dotenv file and template), home secrets, persistence (`~/.bashrc`, `~/.config/autostart`, `~/.local/bin`, `.git/hooks`…), the guard (`//etc/claude-code/**`, `//opt/claude-guard/**`), cloud metadata, `sudo`/`su`/`pkexec`/`flatpak-spawn`/`host-spawn`/`distrobox-host-exec`/`systemd-run`/`secret-tool` |
| `hooks.PreToolUse[Bash]` | `/opt/claude-guard/claude-guard-bash.sh`, `timeout: 30`, `onFailure: "block"` | A dead, hung or crashing hook **blocks** (T-11) |
| `hooks.PreToolUse[Read\|Edit\|MultiEdit\|Write\|NotebookEdit\|Glob\|Grep\|LSP\|Artifact\|WebFetch\|mcp__.*]` | `claude-guard-file.sh`, same | T-09: every tool with local paths goes through the hook |
| `permissions.ask` | none | The hooks ask themselves (`permissionDecision: "ask"`) |

What the renderer (`lib/render-managed-settings.js`) does:

- Validates its arguments.
- Rewrites `hook.command` to `${HOOK_DIR}/<basename>`.
- **Dies** if a guard matcher lacks `onFailure: "block"` or if there are not exactly 2 hooks (`:40-54`).
- Adds `Edit(/<HOOK_DIR>/**)` when `--prefix` put the guard elsewhere than the template's `/opt/claude-guard` (R-14).
- Sets `env.CLAUDE_GUARD_POLICY`, `DISABLE_AUTOUPDATER` (with `--no-autoupdate`) and `allowManagedPermissionRulesOnly` (strict).
- Drops the `Edit(~/.claude/settings.json)` and `Edit(./.claude/settings.json)` deny rules outside strict; the hooks then ask instead of refusing.
- Drops `allowManagedHooksOnly` with `--allow-user-hooks`, and the D-Bus pin with `--allow-dbus`; **dies** if the template lacks that pin.

**Toolbox:** `~` in the deny rules expands with Claude Code's `HOME`, i.e. the
toolbox home. The real home (`/var/home/u/.bashrc`…) is covered only by the
hooks, through `homes`.
