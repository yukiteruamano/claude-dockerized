# Blueprint — sandbox extras (SSH, GnuPG, passwd, git, dotenv)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md), continued
from [SANDBOX.md](SANDBOX.md). Line numbers refer to `bin/claude-guarded`
unless stated.

## 1. SSH, GnuPG, passwd and ssh_config — `[CORE]` (toolbox workarounds: `[PARITY-CHECK]`)

| Function | Lines | What | How | Why |
|---|---|---|---|---|
| `setup_ssh_agent` | 1063-1081 | Forwards the SSH agent (opt-in) | Canonical `SSH_AUTH_SOCK`; `user_socket` (a socket owned by the uid); `timeout 3 ssh-add -l` must answer (rc 0, or rc 1 with "has no identities") | The socket is forwarded, never the key. A variable pointing at another socket (D-Bus, an `.envrc`) passes nothing |
| `find_known_hosts` | 1087-1093 | `HOME_REAL/.ssh/known_hosts` | only the toolbox's | `~/.ssh/config` is not mounted: it names keys and can run commands |
| `setup_gpg_agent` | 1099-1120 | Forwards the GPG agent | `gpgconf --list-dirs agent-extra-socket`; the name must be `S.gpg-agent.extra`; `gpg-connect-agent … 'GETINFO version'` must answer `OK` | The *extra* socket signs and decrypts but does not export secret keys or set passphrases |
| `add_agent_binds` / `add_known_hosts_binds` | 1146-1158 / 1125-1144 | | `--ro-bind sock /run/user/<uid>/ssh-agent.socket`; `--perms 0700 --dir /run/user/<uid>/gnupg` + `--ro-bind S.gpg-agent.extra …/S.gpg-agent`; `--perms 0700 --dir ~/.gnupg`; `--ro-bind-data 8 ~/.gnupg/pubring.gpg`; `known_hosts` only in the hidden homes (`HOME_REAL`, `SSH_HOME_REAL`) | bwrap creates the mount point in a tmpfs, never on the read-only root |
| `add_passwd_bind` | 1341-1376 | A `passwd` whose home for the user is `$HOME` | Only if `PASSWD_HOME_REAL ≠ HOME_REAL`. `awk` rewrites field 6 (or appends the entry from `getent` if the file lacks it: systemd-userdb, sss) → `mktemp` + `mv` → `--ro-bind STATE_DIR/passwd <readlink -f /etc/passwd>`. Refuses a `HOME` with `:` or `\n` | **Toolbox workaround:** ssh takes `~` from `getpwuid`, not from `$HOME`. Without this it would read `/var/home/u/.ssh`, which is hidden, and not the toolbox's `known_hosts` |
| `ssh_include_files` / `_ssh_includes` | 1397-1428 | Recursive `Include` files of `/etc/ssh/ssh_config` | `Include` regex, quoted tokens; `~` and `%`/`$` are skipped; glob with `nullglob`; depth ≤16 (`READCONF_MAX_DEPTH`), at most 64 files | |
| `add_ssh_config_binds` | 1430-1457 | Copies the root-owned includes (not group/other-writable) to `STATE_DIR/ssh-config/<sha16>-name` and mounts them RO over the originals | **bwrap workaround:** inside, only the user's own uid is mapped and root shows as 65534. OpenSSH refuses an `Include` with a foreign owner ("Bad owner or permissions"), which breaks every ssh, including `git` over SSH (Fedora crypto-policies) | |
| `synth_gitconfig` / `gitconfig_add` / `git_signing` / `signing_unavailable` | 1851-1955 | Synthetic `~/.gitconfig` with `GIT_SAFE_KEYS` (`user.name/email`, `init.defaultBranch`, `core.autocrlf/eol`, `pull.*`, `push.*`, `merge.conflictStyle`) + `core.excludesFile` + signing | `git config --global --get`. openpgp signing: exports the public key (`gpg --export`) as base64 → fd 8. ssh signing: `user.signingkey` as a path → first line of the `.pub`, validated by regex → `key::…` | In a toolbox `~/.gitconfig` is usually the host's, with credential helpers, `url.insteadOf`, includes and `gpg.program`. Nothing that runs programs gets through |

**`[PARITY-CHECK]`:** `pi-guarded` tests the passwd bind before using it
(`bwrap --ro-bind / / --ro-bind passwd dest true`, L1204 at `215c4eb`), so launching it
from another sandbox warns instead of failing. That test does not exist here
(R-16 in [RISKS.md](RISKS.md)).

## 2. Read-only git — `add_git_readonly` (`:1193-1255`), `add_worktree_common` (`:1259-1275`) — `[CORE]`

- **What:** `--ro-bind` of every `.git` (a dir, a gitfile or a symlink pointing inside the project), of its `gitdir:` targets inside the project, and of every `.gitmodules`.
- **How:**
  - `find -maxdepth 4` (`GIT_SCAN_DEPTH`), pruning `node_modules`.
  - The project's own metadata goes first and **outside the cap**.
  - Then up to `GIT_MOUNT_MAX=64` nested entries; the rest stay writable, with a warning.
  - A repository inside a `hide=` is skipped (`hidden_in_project`).
  - `add_worktree_common`: the main repository of a linked worktree (outside the project) goes RO only if the pointers have the exact shape git creates (`…/worktrees/<n>`, and a `gitdir` pointing back) and it is not protected.
- **Why:** T-01. Git hooks, `core.fsmonitor`, `core.pager` and similar would run code on the host the next time the user runs git.
- **Detail:** a cloned repository with 64 `.gitmodules` whose names sort before `.git` cannot push the project's own `.git` past the cap.

## 3. Dotenv — `dotenv_name` (`:1573-1587`), `find_dotenv_files` (`:1588-1599`), `add_file_masks` (`:1604-1617`) — `[CORE]` / `[PARITY-CHECK]`

- **What:**
  - A dotenv file is `.env`, `.env[._-]*` or `name.env`.
  - Not dotenv: templates (`example|sample|template|dist|defaults` as part of the name, `DOTENV_TEMPLATE_RE`, `:1572`), `.envrc` and `.envoy.yaml`.
  - With `DOTENV≠visible`, every dotenv file (depth ≤4, at most 64, pruning `.git node_modules vendor target .venv venv dist build .tox __pycache__`) is covered with `mask_bind`.
- **Why:** the hooks refuse commands that *name* a dotenv file, but a program the session runs (tests, a server) reads it anyway. Masked, it reads as empty. It is the same definition as the file hook's (`dotenv_name`, `claude-guard-file.sh:356`) and the Bash hook's (`is_dotenv`/`is_named_env`, `:2270/:2311`).
- **`[PARITY-CHECK]`:**
  - At 64 files the scan **stops silently** (`break` at `:1593`), and a symlink named like a dotenv file is skipped (`-type f`).
  - Pi (`215c4eb`, `find_dotenv_files` L1944-1973) scans the whole tree: depth 64, up to 2048 files, no pruning of `dist`/`build`, a warning at the cap. A link named like a dotenv file stands for the project file it points at (never one in `.git` or outside the project), and duplicates are dropped (R-18).
  - Both now recognize `prod.env`: Pi's `dotenv_name` (L1923-1943) gained the `name.env` spelling with the same template words.
