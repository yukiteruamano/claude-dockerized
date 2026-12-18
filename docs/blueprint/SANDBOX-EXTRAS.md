# Blueprint — sandbox extras (SSH, GnuPG, passwd, git, dotenv)

Part of the [Architecture Blueprint](../ARCHITECTURE_BLUEPRINT.md), continued
from [SANDBOX.md](SANDBOX.md). Line numbers refer to `bin/claude-guarded`
unless stated.

## 1. SSH, GnuPG, passwd and ssh_config — `[CORE]` (toolbox workarounds: `[PARITY-CHECK]`)

| Function | Lines | What | How | Why |
|---|---|---|---|---|
| `setup_ssh_agent` | 1274-1292 | Forwards the SSH agent (opt-in) | Canonical `SSH_AUTH_SOCK`; `user_socket` (a socket owned by the uid); `timeout 3 ssh-add -l` must answer (rc 0, or rc 1 with "has no identities") | The socket is forwarded, never the key. A variable pointing at another socket (D-Bus, an `.envrc`) passes nothing |
| `find_known_hosts` | 1298-1304 | `HOME_REAL/.ssh/known_hosts` | only the toolbox's | `~/.ssh/config` is not mounted: it names keys and can run commands |
| `setup_gpg_agent` | 1310-1333 | Forwards the GPG agent | `gpgconf --list-dirs agent-extra-socket`; the name must be `S.gpg-agent.extra`; `gpg-connect-agent … 'GETINFO version'` must answer `OK` | The *extra* socket signs and decrypts but does not export secret keys or set passphrases |
| `add_agent_binds` / `add_known_hosts_binds` | 1359-1371 / 1338-1357 | | `--ro-bind sock /run/user/<uid>/ssh-agent.socket`; `--perms 0700 --dir /run/user/<uid>/gnupg` + `--ro-bind S.gpg-agent.extra …/S.gpg-agent`; `--perms 0700 --dir ~/.gnupg`; `--ro-bind-data 8 ~/.gnupg/pubring.gpg`; `known_hosts` only in the hidden homes (`HOME_REAL`, `SSH_HOME_REAL`) | bwrap creates the mount point in a tmpfs, never on the read-only root |
| `add_passwd_bind` | 1564-1605 | A `passwd` whose home for the user is `$HOME` | Only if `PASSWD_HOME_REAL ≠ HOME_REAL`. `awk` rewrites field 6 (or appends the entry from `getent` if the file lacks it: systemd-userdb, sss) → `mktemp` + `mv` → `--ro-bind STATE_DIR/passwd <readlink -f /etc/passwd>`. Refuses a `HOME` with `:` or `\n` | **Toolbox workaround:** ssh takes `~` from `getpwuid`, not from `$HOME`. Without this it would read `/var/home/u/.ssh`, which is hidden, and not the toolbox's `known_hosts` |
| `ssh_include_files` / `_ssh_includes` | 1626-1657 | Recursive `Include` files of `/etc/ssh/ssh_config` | `Include` regex, quoted tokens; `~` and `%`/`$` are skipped; glob with `nullglob`; depth ≤16 (`READCONF_MAX_DEPTH`), at most 64 files | |
| `add_ssh_config_binds` | 1685-1712 | Copies the root-owned includes (not group/other-writable) to `STATE_DIR/ssh-config/<sha16>-name` and mounts them RO over the originals | **bwrap workaround:** inside, only the user's own uid is mapped and root shows as 65534. OpenSSH refuses an `Include` with a foreign owner ("Bad owner or permissions"), which breaks every ssh, including `git` over SSH (Fedora crypto-policies) | |
| `synth_gitconfig` / `gitconfig_add` / `git_signing` / `signing_unavailable` | 2226-2364 | Synthetic `~/.gitconfig` with `GIT_SAFE_KEYS` (`user.name/email`, `init.defaultBranch`, `core.autocrlf/eol`, `pull.rebase`, `pull.ff`, `push.default`, `push.autoSetupRemote`, `merge.conflictStyle`) + `core.excludesFile` + signing | `git_global` (`git config --global` with `GIT_CONFIG_*`, `GIT_DIR` and `XDG_CONFIG_HOME` unset and the real `HOME`: a project's `.envrc` cannot choose the config read). The ignore file is copied only through `git_ignore_ok` (an absolute regular file of at most 256 KiB, outside the project, not a `protected_source`; `~/.config/git/ignore` always qualifies), else a warning (T-04). openpgp signing: exports the public key (`gpg --export`) as base64 → fd 8. ssh signing: `user.signingkey` as a path → first line of the `.pub`, validated by regex → `key::…` | In a toolbox `~/.gitconfig` is usually the host's, with credential helpers, `url.insteadOf`, includes and `gpg.program`. Nothing that runs programs gets through |

**`[CORE]`:** both launchers test the passwd bind before using it
(`bwrap --ro-bind / / --ro-bind passwd dest true`: `bind_works` here since L3,
L1204 in `pi-guarded` at `215c4eb`), so launching from another sandbox warns
instead of failing (R-16 in [RISKS.md](RISKS.md)).

## 2. Read-only git — `add_git_readonly` (`:1416-1478`), `add_worktree_common` (`:1482-1498`) — `[CORE]`

- **What:** `--ro-bind` of every `.git` (a dir, a gitfile or a symlink pointing inside the project), of its `gitdir:` targets inside the project, and of every `.gitmodules`.
- **How:**
  - `find -maxdepth 4` (`GIT_SCAN_DEPTH`), pruning `node_modules`.
  - The project's own metadata goes first and **outside the cap**.
  - Then up to `GIT_MOUNT_MAX=64` nested entries; the rest stay writable, with a warning.
  - A repository inside a `hide=` is skipped (`hidden_in_project`).
  - `add_worktree_common`: the main repository of a linked worktree (outside the project) goes RO only if the pointers have the exact shape git creates (`…/worktrees/<n>`, and a `gitdir` pointing back) and it is not protected.
- **Why:** T-01. Git hooks, `core.fsmonitor`, `core.pager` and similar would run code on the host the next time the user runs git.
- **Detail:** a cloned repository with 64 `.gitmodules` whose names sort before `.git` cannot push the project's own `.git` past the cap.

## 3. Dotenv — `dotenv_name` (`:1828-1842`), `find_dotenv_files` (`:1848-1872`), `add_file_masks` (`:1877-1890`) — `[CORE]` / `[PARITY-CHECK]`

- **What:**
  - A dotenv file is `.env`, `.env[._-]*` or `name.env`.
  - Not dotenv: templates (`example|sample|template|dist|defaults` as part of the name, `DOTENV_TEMPLATE_RE`, `:1827`), `.envrc` and `.envoy.yaml`.
  - With `DOTENV≠visible`, every dotenv file of the tree (depth ≤64, at most 2048, pruning `.git node_modules vendor target .venv venv .tox __pycache__`) is covered with `mask_bind`. A link named like one stands for the project file it points at (never one outside the project or in `.git`); each file once; a warning past the cap.
- **Why:** the hooks refuse commands that *name* a dotenv file, but a program the session runs (tests, a server) reads it anyway. Masked, it reads as empty. It is the same definition as the file hook's (`dotenv_name`, `claude-guard-file.sh:468`) and the Bash hook's (`is_dotenv`/`is_named_env`, `:2858/:2906`).
- **`[PARITY-CHECK]`:**
  - The scan is Pi's since L3 (`215c4eb`, `find_dotenv_files` L1944-1973): whole tree, links into the project, duplicates dropped, a warning at the cap (R-18).
  - Both now recognize `prod.env`: Pi's `dotenv_name` (L1923-1943) gained the `name.env` spelling with the same template words.
