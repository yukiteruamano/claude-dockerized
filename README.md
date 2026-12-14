# claude-guard

Security guard for a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container. It installs, root-owned
in Claude Code's managed scope:

- two native `PreToolUse` hooks that inspect every Bash command and every
  file-tool call, backed by a vendored policy evaluator (about 180 patterns)
  and built-in backstops;
- a managed policy (highest precedence) with deny/ask rules, pinned startup
  variables and only managed hooks allowed;
- session rules (`CLAUDE.md`) that tell the model what is off limits.

> **The hooks are a heuristic, not a sandbox.** A plain `claude` session runs
> as your user and can reach whatever your user can; the hooks match command
> text. `claude-guarded` adds a bubblewrap sandbox around the session (see
> [Sandboxed sessions](#sandboxed-sessions-claude-guarded)). Read
> [Limits](#limits) and [SECURITY.md](SECURITY.md) before relying on it.

## What it blocks

- Secrets: `.env*`, private keys, `auth.json`, credential stores (git, npm,
  pypi, docker, gh, kube, gcloud, aws, netrc), shell history, Claude's own
  credentials, GnuPG private keys, the desktop keyring, `pass`, browser
  profiles, environment dumps, `/proc/*/environ`, cloud metadata endpoints.
- Destruction: `rm -rf` of `/`, the home or the project, `mkfs`, `dd` to
  devices, `shutdown`, recursive `chmod`/`chown` of system paths.
- Destructive git (git hardening): `git clean -f` (deletes untracked and
  ignored files, `.env` included), `git reset --hard` and forced, mirroring,
  pruning or deleting pushes, in any spelling (`git -C`, wrappers, `sh -c`,
  `find -exec`, `$(…)`); `--dry-run`/`-n` and commands that only mention
  them (commit messages, heredocs, `echo`, `grep`) stay allowed.
- Persistence and escape: git hooks/config and executable git keys, shell
  startup files, autostart entries, systemd user units, cron/`at`,
  `authorized_keys`, `~/.local/bin`, the Claude Code binaries,
  `/etc/claude-code`, `/opt/claude-guard`, the toolbox's container storage, `flatpak-spawn
  --host`, `pkexec`, `su`, the root privilege tool.
- Exfiltration patterns from the vendored rules (uploads, reverse shells,
  DNS exfiltration, encoded payloads) and Docker escapes.
- File tools writing outside the project, `/tmp/claude`, the session
  scratchpad, plan files and auto memory.

Remote flows (git over SSH, registries, remote MCP, APIs) stay allowed;
a plain `git push` asks for confirmation. Git hardening is pinned by
`setting.git_hardening=true` in `/opt/claude-guard/system.conf`; an install
made with `--git-hardening-optional` lets a `claude-guarded` session with
`setting.git_hardening=false` turn those refusals into confirmations.

## Requirements

On the system path (`/usr/bin:/bin`, never nvm or `~/.local/bin`): `bash`,
`node`, `timeout` (coreutils) and a JSON parser (`jq` or `python3`; `node`
also works). Root to install (inside a toolbox, its own privilege tool).

```bash
sudo dnf install -y nodejs jq        # Fedora / toolbox, if missing
```

## Install

```bash
git clone -b solo-guard https://github.com/yukiteruamano/claude-dockerized.git claude-guard
cd claude-guard
sudo --preserve-env=HOME ./install.sh install
./install.sh check                   # no root needed
```

`--preserve-env=HOME` keeps the toolbox home, so both it and the real home
(`/var/home/<user>`) land in `homes`; or pass homes with `--home DIR`.
Restart running Claude Code sessions afterwards; `/hooks` shows the two guard
hooks.

| Option | Effect |
|--------|--------|
| `--policy strict\|balanced\|none` | `balanced` (default) drops vendored rules that fire on ordinary development; `strict` keeps them all and only managed permission rules apply; `none` keeps only the built-in backstops |
| `--home DIR` | another home the file hook protects (repeatable) |
| `--no-autoupdate` | set `DISABLE_AUTOUPDATER=1` (default: native updates stay on) |
| `--allow-user-hooks` | let user, project and plugin hooks run (see [Compatibility](#compatibility-with-claude-code-features)) |
| `--allow-dbus` | let Bash commands reach the D-Bus session bus (default: cut, see below) |
| `--git-writable` | `claude-guarded`: let the user config make `.git` writable (default: read-only in every sandboxed session) |
| `--network-none` | `claude-guarded`: no network in any sandboxed session |
| `--git-hardening-optional` | drop the git hardening floor: `claude-guarded` with `setting.git_hardening=false` then asks before `git clean -f`, `reset --hard` and forced pushes instead of refusing them (default: refused in every session) |
| `--force` | replace a `managed-settings.json`/`CLAUDE.md` not written by this script (kept as `.bak`) |
| `--prefix DIR` | guard directory (default `/opt/claude-guard`) |
| `--root DIR --staging` | install into a scratch tree (`DIR/opt/…`, `DIR/etc/…`) to inspect the result, without root (Claude Code never reads it) |

### What gets installed

| Path | Content |
|------|---------|
| `/opt/claude-guard/` | `claude-guard-bash.sh`, `claude-guard-file.sh`, `guard-eval.js`, `policies/` (byte-identical to the repo) |
| `/opt/claude-guard/hook-path` | `/usr/bin:/bin`: the only PATH the hooks use |
| `/opt/claude-guard/policy-mode` | the policy mode |
| `/opt/claude-guard/homes` | the homes the file hook protects |
| `/opt/claude-guard/bin/claude-guarded` | the sandbox launcher (see [Sandboxed sessions](#sandboxed-sessions-claude-guarded)) |
| `/opt/claude-guard/system.conf`, `config.example` | the launcher's install-wide floors and the user config template |
| `/opt/claude-guard/manifest.sha256`, `managed.sha256` | hashes of the install, checked by the launcher before every start |
| `/etc/claude-code/managed-settings.json` | Managed policy rendered from `config/managed-settings.json` by `lib/render-managed-settings.js`; wires the hooks in `/opt/claude-guard` |
| `/etc/claude-code/CLAUDE.md` | Session rules (`config/session-rules.md`) |
| `/etc/claude-code/.claude-guard` | where the guard is installed (`check` and `uninstall` read it) |

Everything is root-owned (`0755`/`0644`) so the session cannot rewrite its
own guard. The managed policy and the rules have to live in
`/etc/claude-code`: it is the only place Claude Code reads them from on
Linux. `--prefix DIR` moves the guard directory elsewhere (the previous one
is removed); an install from before `/opt` (`/etc/claude-code/hooks-guard`)
is upgraded in place by `install`.

## Update and remove

```bash
git pull && sudo --preserve-env=HOME ./install.sh install
./install.sh check        # exit 1 and a list when anything differs from the repo
sudo ./install.sh uninstall   # removes it and restores --force backups
```

## Sandboxed sessions (`claude-guarded`)

The hooks match command text. `claude-guarded` adds an OS boundary: it starts
Claude Code inside a [bubblewrap](https://github.com/containers/bubblewrap)
sandbox (`bwrap`, unprivileged, present in every Fedora toolbox) after
checking the guard. Installed root-owned with the guard
(`/opt/claude-guard/bin/claude-guarded`); the user side is one command, run
as yourself from the shell you start Claude Code from:

```bash
./install.sh user --dry-run       # what would be detected; writes nothing
./install.sh user                 # link, config, env file, auto.conf; then verifies
cd ~/GIT/my-project
claude-guarded --check            # preflight + what the sandbox will look like
claude-guarded                    # Claude Code, sandboxed (any claude arguments)
```

| Protection | How |
|---|---|
| Guard integrity | before every start: every file of `/opt/claude-guard` and `/etc/claude-code` root-owned and not writable, every directory above them too, SHA-256 manifests written by `install.sh`, hook self-test (exit 5 on any failure) |
| Clean environment | rebuilt from nothing: terminal/locale variables, the `env.pass` names and the env file only |
| Private filesystem | tmpfs over the host home, the toolbox home, all of `/run`, `/tmp` (a private one), `/var/mnt`, the host's journal and core dumps; writable: the project, `/tmp`, `~/.npm` and Claude Code's runtime state |
| Claude Code state | `~/.claude` is a tmpfs with each entry bound on top: `settings.json`, `CLAUDE.md`, `skills/`, `agents/`, `commands/`, `hooks/`, `plugins/`, `rules/`, `output-styles/` read-only; `projects/`, `plans/`, `todos/`, sessions, history and the login writable; `~/.claude.json` writable (changes to MCP servers and allowed tools are reported after the session) |
| Git metadata | `.git`/`.gitmodules` (nested too, worktrees) read-only; post-session check of hooks and risky config |
| No privileges | `no_new_privs`, all capabilities dropped, own PID/IPC/UTS namespaces |
| Policy | the hooks run in the session's mode: `setting.security_policy`/`--policy` may be stricter than the installed mode, never weaker |

### Configuration and secrets

`install.sh user` writes `~/.config/claude-guard/` (0700):

- `config` (from [share/config.example](share/config.example); yours, never
  rewritten): `key=value` lines. Settings: `setting.security_policy`,
  `setting.git_readonly`, `setting.git_hardening`, `setting.network` (`host|none`), `setting.ssh_agent`,
  `setting.gpg_agent`, `setting.autoupdate`, `setting.env_file`, `setting.path`,
  `setting.autodetect`; repeatable: `env.pass`, `mount.ro`, `mount.rw`,
  `agent.rw`, `agent.tmp`, `hide`.
- `env` (0600): the session's secrets, one `KEY=VALUE` per line (`export
  KEY=VALUE` and one pair of surrounding quotes accepted, nothing expanded).
  They are exported only into the sandbox, never on a command line.
- `auto.conf` (rewritten by every `install.sh user`): the PATH directories
  under the home (mounted read-only) and the tool roots their links point
  into, the variables `~/.claude.json` references (`${VAR}`,
  `${VAR:-default}`) and the exported `*_API_KEY`/`*_API_TOKEN`,
  `ANTHROPIC_*`, `CLAUDE_CODE_*` ones, passed **by name**: values are read
  from the shell that starts `claude-guarded`, never stored.

```ini
# ~/.config/claude-guard/config
env.pass=GITHUB_TOKEN          # from the starting shell, by name
setting.security_policy=strict # stricter than the installed mode
mount.ro=~/.cargo/bin
mount.rw=~/.cache/uv

# ~/.config/claude-guard/env (chmod 600)
ANTHROPIC_API_KEY=sk-ant-...
```

Names that steer the runtime, the shell, git or the sandbox (`LD_*`,
`NODE_OPTIONS`, `PATH`, `HOME`, `GIT_CONFIG*`, `GIT_SSH_COMMAND`,
`CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_SHELL_PREFIX`, `CLAUDE_ENV_FILE`,
`DISABLE_AUTOUPDATER`, …) are refused in both. Install-wide floors live in
`/opt/claude-guard/system.conf`: Git read-only unless installed with
`--git-writable` (then `setting.git_readonly=false` makes `.git` writable,
for `git commit`), and `--network-none`.

### Git identity, SSH and GnuPG

`~/.gitconfig` is not mounted: the session gets a synthesized one with
`user.name`, `user.email` and a few harmless keys, never credential helpers,
url rewrites or includes. `setting.ssh_agent=true` forwards the socket
`SSH_AUTH_SOCK` names (plus `~/.ssh/known_hosts`, read-only);
`setting.gpg_agent=true` forwards the GnuPG agent's restricted *extra* socket
and the public part of the signing key. Only sockets, never key files; while
your keys are loaded, the session can sign and authenticate with them.

### Use

```bash
claude-guarded [CLAUDE ARGS]      # Claude Code in the current directory (the project)
claude-guarded --policy strict    # one run in a stricter mode
claude-guarded --shell            # bash in the same sandbox, to see what Claude Code sees
claude-guarded --dry-run          # print the bwrap command
```

`claude update`, `claude install` and `claude plugin` change Claude Code
itself: run them with a plain `claude` outside the sandbox (the launcher
refuses them; the binaries are read-only inside). The updater is off in the
sandbox; `setting.autoupdate=true` keeps its check on so Claude Code tells
you when a new version is out (an install with `--no-autoupdate` keeps it
off). Log in
with a plain `claude` once before the first sandboxed session. The project
may not be the home, an ancestor of it, a home dot directory, a PATH
directory or the guard's install.

Limits: the network is the toolbox's (host services on localhost and
abstract sockets stay reachable; `setting.network=none` closes it, without
API access); no Wayland/X11/D-Bus (clipboard image paste and opening a
browser do not work, terminal paste does); `~/.claude.json` must stay
writable, so MCP servers added in the session persist (reported at exit);
a new `.gitmodules` or nested `.git` cannot be bound read-only beforehand
(reported at exit). Remove the user side with `./install.sh user --remove`.

## Compatibility with Claude Code features

Checked against Claude Code 2.1.346 in a toolbox:

| Feature | With the guard |
|---------|----------------|
| Editing project files, diffs (`git diff`, `gh pr diff`), checkpoints and `/rewind` | works |
| Session scratchpad (`/tmp/claude-<uid>/…`): artifact HTML, screenshots, task outputs | works |
| Plan mode (`~/.claude/plans/*.md`) and auto memory (`~/.claude/projects/<project>/memory/*.md`) | works |
| MCP tools (artifacts, connectors) and `WebFetch` | work (not routed through the hooks) |
| `git commit` with a heredoc message, `gh pr create` | works; a plain `git push` asks for confirmation |
| `git clean -f`, `git reset --hard`, `git push --force` (and `--force-with-lease`, `--mirror`, `--delete`, `--prune`, `+ref`, `:ref`) | refused (git hardening): run them yourself; `--dry-run`/`-n` works |
| Writing user-scope settings, skills, agents, commands or `~/.claude/CLAUDE.md` from a session | refused on purpose (they change later sessions): edit them yourself, or use the project scope (`<project>/.claude/…`) with the file tools |
| Plugin, user and project hooks (output styles, `hookify`, …) | off by default (`allowManagedHooksOnly`); `--allow-user-hooks` turns them on, and then a hook written into a project's `.claude/settings.json` runs unchecked in the next session |
| A Bash command whose text mentions a secret name, `.env` or the root privilege tool (also in a heredoc or commit message) | refused: write such files with the Write tool, whose content is not inspected |
| D-Bus from Bash (`notify-send`, `gdbus`, `xdg-open` through the portal, keyring-backed `gh`/git credential helpers) | off by default: in a toolbox the session bus is the host's, and Flatpak's `HostCommand` on it runs any command on the host. `--allow-dbus` turns it back on (the hook still refuses the Flatpak, systemd and secret-service interfaces by name) |
| Grep/Glob over a home | the project and deeper directories (another checkout, `~/GIT/<repo>`) work; the home itself, its direct children (`~/GIT`, `~/Documents`), its dot dirs, `/run/host` and `/run/user` are refused (a recursive search reads every `.env` below them) |
| Plan files and auto memory | only in the session's own `$HOME` (the toolbox home) and only for the current project: the real home's `~/.claude` is loaded by unguarded host sessions |

The bash hook adds about 0.2 s per Bash call; the file hook about 15 ms.

## Limits

- No OS boundary: an interpreter (`python -c`, `node -e`) writing a startup
  file or reading a secret through a computed path can get past text
  patterns.
- Toolbox images grant passwordless privilege escalation. The guard denies
  the word in any command, but a script that builds it at runtime is not text
  the guard sees. Require a password for it (from the host:
  `podman exec -u root <toolbox> …` to edit `/etc/sudoers.d/`).
- Start sessions with `claude-guarded` for an OS-level limit on what the
  whole session sees and writes, or enable Claude Code's native sandbox
  (`sandbox.enabled` in `~/.claude/settings.json`; needs `bubblewrap` and
  `socat`) to limit where Bash writes and what it connects to.
- `mcp__*` tools and `WebFetch` are not routed through the hooks.
- GnuPG: the guard refuses any Bash command that names `~/.gnupg`, secret
  exports and agent control (`gpg-connect-agent` beyond
  `updatestartuptty`/`getinfo`), but signing and decrypting through the agent
  stay allowed. In a toolbox the agent socket in `/run/user/<uid>/gnupg` is
  shared with the host, so the toolbox may be using the host's agent and
  keys: set `GNUPGHOME` to the toolbox's GnuPG home spelled through `/home`
  (e.g. `/home/<user>/toolboxes/<name>/.gnupg`) to give it its own socket.
- A plain `claude` inherits your shell environment: start it without
  unrelated tokens in it, or use `claude-guarded`, which passes only the env
  file and the `env.pass` names.

## Development

```bash
bash tests/run-all.sh                 # every suite (Node.js 22+)
CLAUDE_GUARD_TEST_SANDBOX=1 bash tests/claude-guarded.test.sh   # + checks inside a real sandbox
uvx --from shellcheck-py shellcheck -x -S warning install.sh bin/claude-guarded lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/GUARD-RULES.md](docs/GUARD-RULES.md)
and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## License

See [LICENSE](LICENSE). The vendored policy patterns are MIT-licensed by
their authors ([policies/LICENSE.opencode-policy](policies/LICENSE.opencode-policy)).
