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

> **The guard is a heuristic, not a sandbox.** The session runs as your user
> and can reach whatever your user can; the guard matches command text. Read
> [Limits](#limits) and [SECURITY.md](SECURITY.md) before relying on it.

## What it blocks

- Secrets: `.env*`, private keys, `auth.json`, credential stores (git, npm,
  pypi, docker, gh, kube, gcloud, aws, netrc), shell history, Claude's own
  credentials, GnuPG private keys, the desktop keyring, `pass`, browser
  profiles, environment dumps, `/proc/*/environ`, cloud metadata endpoints.
- Destruction: `rm -rf` of `/`, the home or the project, `mkfs`, `dd` to
  devices, `shutdown`, recursive `chmod`/`chown` of system paths.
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
`git push` asks for confirmation.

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

## Compatibility with Claude Code features

Checked against Claude Code 2.1.346 in a toolbox:

| Feature | With the guard |
|---------|----------------|
| Editing project files, diffs (`git diff`, `gh pr diff`), checkpoints and `/rewind` | works |
| Session scratchpad (`/tmp/claude-<uid>/…`): artifact HTML, screenshots, task outputs | works |
| Plan mode (`~/.claude/plans/*.md`) and auto memory (`~/.claude/projects/<project>/memory/*.md`) | works |
| MCP tools (artifacts, connectors) and `WebFetch` | work (not routed through the hooks) |
| `git commit` with a heredoc message, `gh pr create` | works; `git push` asks for confirmation |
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
- Enable Claude Code's native sandbox (`sandbox.enabled` in
  `~/.claude/settings.json`; needs `bubblewrap` and `socat`) for an OS-level
  limit on where Bash writes and what it connects to.
- `mcp__*` tools and `WebFetch` are not routed through the hooks.
- GnuPG: the guard refuses any Bash command that names `~/.gnupg`, secret
  exports and agent control (`gpg-connect-agent` beyond
  `updatestartuptty`/`getinfo`), but signing and decrypting through the agent
  stay allowed. In a toolbox the agent socket in `/run/user/<uid>/gnupg` is
  shared with the host, so the toolbox may be using the host's agent and
  keys: set `GNUPGHOME` to the toolbox's GnuPG home spelled through `/home`
  (e.g. `/home/<user>/toolboxes/<name>/.gnupg`) to give it its own socket.
- Your shell environment is inherited: start Claude Code without unrelated
  tokens in it.

## Development

```bash
bash tests/run-all.sh                 # every suite (Node.js 22+)
uvx --from shellcheck-py shellcheck -x -S warning install.sh lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/GUARD-RULES.md](docs/GUARD-RULES.md)
and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## License

See [LICENSE](LICENSE). The vendored policy patterns are MIT-licensed by
their authors ([policies/LICENSE.opencode-policy](policies/LICENSE.opencode-policy)).
