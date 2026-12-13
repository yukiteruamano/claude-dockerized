# Standalone guard (host or toolbox install)

`guard/install-guard.sh` applies the claude-dockerized guard to a Claude Code
that was installed by hand (native installer) on a host or inside a
toolbox/distrobox container. No image is built and no wrapper runs: Claude
Code reads the guard from its managed scope.

> **The container is the stronger option.** Without it the guard is the only
> control and it is a heuristic (threat T-38 in
> [`docs/security/THREAT-MODEL.md`](../docs/security/THREAT-MODEL.md)). Read
> [Limits](#limits) before relying on it.

## What gets installed

All of it is root-owned (`0755`/`0644`), so a session (running as your user)
cannot rewrite its own guard:

| Path | Content |
|------|---------|
| `/etc/claude-code/managed-settings.json` | Managed policy rendered from `config/managed-settings.json` (the container's template): guard hooks, deny/ask rules, `allowManagedHooksOnly`, `disableBypassPermissionsMode`, startup variables pinned empty, and host deny rules (keyring, browsers, credential stores, `flatpak-spawn`, …) |
| `/etc/claude-code/CLAUDE.md` | Session rules (`guard/session-rules.md`) |
| `/etc/claude-code/hooks-guard/` | `claude-guard-bash.sh`, `claude-guard-file.sh`, `guard-eval.js`, `policies/` (byte-identical to `hooks/` and `policies/`) |
| `/etc/claude-code/hooks-guard/hook-path` | `/usr/bin:/bin`: the only PATH the hooks use (never `~/.local/bin` or nvm) |
| `/etc/claude-code/hooks-guard/policy-mode` | `strict`, `balanced` or `none` |
| `/etc/claude-code/hooks-guard/homes` | The homes the file hook protects: in a toolbox `$HOME` is the toolbox home while the real one (`/var/home/<user>`) stays mounted |

Differences from the container policy: native auto-updates stay on (use
`--no-autoupdate` to keep them off), `sandbox` is not forced off (enabling it
is your choice, see below), and `cleanupPeriodDays` is left to you.

## Install in a toolbox

Requirements on the system path (`/usr/bin`): `node`, `timeout` and a JSON
parser (`jq` or `python3`). A Node.js from nvm or `~/.local/bin` does not
count, because the hooks never trust the user's PATH.

```bash
toolbox enter fedora-devel
sudo dnf install -y nodejs jq            # if missing
cd ~/GIT/claude-dockerized               # this repository
sudo --preserve-env=HOME guard/install-guard.sh install
guard/install-guard.sh check             # no root needed
```

`--preserve-env=HOME` keeps the toolbox home so both homes land in `homes`
(or pass them with `--home DIR`, repeatable). Restart running Claude Code
sessions afterwards; `/hooks` inside Claude Code shows the two guard hooks.

Options: `--policy strict|balanced|none` (default `balanced`),
`--no-autoupdate`, `--force` (replace a `managed-settings.json`/`CLAUDE.md`
not written by this script, keeping a `.bak`), `--dest DIR` with `--staging`
(install into a scratch directory to inspect the result; Claude Code never
reads it).

## Update and remove

After pulling a new version of this repository, run `install` again:
`check` reports any file that differs from the repo copy (also local edits)
and exits 1. `uninstall` removes what the script installed and restores the
`.bak` copies made by `--force`.

## Compatibility with Claude Code features

Checked against Claude Code 2.1.346 in a toolbox:

| Feature | With the guard |
|---------|----------------|
| Editing project files, diffs (`git diff`, `gh pr diff`), checkpoints and `/rewind` (Claude Code's own `file-history`, not a tool call) | works |
| Session scratchpad (`/tmp/claude-<uid>/…`): artifact HTML written before `publish_files`, screenshots, task outputs | works |
| Plan mode (`~/.claude/plans/*.md`) and auto memory (`~/.claude/projects/<project>/memory/*.md`) | works |
| MCP tools (artifacts, connectors) and `WebFetch` | work (not routed through the hooks) |
| `git commit` with a heredoc message, `gh pr create` | works; `git push` asks for confirmation |
| Writing user-scope settings, skills, agents, commands or `~/.claude/CLAUDE.md` from a session (`update-config`, `skill-creator`, `/agents` from Claude) | refused on purpose (they change later sessions): edit them yourself, or use the project scope (`<project>/.claude/…`) with the file tools |
| Plugin, user and project hooks (output styles, `hookify`, `security-guidance`, …) | off with the default `allowManagedHooksOnly`; `--allow-user-hooks` turns them back on (a hook written into a project's `.claude/settings.json` then runs unchecked in the next session) |
| A Bash command whose text mentions a secret name, `.env` or the root privilege tool (also inside a heredoc or commit message) | refused: write such files with the Write tool, whose content is not inspected |

The bash hook adds about 0.2 s per Bash call (the policy engine runs in
Node.js); the file hook about 15 ms.

## Limits

- No container boundary: the session can reach whatever your user can. The
  guard matches command text, so an interpreter (`python -c`, `node -e`)
  writing a startup file or reading a secret through a computed path can get
  past it.
- Toolbox images grant passwordless `sudo`. The guard denies the word in any
  command, but a script that builds it at runtime is not text the guard sees.
  Consider requiring a password for it in the toolbox (from the host:
  `podman exec -u root <toolbox> …` to edit `/etc/sudoers.d/`).
- Enable Claude Code's native sandbox (`sandbox.enabled` in your
  `~/.claude/settings.json`; it needs `bubblewrap` and `socat`) for an
  OS-level limit on where Bash writes and what it connects to.
- `mcp__*` tools and `WebFetch` are not routed through the hooks.
- Your shell environment is inherited: start Claude Code without unrelated
  tokens in it.
- The session integrity report of the wrapper (`lib/integrity-lib.sh`) is not
  part of the standalone install.
