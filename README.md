# claude-guard

Security guard for Claude Code (native installer) on a Linux host or inside
a toolbox/distrobox container. It has two layers:

1. **Hooks and managed policy** (always on). Two root-owned `PreToolUse`
   hooks judge every Bash command, every file-tool call and the local paths
   handed to LSP, artifacts, `WebFetch` and MCP tools. A managed policy in
   `/etc/claude-code` wires them in with the highest precedence, pins
   startup variables and allows only managed hooks.
2. **`claude-guarded`** (opt-in). A launcher that starts Claude Code inside
   a bubblewrap sandbox: empty home, hidden host, rebuilt environment,
   read-only `.git`, masked `.env` files.

> **The hooks are a heuristic, not a sandbox.** A plain `claude` session
> runs as your user and can reach whatever your user can; the hooks match
> command text. Use `claude-guarded` for an OS boundary, and read
> [SECURITY.md](SECURITY.md) before relying on either.

## What it does

- **Refuses** reading secrets (`.env`, keys, credential stores, environment
  dumps), destroying the system, destructive git (`clean -f`,
  `reset --hard`, forced pushes), persistence (git hooks, shell startup
  files, cron, systemd units, `~/.local/bin`, Claude's skills and
  `settings.local.json`), escapes from the toolbox, and tampering with the
  guard.
- **Asks** before destructive actions (`rm -rf ~`, `git branch -D`, …),
  changes that reach the next session (`.mcp.json`, `settings.json`),
  `curl … | sh`, `git push` and `git rebase`.
- **Logs** every refusal and question to
  `~/.local/state/claude-guard/audit.jsonl` (`claude-guarded --audit`).
- **Allows** ordinary development: builds, tests, package managers, git
  over SSH, registries and APIs.

Details: [docs/POLICY.md](docs/POLICY.md).

## Policy modes

| Mode | For | Behaviour |
|---|---|---|
| `balanced` (default) | your own work | refuses the above, asks before destructive actions |
| `strict` | repositories you do not trust | also refuses uploads of local data and destructive actions, and asks before every other command and write |
| `none` | debugging | only the built-in backstops |

## Quick start

Requirements: `bash`, `node` (Node.js 22 or later) and `timeout` in
`/usr/bin:/bin`, with `jq` or `python3` as the hooks' JSON parser (`node`
alone also works); `bwrap` for `claude-guarded`; `sudo` (or `doas`) and
`setpriv` for the root step. The full list is in
[docs/INSTALL.md](docs/INSTALL.md#requirements).

```bash
git clone -b solo-guard https://github.com/yukiteruamano/claude-dockerized.git claude-guard
cd claude-guard
./autoinstall.sh      # as yourself: asks, installs (sudo for the root step alone), sets up claude-guarded
```

Restart running Claude Code sessions; `/hooks` lists the two guard hooks.
Log in with a plain `claude` once, then:

```bash
cd ~/GIT/my-project
claude-guarded --check     # preflight, sandbox summary, missing tools
claude-guarded             # Claude Code, sandboxed (takes any claude arguments)
claude-guarded --audit     # what the hooks refused or asked about
```

Update with `git pull && ./autoinstall.sh`; remove with
`./install.sh user --remove` and `./install.sh uninstall` (as yourself).

## Documentation

| Document | Contents |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | requirements, install options, what gets installed, compatibility with Claude Code features, limits |
| [docs/CLAUDE-GUARDED.md](docs/CLAUDE-GUARDED.md) | the sandbox: configuration, secrets, git/SSH/GnuPG, diagnostics, audit log |
| [docs/POLICY.md](docs/POLICY.md) | what the hooks refuse and ask about, policy modes, hook version notes |
| [SECURITY.md](SECURITY.md) | what is enforced, how to report a vulnerability |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | assets, adversaries, threat matrix, residual risk |
| [docs/ARCHITECTURE_BLUEPRINT.md](docs/ARCHITECTURE_BLUEPRINT.md) | how it is built, part by part, and its parity with pi-dockerized |
| [docs/GUARD-RULES.md](docs/GUARD-RULES.md) | rules for changing the hooks |
| [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md) | development workflow, checks, code style |
| [CHANGELOG.md](CHANGELOG.md) | releases (current: v0.1.0) |

## Development

```bash
bash tests/run-all.sh      # every suite (Node.js 22+)
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

See [LICENSE](LICENSE). The vendored policy patterns are MIT-licensed by
their authors ([policies/LICENSE.opencode-policy](policies/LICENSE.opencode-policy)).
