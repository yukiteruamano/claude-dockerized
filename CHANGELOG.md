# Changelog

All notable changes of claude-guard (the `solo-guard` branch). Versions
follow [Semantic Versioning](https://semver.org/); the hooks carry their own
counters (`CLAUDE_GUARD_VERSION`), named in every refusal (`[bash-v25:L…]`).

## v0.1.0 — first release

The guard for a Claude Code installed with the native installer, on a Linux
host or in a toolbox: root-owned `PreToolUse` hooks, a managed policy in
`/etc/claude-code` and the bubblewrap launcher `claude-guarded`.
Components: **bash hook v25**, **file hook v20**, **policies 3**.

The road to it is [docs/ROADMAP-v0.1.0.md](docs/ROADMAP-v0.1.0.md); what
differs from pi-dockerized on purpose is in [DIVERT.md](DIVERT.md).

### Hooks and managed policy

- Two hooks judge every tool call: the Bash hook reads a command the way
  the shell splits it (quotes, heredocs, `$(…)`, `sh -c`, wrappers) and
  judges the program each part runs and the files it names; the file hook
  covers the file tools and the local paths of LSP, Artifact, WebFetch and
  MCP calls. Both fail closed (exit 2, `onFailure: block`).
- Three policy modes: `balanced` (default), `strict` (untrusted
  repositories: every command, write, artifact, web fetch and MCP call is
  confirmed, uploads of local data are refused) and `none` (the built-in
  backstops only). See [docs/POLICY.md](docs/POLICY.md).
- Refused in every mode: secrets (dotenv files, keys, credential stores,
  environment dumps, credentials a CLI prints), persistence (shell startup
  files, git hooks, cron, systemd units, `~/.local/bin`, what later
  sessions load from `~/.claude`), escapes from the toolbox (Flatpak
  `HostCommand`, the host's systemd, container sockets), destruction of the
  system and tampering with the guard; destructive git with git hardening.
- Asked about: destructive actions, changes that reach the next session
  (`settings.json`, `.mcp.json`, the project's commands, agents, skills and
  workflows), a download piped into a shell, `git push` and `git rebase`.
- Every refusal and question is logged (`claude-guarded --audit`) with its
  rule id.
- The vendored rule set of `opencode-policy` with a three-way merge for
  updates (`scripts/refresh-policies.sh`); its license is installed with it.
- Managed deny rules for what is always a secret, the guard's directories,
  persistence targets and privilege tools; startup variables pinned and the
  D-Bus session bus cut.

### Installer

- `install.sh` runs as the user: it renders and self-tests a stage, then
  calls `sudo` for `install-system.sh` alone, a closed copier that runs
  nothing from the stage (R-27). The guard dir is swapped in atomically.
- An update replaces only the guard's own managed files (an edit kept as
  `.edited`); a foreign file needs `--force` and is kept as `.bak`;
  uninstall removes only what the guard wrote.
- `autoinstall.sh`: prerequisites, questions, an update that keeps the
  current choices, a confirmation before lowering a floor, `--dry-run` and
  `--diff`.
- `install.sh check` and `claude-guarded --check` name the release:
  `claude-guard v0.1.0 (bash v25, file v20, policies 3)`.

### Sandbox launcher (`claude-guarded`)

- Claude Code in a bubblewrap sandbox: an empty home with only what the
  config mounts, `/run` and the host home hidden, a private `/tmp`, `.git`
  read-only, the project's dotenv files masked, an environment rebuilt from
  nothing.
- Integrity before every start: root ownership, the install manifests and a
  hook self-test (exit 5 on any failure); the launcher's own programs come
  from `/usr/bin:/bin` only.
- Configuration in `~/.config/claude-guard/` (`config`, `env`, `auto.conf`
  from `install.sh user`): mounts, toolchain homes (`setting.tool_homes`),
  caches (`setting.cache`), `config.ro`/`config.rw`, SSH and GnuPG agents,
  a synthetic gitconfig, network, policy.
- `--check` runs the preflight, an end-to-end check inside the sandbox and
  diagnostics of what the session will find (languages, toolchains,
  downloads, MCP servers, dotenv files).

### Tests

- Thirteen suites (`bash tests/run-all.sh`), with the corpus of hostile and
  everyday calls, the shared corpus with pi-dockerized, a threat matrix
  that ties every threat id to its tests, a staged install and a
  real-sandbox job in CI (Node.js 22 and 24).

### Known limits

The accepted residual risks are in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) §5 and the open review items in
[docs/blueprint/RISKS.md](docs/blueprint/RISKS.md).
