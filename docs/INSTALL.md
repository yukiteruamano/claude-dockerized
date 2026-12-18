# Install, update and remove

How to install claude-guard, what it writes, how it behaves next to Claude
Code's own features, and its limits. The sandbox launcher's user guide is
[CLAUDE-GUARDED.md](CLAUDE-GUARDED.md).

## Requirements

- On the system path (`/usr/bin:/bin`, never nvm or `~/.local/bin`): `bash`
  (4.4 or later), `node` (Node.js 22 or later), `timeout` (coreutils) and a
  JSON parser (`jq` or `python3`; `node` also works), plus the usual
  `sed`, `grep`, `realpath`, `sha256sum`, `find` and `getent`.
- `sudo` (or `doas`) for the root step (inside a toolbox, its own), and
  `setpriv` (util-linux), with which the root step reads the stage.
  coreutils 9.5 or later swaps the guard directory in atomically
  (`mv --exchange`); older ones use two renames.
- For `claude-guarded`: `bwrap` (bubblewrap 0.5 or later, 0.10 for the
  `agent.tmp` overlays; present in every Fedora toolbox), in `/usr/bin` or
  `/bin` like the rest: the launcher never searches the `PATH` of the shell
  that starts it.

`./autoinstall.sh` checks all of these before it changes anything (it
treats a missing `bwrap` or a Node.js older than 22 as a stop; `install.sh`
alone checks only that the tools are there).

```bash
sudo dnf install -y nodejs jq        # Fedora / toolbox, if missing
```

**Reference image.** claude-guard is developed and tested in a Fedora 45
toolbox (Toolbx on Fedora Atomic): Node.js 24 from the distribution,
coreutils with `mv --exchange`, bubblewrap and util-linux in the base
image. On it the minimum is `nodejs` (and `jq` for a faster JSON parser);
`shellcheck` and `gitleaks` are for contributors. Other distributions work
when the tools above are in `/usr/bin:/bin`; `tests/fixtures/toolbox-fedora45`
is the home layout the launcher's detection is tested against.

## Install

```bash
git clone -b solo-guard https://github.com/yukiteruamano/claude-dockerized.git claude-guard
cd claude-guard
./autoinstall.sh                     # asks, installs, sets up claude-guarded, checks
```

or the steps by hand, all as yourself (never with `sudo` in front):

```bash
./install.sh install                 # stage, self-test, then sudo for the root step
./install.sh user                    # the claude-guarded side
claude-guarded --check
```

`install` renders the managed policy and builds the guard in a stage under
`~/.cache/claude-guard/stage.*`, runs the four canary calls of `check` on the
staged hooks, and only then calls `sudo ./install-system.sh`. That root step
runs nothing from the stage or the repository: it copies a closed list of
files (read with your privileges, so a link in the stage reaches nothing you
cannot read), checks the small configuration files, writes the manifests and
swaps the guard directory in with `mv --exchange`. `install` ends with
`./install.sh check`. Run it from the toolbox you start Claude Code in: its
`$HOME` and your passwd home (`/var/home/<user>`) land in `homes`; pass more
with `--home DIR`. Restart running Claude Code sessions afterwards; `/hooks`
shows the two guard hooks.

`autoinstall.sh` asks for the policy mode unless `--policy` is given; the
other options keep their defaults (on an update, the current install's
choices: its policy mode and floors, the homes it recorded and its guard
directory, so an install made with `--prefix` stays where it is) unless you
answer yes to "Review the other options?". An option is chosen on the
command line only by its flag (there are no negative flags): to drop one
the current install has, answer the review's question. Before it lowers a
floor of the current install (a weaker policy mode, a writable `.git`,
optional git hardening, the network back, user hooks, D-Bus) it asks you to
type `lower`; with `--yes`, or with no terminal to ask on, it uses the
defaults and needs `--accept-weaker` to lower a floor. `--dry-run` stops after the plan. A bad option
exits 2. `./autoinstall.sh --diff` changes nothing: it reports the current
install (its directory, policy and floors), each line of
`~/.config/claude-guard/config` against the launcher's defaults (a line
that repeats a default, an unknown key) and `auto.conf` against what the
current shell detects (`./install.sh --print-auto-conf`).

| Option | Effect |
|--------|--------|
| `--policy strict\|balanced\|none` | `balanced` (default) drops vendored rules that fire on ordinary development; `strict` (for repositories you do not trust) also refuses uploads of local data and destructive actions, asks about everything else and lets only managed permission rules apply; `none` keeps only the built-in backstops (see [POLICY.md](POLICY.md#policy-modes)) |
| `--home DIR` | another home the file hook protects (repeatable) |
| `--no-autoupdate` | set `DISABLE_AUTOUPDATER=1` (default: native updates stay on for a plain `claude`; `claude-guarded` turns them off in its sessions, updates belong outside the sandbox) |
| `--allow-user-hooks` | let user, project and plugin hooks run (see [Compatibility](#compatibility-with-claude-code-features)) |
| `--allow-dbus` | let Bash commands reach the D-Bus session bus (default: cut) |
| `--git-writable` | `claude-guarded`: let the user config make `.git` writable (default: read-only in every sandboxed session) |
| `--network-none` | `claude-guarded`: no network in any sandboxed session |
| `--git-hardening-optional` | drop the git hardening floor: `claude-guarded` with `setting.git_hardening=false` then asks before `git clean -f`, `reset --hard` and forced pushes instead of refusing them (default: refused in every session) |
| `--force` | replace a `managed-settings.json`/`CLAUDE.md` that is not the guard's (kept as `.bak`); with `user`, move a `~/.local/bin/claude-guarded` that is not a link aside (`.bak`; a link there is always pointed at the guard) |
| `--prefix DIR` | guard directory (default `/opt/claude-guard`; `check`, `uninstall` and `user` find the current one by themselves) |
| `--root DIR --staging` | install into a scratch tree (`DIR/opt/…`, `DIR/etc/…`) to inspect the result, without root (Claude Code never reads it) |
| `user --dry-run` | print what `user` would detect, write nothing |
| `user --remove` | remove the user side (the link and `auto.conf`; `config` and `env` stay) |
| `--print-auto-conf` | print the `auto.conf` that `user` would write, nothing else |
| `-h`, `--help` | the usage |

A bad option makes `install.sh` exit 1 (`autoinstall.sh`: 2).

## What gets installed

| Path | Content |
|------|---------|
| `/opt/claude-guard/` | `claude-guard-bash.sh`, `claude-guard-file.sh`, `guard-log.sh` (verdicts and the audit log), `guard-eval.js`, `guard-audit.js` (the log's reader), `policies/` (the vendored and local pattern sets, `VERSION` and the vendored set's license, byte-identical to the repo; the README and `.upstream-version` stay in the repo) |
| `/opt/claude-guard/.installed-by-claude-guard` | the marker that tells `install`/`uninstall` the directory is theirs (it holds the commit installed) |
| `/opt/claude-guard/VERSION` | the release number (`0.1.0`), shown by `install.sh check` and `claude-guarded --check` with the hook and policy versions |
| `/opt/claude-guard/hook-path` | `/usr/bin:/bin`: the only PATH the hooks use |
| `/opt/claude-guard/policy-mode` | the policy mode |
| `/opt/claude-guard/homes` | the homes the file hook protects |
| `/opt/claude-guard/bin/claude-guarded`, `claude-guarded-e2e` | the sandbox launcher and its end-to-end check |
| `/opt/claude-guard/system.conf`, `config.example` | the launcher's install-wide floors and the user config template |
| `/opt/claude-guard/manifest.sha256`, `managed.sha256` | hashes of the install, written by the root step and checked by the launcher before every start |
| `/etc/claude-code/managed-settings.json` | managed policy rendered from `config/managed-settings.json` by `lib/render-managed-settings.js`; wires the hooks in `/opt/claude-guard` |
| `/etc/claude-code/CLAUDE.md` | session rules (`config/session-rules.md`) |
| `/etc/claude-code/.claude-guard` | where the guard is installed (`check`, `uninstall`, `user`, `autoinstall.sh` and the launcher read it) |

Everything is root-owned (`0755`/`0644`) so the session cannot rewrite its
own guard. The managed policy and the rules have to live in
`/etc/claude-code`: it is the only place Claude Code reads them from on
Linux. `--prefix DIR` moves the guard directory elsewhere (the previous one
is removed); the root step refuses a directory under a link or under a
directory that is not root's or that others can write. An install from
before `/opt` (`/etc/claude-code/hooks-guard`) is upgraded in place by
`install`.

## Update and remove

```bash
git pull && ./autoinstall.sh   # keeps the current choices; ./install.sh install keeps nothing you do not pass again
./install.sh check            # exit 1 and a list when anything differs from the repo
./install.sh user             # refresh auto.conf after installing new tools
./autoinstall.sh --diff       # your config and auto.conf against the defaults
./install.sh user --remove    # remove the user side (link, auto.conf)
./install.sh uninstall        # remove the guard (sudo for the root step), restoring --force backups
```

An earlier `sudo ./install.sh install` is refused now: run every action as
yourself.

An update replaces the guard's own managed files. One edited since the
install is still replaced (the edit kept as `managed-settings.json.edited`
or `CLAUDE.md.edited`, to merge by hand); one that is not the guard's needs
`--force` and is kept as `.bak`. `uninstall` removes only what the guard
wrote: a policy or rules file someone else wrote stays, with its `.bak`
beside it, and a `.bak` comes back only where the file it backs up is
gone.

## Compatibility with Claude Code features

Checked against Claude Code 2.1.346 in a toolbox (the `onFailure` field
against 2.1.348's settings schema, see Limits):

| Feature | With the guard |
|---------|----------------|
| Editing project files, diffs (`git diff`, `gh pr diff`), checkpoints and `/rewind` | works |
| Session scratchpad (`/tmp/claude-<uid>/…`): artifact HTML, screenshots, task outputs | works |
| Plan mode (`~/.claude/plans/*.md`) and auto memory (`~/.claude/projects/<project>/memory/*.md`) | works |
| MCP tools (artifacts, connectors), `WebFetch` and the LSP tool | work; the file hook judges the local paths in their input: a secret is refused; a path outside the project or in git metadata is asked about for an MCP or Artifact call (LSP only reads, so for it only the secrets count). An MCP server started by a sandboxed session needs its command and variables there (`claude-guarded --check` tells) |
| Compilers, package managers and virtualenvs (`uv`, `pipenv`, `poetry`, `cargo`, `go`, `pnpm`, …) | work; in a sandboxed session the toolchain homes must be mounted (`install.sh user` detects them, `--check` lists what is missing). They are read-only; what they download into (crates, Go modules, the pnpm store) follows `setting.cache` (`setting.tool_homes`) |
| `.env` files | never readable by the session (hooks); under `claude-guarded` they read as empty and their values come through the environment (`setting.dotenv`) |
| `git commit` with a heredoc message, `gh pr create` | works; a plain `git push` asks for confirmation |
| `git clean -f`, `git reset --hard`, `git push --force` (and `--force-with-lease`, `--mirror`, `--delete`, `--prune`, `+ref`, `:ref`) | refused (git hardening): run them yourself; `--dry-run`/`-n` works |
| Writing user-scope settings, skills, agents, commands or `~/.claude/CLAUDE.md` from a session | `settings.json` (user and project scope) and `.mcp.json` are asked about (refused in strict); skills, agents, commands, hooks, rules and `~/.claude/CLAUDE.md` are refused on purpose (they change later sessions): edit them yourself |
| Plugin, user and project hooks (output styles, `hookify`, …) | off by default (`allowManagedHooksOnly`); `--allow-user-hooks` turns them on, and then a hook written into a project's `.claude/settings.json` runs unchecked in the next session |
| A Bash command that names a secret, `.env` or the root privilege tool only as text (a commit message, a heredoc body written to a file, a grep pattern, `echo`) | allowed (the program that runs is judged); asked about in strict like every command |
| `rm -rf ~`, `rm -rf .`, `git checkout -- .`, `git stash clear`, `git branch -D`, overwriting an existing `.env` | asked about (destructive actions); refused in strict |
| A whole session under `strict` | every command and write is confirmed by you: slow on purpose, meant for looking at a repository you do not trust, not for a day's work |
| D-Bus from Bash (`notify-send`, `gdbus`, `xdg-open` through the portal, keyring-backed `gh`/git credential helpers) | off by default: in a toolbox the session bus is the host's, and Flatpak's `HostCommand` on it runs any command on the host. `--allow-dbus` turns it back on (the hook still refuses the Flatpak, systemd and secret-service interfaces by name) |
| Grep/Glob over a home | the project and deeper directories (`~/GIT/<repo>`) work; the home itself, its direct children (`~/GIT`, `~/Documents`), its dot dirs, `/run/host` and `/run/user` are refused (a recursive search reads every `.env` below them) |
| Plan files and auto memory | only in the session's own `$HOME` (the toolbox home) and only for the current project: the real home's `~/.claude` is loaded by unguarded host sessions |

The bash hook adds about 0.2 s per Bash call; the file hook about 15 ms.

## Limits

- **The hooks are no OS boundary.** An interpreter (`python -c`, `node -e`)
  writing a startup file or reading a secret through a computed path can
  get past text patterns. Start sessions with `claude-guarded` for an
  OS-level limit, or enable Claude Code's native sandbox
  (`sandbox.enabled` in `~/.claude/settings.json`; needs `bubblewrap` and
  `socat`) to limit where Bash writes and what it connects to.
- **Passwordless privilege escalation.** Toolbox images grant it. The guard
  denies running the privilege tool, but a script that builds the name at
  runtime is not text the guard sees. Require a password for it (from the
  host: `podman exec -u root <toolbox> …` to edit `/etc/sudoers.d/`).
- **MCP tools, artifacts and `WebFetch`** are judged by the local paths in
  their input only: what an MCP server does with a query, a remote path or
  an id is its own business (strict asks about every such call).
- **Write now, run later.** A script written in one call and run in the
  next is judged as a path and as `bash script.sh`, not by its content. The
  upload and destructive catalogs are lists of known tools; strict covers
  the rest by asking.
- **`onFailure: block`** (a hook that is killed or times out refuses the
  call) needs a Claude Code that knows the field (2.1.348 does). It was read
  from that version's settings schema, not exercised by killing a live
  hook. After installing, open `/hooks` in a session and check that both
  guard hooks are listed.
- **GnuPG.** The guard refuses any Bash command that names `~/.gnupg`,
  secret exports and agent control (`gpg-connect-agent` beyond
  `updatestartuptty`/`getinfo`), but signing and decrypting through the
  agent stay allowed. In a toolbox the agent socket in
  `/run/user/<uid>/gnupg` is shared with the host. Set `GNUPGHOME` to the
  toolbox's GnuPG home spelled through `/home`
  (`/home/<user>/toolboxes/<name>/.gnupg`) to give it its own socket.
- **Inherited environment.** A plain `claude` inherits your shell
  environment: start it without unrelated tokens in it, or use
  `claude-guarded`, which passes only the env file and the `env.pass` names.

The full list of accepted residual risks is in
[THREAT-MODEL.md](THREAT-MODEL.md#5-residual-risk-accepted).
