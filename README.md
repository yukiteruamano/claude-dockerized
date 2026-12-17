# claude-guard

Security guard for a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container. It installs, root-owned
in Claude Code's managed scope:

- two native `PreToolUse` hooks that inspect every Bash command, every
  file-tool call and the local paths handed to LSP, artifacts, `WebFetch`
  and MCP tools, backed by a vendored policy evaluator (about 180 patterns)
  and built-in backstops;
- a managed policy (highest precedence) with deny rules, pinned startup
  variables, only managed hooks allowed and hooks that block when they fail;
- an audit log of every refusal and question, to tune the guard with
  (`claude-guarded --audit`);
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
- Destruction: `rm -rf /` (and `find / -delete`), `mkfs`, `dd` onto a
  device, `shutdown`, recursive `chmod`/`chown` of system paths, fork bombs.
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
  scratchpad, plan files and auto memory, or into `.git` (any mode).
- A secret handed to a tool with path fields of its own: LSP, artifacts,
  `WebFetch`, any MCP tool (`{"path": "~/.ssh/id_ed25519"}`,
  `files[].path`, a `file://` URL, nested anywhere in the input).
- Stopping the guard: `pkill`/`killall`/`kill $(pgrep …)` aimed at its
  processes; installing, editing or removing a crontab in any spelling
  (`crontab -l` passes).

**Asked about** (refused in `strict`): changes that reach the next session
(`.mcp.json`, `claude mcp add`, Claude's `settings.json`), a download piped
into a shell or an interpreter (`curl … | sh`), `docker`/`podman system
prune`, a path outside the project handed to an artifact or MCP tool, and
destructive actions: a recursive
delete of the project, the home, a parent of either or anything outside the
project and the scratch dirs (`rm -rf ~`, `rm -rf .`, `find ~ -delete`,
`cd ~ && rm -rf *`), `git checkout -f`/`-- .`, `git restore .`, `git stash
clear`, `git branch -D`, `git reflog expire`, `git gc --prune=now`,
`git update-ref -d`, `git filter-branch`, `git rm -r .`, `shred`, `mv … /dev/null`,
a `chmod -R 000`, overwriting an existing `.env` (shell or Write tool), and
interpreter code that deletes the home or the working directory. Deleting
named paths inside the project (`rm -rf node_modules dist`) is ordinary work.
`git push` and `git rebase` ask in every mode. The hooks put these
questions; the managed policy has no ask rules of its own.

### Policy modes

| | `balanced` (default) | `strict` (repositories you do not trust) | `none` |
|---|---|---|---|
| Secrets, persistence, escapes, guard tampering, git hardening | refused | refused | refused |
| Vendored rules | the set that does not fire on ordinary development | the same set refuses; a match of any other rule is shown as the reason for the question | off |
| Destructive actions, MCP servers and settings, download piped into a shell | asked about | refused | asked about |
| Uploads of local data (`curl -d`/`-F`/`-T`, a URL or option from a variable, `nc`, `scp`/`rsync` to a remote, `rclone`, cloud CLIs, `gh gist create`) | allowed (remote flows stay open) | refused; requests to `localhost` are asked about | allowed |
| Every other Bash command, write to the project, artifact, web fetch and MCP call | allowed | asked about, one by one, with no mode that skips it | allowed |
| Reading and searching the project, LSP, scratchpad, plan files, auto memory | allowed | allowed | allowed |

**Judged by what runs, not by words** (since bash hook v17, ported from
pi-dockerized's guard 15): the backstops read the command as the shell
splits it (quotes, heredocs, `$(…)`, `sh -c`, wrappers) and judge the program
a command runs and the files it names. `grep -rn primary_key db/`,
`cat src/credentials.ts`, `cat src/shutdown.ts`, `which sudo`, `grep -rn
'.env' src`, `cp .env.example .env`, `echo PORT=3000 >> .env`, `ls -la .env*`,
`declare -x NODE_ENV=test`, `dd if=a of=b.img`, the project's own `.npmrc`
and dotenv templates (`.sample`, `.template`, `.dist`, `.defaults`, `.envrc`)
pass; `cat .env`, `source .env`, `cat deploy_key`, `ls *.pem | xargs cat`,
`cat ~/.npmrc` stay refused. Since bash hook v20 the text rules and the
vendored rules also leave data alone in every mode: a grep pattern
(`grep -rn "rm -rf /" docs/`), a commit, tag or stash message, text echoed
into a file and a here-document written by `cat`/`tee` are not commands;
piped to a shell, expanded (`echo $SECRET`) or next to a real command they
are judged again. The corpus of everyday and hostile calls is
`tests/fixtures/everyday-corpus.json`.

Since bash hook v21 and file hook v15 (pi-dockerized's audit of the solo
guard): one definition of a dotenv file for the hooks and the launcher
(`.env`, `.env.local`, `.env-prod`, `.env_local`; not `.env.local.example`,
`.envrc`, `.envoy.yaml`, `.environment` or a virtualenv at `.env/`);
`credentials.example.yml` is a template; a `jq`/`yq` filter is data (`jq
'.env' package.json`, `jq -r '.[].key' data.json`) while `jq -n env`,
`systemctl show-environment`, `{...process.env}` and `Bun.env` are refused
as environment dumps; printing a credential by name is refused in every
quoting (`echo "$GITHUB_TOKEN"`, `printf '%s' "${OPENAI_API_KEY}"`) and
`echo $API_URL`, `${VAR:+set}`, `${#VAR}` and `echo "$TOKEN" | docker login
--password-stdin` pass; `next export`, `pnpm run export`, `cat
src/id_rsa_parser.ts`, `base64 -d <<< …` and `source <(kubectl completion
bash)` pass; harmless `git config` switches (`fetch.prune`,
`rebase.autoStash`, `advice.*`, `commit.gpgsign`) pass while every key that
names a program, a path, a URL or a remote stays refused; a here-document
written by `cat`/`tee` is text also after `mkdir -p d &&`; decoded data piped
into a shell (`… | base64 -d | sh`) and text piped into one that names a
refused program (`echo 'sudo id' | bash`) are refused; `sh -c "$(curl …)"`,
`bash <(curl …)` and `eval "$(curl …)"` ask like `curl … | sh`; an MCP
tool's `jsonpath`/`xpath`/`profile` values are not file paths.

Since bash hook v22 and file hook v16: a name ending in `.env` (`prod.env`,
`config/staging.env`) is a dotenv file for the hooks and the launcher
(`example.env` is a template), and `.env` must start a path component
(`docs/notes-about-.env-files.md` is a document); a program that hands out
a credential is refused when its output reaches the conversation (`gh auth
token`, `gcloud auth print-access-token`, `aws configure
export-credentials`, `kubectl config view --raw`, `kubectl get secret -o
yaml`, `git credential fill`, `op read`, `vault kv get`, `echo "$(gh auth
token)"`) and passes in a substitution a program consumes (`GH_TOKEN=$(gh
auth token) gh api user`, `curl -H "Authorization: Bearer $(gcloud auth
print-access-token)"`) or piped into `docker login --password-stdin`;
interpreter code that prints a credential variable by name
(`print(os.environ["GITHUB_TOKEN"])`, `console.log(process.env.X_TOKEN)`)
is refused, code that uses or tests it is not; `docker run -v $HOME:/h`,
`-v ~/.ssh:…`, `--mount source=~/.aws`, a command naming `/run/host` or
something under `/run/user/<uid>/`, `rsync`/`tar`/`cp` of `~/.aws`,
`~/.kube` or `~/.config/gh`, and `grep -r`/`rg`/`find`/`ls -R` over a home,
its direct children or dot directories are refused (the file hook already
refused those search roots); `if …; then cat > f <<'EOF'` is text; an MCP
tool's absolute path whose first directory does not exist here
(`/v1/users/42/credentials`) is an API route, not a file; Grep's glob
`.env.*example` selects only templates.

Since bash hook v18 and file hook v12 (pi-dockerized's guard 16): a `#`
comment hides nothing on the lines after it, a here-document's delimiter is
read whole (`'EOF'X`) and an unquoted one's body still runs its `$(…)`;
`$'\U…'`/`$'\c…'` strings are decoded, `$1`, `$@` and `$()` inside a word
split no name; `trap`, `coproc`, `. /dev/stdin <<<`, `ash`, `irb` and `R`
count as running code; a file read through `<`, a glob that can only name a
key (`*_key`, `deploy_ke?`, `credential?.json`) and `bat`/`zcat`/`jq`/`yq`
count as reads; path spellings (`//`, `/./`, `x/..`, `~user`, `${HOME:-…}`)
are normalized before the path rules. Grep's `glob` is checked for secrets
(`.env*`, `*_key`, `id_*`), and the file tools also judge a path with a
leading `@` or as a `file://` URL.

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
| `--policy strict\|balanced\|none` | `balanced` (default) drops vendored rules that fire on ordinary development; `strict` (for repositories you do not trust) also refuses uploads of local data and destructive actions, asks about everything else and lets only managed permission rules apply; `none` keeps only the built-in backstops (see [Policy modes](#policy-modes)) |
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
| `/opt/claude-guard/` | `claude-guard-bash.sh`, `claude-guard-file.sh`, `guard-log.sh` (verdicts and the audit log), `guard-eval.js`, `guard-audit.js` (the log's reader), `policies/` (byte-identical to the repo) |
| `/opt/claude-guard/hook-path` | `/usr/bin:/bin`: the only PATH the hooks use |
| `/opt/claude-guard/policy-mode` | the policy mode |
| `/opt/claude-guard/homes` | the homes the file hook protects |
| `/opt/claude-guard/bin/claude-guarded`, `claude-guarded-e2e` | the sandbox launcher (see [Sandboxed sessions](#sandboxed-sessions-claude-guarded)) and its end-to-end check |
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
claude-guarded --check            # preflight, the sandbox, and what this project's tools will find in it
claude-guarded                    # Claude Code, sandboxed (any claude arguments)
```

| Protection | How |
|---|---|
| Guard integrity | before every start: every file of `/opt/claude-guard` and `/etc/claude-code` root-owned and not writable, every directory above them too, SHA-256 manifests written by `install.sh`, hook self-test (exit 5 on any failure) |
| End-to-end check | inside the sandbox just built, with the session's environment (`bin/claude-guarded-e2e`): the managed policy Claude Code reads wires these hooks, the hooks refuse, ask and allow canary calls as the session's policy says, the home's keys are hidden, Claude Code starts. `--check` always runs it (exit 5 on failure); a session runs it when Claude Code, the guard, the policy or the settings changed since it last passed |
| Clean environment | rebuilt from nothing: terminal/locale/editor variables, the `env.pass` names, the env file, and the toolchain variables (`GOPATH`, `CARGO_HOME`, `XDG_*_HOME`, …) only when they name a directory the sandbox shows; the toolbox's time zone by name. It is a list handed to bubblewrap on a descriptor: no line of the env file or of the project's dotenv file can replace a variable of the launcher itself, and no value is on a command line. `TMPDIR` is `/tmp/claude`, where the file tools may write |
| Private filesystem | tmpfs over the host home, the toolbox home, all of `/run`, `/tmp` (a private one), `/var/mnt`, the host's journal and core dumps; writable: the project, `/tmp`, `~/.npm` and `~/.cache` (`setting.cache`: the toolbox's with `persist`, Claude Code's, claude-guard's, Emacs's and the browsers' caches hidden; empty at every start and deleted when the session ends with `session`, the default under strict), the toolchain homes only with `setting.tool_homes=rw` (default: read-only in every policy mode; when writable their `bin/`, the files a shell sources at start-up and their configuration stay read-only; token files always masked) and Claude Code's runtime state. A directory named by `hide=` stays hidden with everything in it (a nested repository's `.git` too); your global gitignore is there as a copy |
| Claude Code state | `~/.claude` is a tmpfs with each entry bound on top: `settings.local.json`, `CLAUDE.md`, `skills/`, `agents/`, `commands/`, `hooks/`, `plugins/`, `rules/`, `output-styles/` read-only, and `settings.json` read-only only under the strict policy; `projects/`, `plans/`, `todos/`, sessions, history and the login writable; `~/.claude.json` writable (changes to MCP servers and allowed tools are reported after the session) |
| Git metadata | `.git`/`.gitmodules` (nested too, worktrees) read-only; post-session check of hooks and risky config |
| OpenSSH config | the sandbox maps only your uid, so root's files show as `nobody` and ssh refuses an `Include` it does not trust (`Bad owner or permissions`): every root-owned file `/etc/ssh/ssh_config` includes, followed recursively (`ssh_config.d/*.conf`, the crypto-policies back-end), is copied to `~/.cache/claude-guard/ssh-config/` (hidden from the session) and bound read-only over the original, so git over SSH works and the system crypto policy still applies |
| No privileges | `no_new_privs`, all capabilities dropped, own PID/IPC/UTS namespaces |
| Dotenv files | the project's dotenv files (`.env`, `.env.local`, `.env-prod`, `.env_local`; not the templates) read as empty in the session (an empty read-only file, so `cat`, a dotenv loader and `git status` work): secrets reach programs through the environment (the env file, `env.pass`), never through a file the session can read. `setting.dotenv=env` also hands the `KEY=VALUE` lines of the project's `.env` to the session, except the names that control the runtime or say where Claude Code and its tools connect (`ANTHROPIC_BASE_URL`, proxies, `NODE_OPTIONS`…; they are listed at start), and what you pass yourself wins; `visible` leaves the files to the hooks |
| Policy | the hooks run in the session's mode: `setting.security_policy`/`--policy` may be stricter than the installed mode, never weaker |
| Audit log | `~/.local/state/claude-guard/` is the only part of `~/.local/state` the session writes: the hooks' refusals and questions survive the session |

### Configuration and secrets

`install.sh user` writes `~/.config/claude-guard/` (0700):

- `config` (from [share/config.example](share/config.example); yours, never
  rewritten): `key=value` lines. Settings: `setting.security_policy`,
  `setting.git_readonly`, `setting.git_hardening`, `setting.network` (`host|none`), `setting.ssh_agent`,
  `setting.gpg_agent`, `setting.autoupdate`, `setting.env_file`, `setting.path`,
  `setting.autodetect`, `setting.dotenv` (`mask|env|visible`),
  `setting.tool_homes` (`ro|rw`, default `ro`), `setting.cache`
  (`session|persist`: `~/.cache` and `~/.npm` empty and deleted after each
  session, or the toolbox's; default `session` under strict, `persist`
  otherwise); repeatable:
  `env.pass`, `mount.ro`, `mount.rw`, `mount.tool`, `agent.rw`, `agent.tmp`,
  `hide` (a directory, also inside a mount, or a file, which is masked).
- `env` (0600): the session's secrets, one `KEY=VALUE` per line (`export
  KEY=VALUE` and one pair of surrounding quotes accepted, nothing expanded).
  They are exported only into the sandbox, never on a command line.
- `auto.conf` (rewritten by every `install.sh user`): the PATH directories
  under the home (mounted read-only) and the tool roots their links point
  into, the toolchain homes (`mount.tool`: Cargo's, rustup's, Go's, Bun's,
  uv's, the pnpm store; read-only in every policy mode, or writable with
  `setting.tool_homes=rw` so downloads persist, their `bin/` read-only then
  too: `cargo install`, `go install`, `bun add -g` are done outside the
  session), the version managers that exist (pyenv, nvm, volta, mise,
  asdf, sdkman: read-only), pipenv's virtualenvs (read-write), the
  variables `~/.claude.json` references (`${VAR}`,
  `${VAR:-default}`) and the exported `*_API_KEY`/`*_API_TOKEN`,
  `ANTHROPIC_*`, `CLAUDE_CODE_*` ones, passed **by name**: values are read
  from the shell that starts `claude-guarded`, never stored.

```ini
# ~/.config/claude-guard/config
env.pass=GITHUB_TOKEN          # from the starting shell, by name
setting.security_policy=strict # stricter than the installed mode
mount.ro=~/.local/share/uv
mount.tool=~/go                # toolchain home: read-only
setting.tool_homes=rw          # ...or writable (downloads), its bin/ read-only
setting.cache=session          # ~/.cache, ~/.npm: empty, deleted after the session
hide=~/.cache/private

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
`SSH_AUTH_SOCK` names (plus `$HOME/.ssh/known_hosts`, read-only: in a toolbox
the toolbox home's, since the session's passwd entry names `$HOME`);
`setting.gpg_agent=true` forwards the GnuPG agent's restricted *extra* socket
and the public part of the signing key. Only sockets, never key files; while
your keys are loaded, the session can sign and authenticate with them.

### Use

```bash
claude-guarded [CLAUDE ARGS]      # Claude Code in the current directory (the project)
claude-guarded --policy strict    # one run in a stricter mode
claude-guarded --shell            # bash in the same sandbox, to see what Claude Code sees
claude-guarded --dry-run          # print the bwrap command
claude-guarded --audit            # what the hooks refused or asked about, by rule
claude-guarded --audit --since 7d --rule L1311   # the calls behind one rule
```

### Diagnostics (`--check`)

The sandbox shows only what is mounted, so a tool in a hidden home fails
there without a word. `claude-guarded --check` ends with what the session
will find of the tools the project uses, read from the files it holds
(`go.mod`, `Cargo.toml`, `pyproject.toml`, `package.json`, `*.sh`,
`foundry.toml`, `Dockerfile`, …): compiler or interpreter, package manager
(uv, pipenv, poetry, pnpm, …), language server (clangd, gopls,
rust-analyzer, pyright/basedpyright, typescript-language-server,
bash-language-server, yaml/json/html/css servers, marksman, …), linters and
formatters (shellcheck, shfmt). For each one that is on your `PATH` but
hidden it prints the config line that shows it (`mount.tool=~/.cargo`,
`mount.ro=~/.local/share/uv`); it also reports a virtualenv whose
interpreter lies outside the mounts, an MCP server (`.mcp.json`,
`~/.claude.json`) whose command or `${VARIABLES}` the session will not
have, and the dotenv files that are masked. It never fails the check and
never mounts anything by itself.

### Audit log

Every refusal and every question of the hooks is one JSON line in
`~/.local/state/claude-guard/audit.jsonl` (plain and sandboxed sessions;
rotated at 5 MiB): time, hook and version, policy mode, verdict, the rule
that decided (`L<line>` of the hook, a rule name, or `policy/<id>` of the
vendored set), the reason, the session, and the command with credentials
redacted or, for file tools, the tool and its paths (never content).
The same rule id is in the message Claude gets (`[bash-v22:L1311]`).

```bash
claude-guarded --audit                      # summary: verdicts, hooks, top rules with their source line
claude-guarded --audit --since 24h --verdict deny
claude-guarded --audit --rule policy/nmap   # every call behind one rule
claude-guarded --audit --export-corpus > fp.json   # cases in everyday-corpus.json format, to review
```

A rule that keeps refusing ordinary work is a false positive to report (or
to fix: `--export-corpus` gives the failing test first). The log is your
file: the hooks keep the session's tools away from it, code the session
runs can still change it.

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
| MCP tools (artifacts, connectors), `WebFetch` and the LSP tool | work; the file hook judges the local paths in their input: a secret is refused, a path outside the project is asked about. An MCP server started by a sandboxed session needs its command and variables there (`claude-guarded --check` tells) |
| Compilers, package managers and virtualenvs (`uv`, `pipenv`, `poetry`, `cargo`, `go`, `pnpm`, …) | work; `LD_LIBRARY_PATH=… cmd`, `dd` to a file and `curl` to an API are ordinary commands. In a sandboxed session the toolchain homes must be mounted (`install.sh user` detects them, `--check` lists what is missing) |
| `.env` files | never readable by the session (hooks); under `claude-guarded` they read as empty and their values come through the environment (`setting.dotenv`) |
| `git commit` with a heredoc message, `gh pr create` | works; a plain `git push` asks for confirmation |
| `git clean -f`, `git reset --hard`, `git push --force` (and `--force-with-lease`, `--mirror`, `--delete`, `--prune`, `+ref`, `:ref`) | refused (git hardening): run them yourself; `--dry-run`/`-n` works |
| Writing user-scope settings, skills, agents, commands or `~/.claude/CLAUDE.md` from a session | `settings.json` (user and project scope) and `.mcp.json` are asked about (refused in strict); skills, agents, commands, hooks, rules and `~/.claude/CLAUDE.md` are refused on purpose (they change later sessions): edit them yourself |
| Plugin, user and project hooks (output styles, `hookify`, …) | off by default (`allowManagedHooksOnly`); `--allow-user-hooks` turns them on, and then a hook written into a project's `.claude/settings.json` runs unchecked in the next session |
| A Bash command that names a secret, `.env` or the root privilege tool only as text (a commit message, a heredoc body written to a file, a grep pattern, `echo`) | allowed (the program that runs is judged); asked about in strict like every command |
| `rm -rf ~`, `rm -rf .`, `git checkout -- .`, `git stash clear`, `git branch -D`, overwriting an existing `.env` | asked about (destructive actions); refused in strict |
| A whole session under `strict` | every command and write is confirmed by you: slow on purpose, meant for looking at a repository you do not trust, not for a day's work |
| D-Bus from Bash (`notify-send`, `gdbus`, `xdg-open` through the portal, keyring-backed `gh`/git credential helpers) | off by default: in a toolbox the session bus is the host's, and Flatpak's `HostCommand` on it runs any command on the host. `--allow-dbus` turns it back on (the hook still refuses the Flatpak, systemd and secret-service interfaces by name) |
| Grep/Glob over a home | the project and deeper directories (another checkout, `~/GIT/<repo>`) work; the home itself, its direct children (`~/GIT`, `~/Documents`), its dot dirs, `/run/host` and `/run/user` are refused (a recursive search reads every `.env` below them) |
| Plan files and auto memory | only in the session's own `$HOME` (the toolbox home) and only for the current project: the real home's `~/.claude` is loaded by unguarded host sessions |

The bash hook adds about 0.2 s per Bash call; the file hook about 15 ms.

## Limits

- No OS boundary: an interpreter (`python -c`, `node -e`) writing a startup
  file or reading a secret through a computed path can get past text
  patterns.
- Toolbox images grant passwordless privilege escalation. The guard denies
  running the privilege tool, but a script
  that builds the name at runtime is not text the guard sees. Require a password for it (from the host:
  `podman exec -u root <toolbox> …` to edit `/etc/sudoers.d/`).
- Start sessions with `claude-guarded` for an OS-level limit on what the
  whole session sees and writes, or enable Claude Code's native sandbox
  (`sandbox.enabled` in `~/.claude/settings.json`; needs `bubblewrap` and
  `socat`) to limit where Bash writes and what it connects to.
- MCP tools, artifacts and `WebFetch` are judged by the local paths in
  their input only: what an MCP server does with a query, a remote path or
  an id is its own business (strict asks about every such call).
- A script written in one call and run in the next is judged as a path and
  as `bash script.sh`, not by its content; the upload and destructive
  catalogs are lists of known tools. Strict covers the rest by asking.
- `onFailure: block` (a hook that is killed or times out refuses the call)
  needs a Claude Code that knows the field (2.1.348 does). It was read from
  that version's settings schema, not exercised by killing a live hook, and
  not tried on older versions: after installing, open `/hooks` in a session
  and check that both guard hooks are listed.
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
uvx --from shellcheck-py shellcheck -x -S warning install.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh tests/*.sh tests/lib/*.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/GUARD-RULES.md](docs/GUARD-RULES.md)
and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## License

See [LICENSE](LICENSE). The vendored policy patterns are MIT-licensed by
their authors ([policies/LICENSE.opencode-policy](policies/LICENSE.opencode-policy)).
