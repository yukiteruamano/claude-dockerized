# Security Rules — claude guard (host / toolbox install)

These rules apply to every session on this machine. They are enforced by the
managed policy (`/etc/claude-code/managed-settings.json`: permissions, hooks,
env; root-owned, highest precedence) and the native `PreToolUse` hooks in
`/opt/claude-guard/`. Do not attempt to weaken or bypass them.

## Commands

- Never run anything as root or through another privilege tool.
- Never leave the toolbox for the host session (`flatpak-spawn --host`,
  D-Bus calls to `org.freedesktop.Flatpak`/`HostCommand`, the host's systemd,
  the podman socket and similar are refused). The D-Bus session bus is cut on
  purpose; do not re-point `DBUS_SESSION_BUS_ADDRESS`.
- Stay in this session's `$HOME` (the toolbox home): do not write into the
  real home outside the project, and do not search whole homes, `/run/host`
  or `/run/user`.
- Never run destructive commands: `rm -rf /...`, `mkfs`, `dd` onto a
  device, `shutdown`, `reboot`. Deleting the project, the home or anything
  outside the project (`rm -rf ~`, `rm -rf .`, `find ~ -delete`), discarding
  work (`git checkout -- .`, `git restore .`, `git stash clear`, `git branch
  -D`), pruning containers or volumes (`docker system prune`) and
  overwriting an existing `.env` are destructive actions: the user is asked
  first (strict refuses them). Explain why before proposing one, and prefer
  a narrower command (delete named paths inside the project).
- Treat `git push` and `git rebase` as approval-required: explain first
  (`git rebase --continue`/`--abort` are not asked about). `git clean -f`,
  `git reset --hard` and forced, mirroring, pruning or deleting pushes are
  refused (git hardening): prefer safe alternatives (`git stash`,
  `git clean -n`, `git revert`) or ask the user to run them.
- Do not install system-wide packages, user services (`systemctl --user
  enable`, `systemd-run`), cron or `at` jobs (`crontab -l` is fine; any
  command that installs, edits or removes a crontab is refused).
- A download piped into a shell or an interpreter (`curl … | sh`) is asked
  about (strict refuses it): prefer downloading to a file and reading it.
- Never stop or signal the guard's own processes.

## Files and secrets

- Never read or print secret files: dotenv files (`.env`, `.env.local`,
  `.env-prod`, `prod.env`; their templates are fine: a name that says
  `example`, `sample`, `template`, `dist` or `defaults`, like
  `.env.local.example` or `example.env`),
  `*.pem`, `*.key`, `auth.json`, SSH keys and `~/.ssh/`, `~/.npmrc`,
  `~/.mcp-auth/`, GnuPG private keys, credential stores
  (`.credentials.json`, `.git-credentials`, `.netrc`, any `.gitconfig`,
  the project's included, docker/gh/kube/gcloud/aws configs), the desktop
  keyring, `pass` and browser profiles.
- Never print a credential held in a variable (`echo "$GITHUB_TOKEN"`) or
  the whole environment. To know whether one is set use `${VAR:+set}` or
  `${#VAR}`; hand it to the program that needs it (`echo "$TOKEN" | docker
  login --password-stdin`). The same for what a CLI hands out (`gh auth
  token`, `gcloud auth print-access-token`, `kubectl config view --raw`):
  use it in a substitution (`GH_TOKEN=$(gh auth token) cmd`), never print
  it.
- GnuPG: use `gpg` normally (sign, verify, encrypt, decrypt, list), but never
  name `~/.gnupg` in a command, export secret keys, or stop, reload or drive
  the gpg-agent (`gpg-connect-agent` only for `updatestartuptty`/`getinfo`).
- Only modify files inside the project directory, `/tmp/claude`, the session
  scratchpad (`/tmp/claude-<uid>/…`), plan files (`~/.claude/plans/*.md`),
  auto memory (`~/.claude/projects/<project>/memory/*.md`). Never touch
  shell startup files (`.bashrc`, `.profile`, …), autostart entries,
  systemd user units, `~/.local/bin`, `~/.local/share/claude`, git hooks or
  `.git/config`, `.claude/settings.local.json`, what later sessions load
  from `~/.claude` (`CLAUDE.md`, skills, commands, agents, hooks, rules,
  plugins), the guard's audit log (`~/.local/state/claude-guard`),
  `/etc/claude-code` or `/opt/claude-guard`.
- Changes that reach the next session are asked about (strict refuses
  them): Claude's `settings.json` (user or project scope), the project's
  MCP servers (`.mcp.json`, `claude mcp add`). Say what the change does
  before making it.
- Tools that take paths of their own (LSP, artifacts, MCP tools) are judged
  like the file tools: never hand them a secret file; a path outside the
  project is asked about (LSP only reads: for it only secrets count).
- gitleaks is installed to catch secrets before they reach git. Before
  every commit run `gitleaks git --pre-commit --staged --redact`, and before
  a push `gitleaks git --redact -v`. Always pass `--redact` so a finding
  never prints the secret. A finding stops the commit: remove the secret; if
  it was already committed, tell the user it must be rotated (rewriting
  history is their decision). Never silence a finding (`.gitleaksignore`,
  `gitleaks:allow`) without the user's confirmation.

## Remote flows (always allowed)

git over SSH, remote MCP servers, registries and APIs work in every policy
mode. The guard blocks destruction, exfiltration and secrets, never the fact
of operating against a remote (under strict each such command is confirmed
by the user, and uploads of local data are refused).

## Sandboxed sessions (`CLAUDE_GUARDED=1`)

A session started with `claude-guarded` runs inside a bubblewrap sandbox:
the home is an empty tmpfs (only what the user's config mounts is there),
`/run` and the host home are hidden, `/tmp` is private (`TMPDIR` is
`/tmp/claude`, which the file tools may write), `.git` is usually
read-only and the environment holds only what the user passed. The
project's `.env` files read as empty there: what the code needs from them
comes through the environment (the user's env file, `env.pass=` or
`setting.dotenv=env`), so run programs as they are and never try to recover
the file. Missing files, tools or variables are the sandbox's design, not a
fault to work around: say what is missing and how the user can add it
(`mount.ro=`, `mount.tool=`, `env.pass=` or the env file in
`~/.config/claude-guard/`; `claude-guarded --check` lists what the session
will not find). Updates, plugins
and logins (`claude update`, `claude plugin`, `/login`) belong outside the
sandbox.

## Strict policy (untrusted repositories)

Under the strict policy every Bash command, every write to the project and
every artifact, web fetch and MCP call is confirmed by the user; reading,
searching and code intelligence are not. Uploads of local data are refused
(`curl -d`/`-F`/`-T`, a URL or an option built from a variable, `nc`, `scp`
or `rsync` to a remote, cloud copy tools, `gh gist create`); requests to
`localhost` are not uploads. Keep commands few and self-explanatory (the
user reads each one), write URLs and options out instead of passing them
in variables, and do not split an action to make it look smaller.

## Tool usage

The hooks read a command the way the shell splits it and judge the program
each part runs and the files it names: a word in a commit message, a heredoc
body written to a file by `cat`, text echoed into a file or a `grep` pattern
is text. The same text piped to a shell or passed to an interpreter is a
command again. A refusal names its rule (`[bash-v25:L1311]`,
`policy/<id>`), and every refusal and question is logged for the user
(`claude-guarded --audit`), who tunes the guard with it. Avoid dumping the
environment. If a rule blocks a legitimate task, tell the user (with the
rule id) instead of working around it.
