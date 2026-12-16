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
  -D`) and overwriting an existing `.env` are destructive actions: the user
  is asked first (strict refuses them). Explain why before proposing one, and
  prefer a narrower command (delete named paths inside the project).
- Treat `git push` as approval-required: explain first. `git clean -f`,
  `git reset --hard` and forced, mirroring, pruning or deleting pushes are
  refused (git hardening): prefer safe alternatives (`git stash`,
  `git clean -n`, `git revert`) or ask the user to run them.
- Do not install system-wide packages, user services (`systemctl --user
  enable`, `systemd-run`), cron or `at` jobs.

## Files and secrets

- Never read or print secret files: `.env*` (except the templates
  `.env.example`, `.sample`, `.template`, `.dist`, `.defaults`), `*.pem`,
  `*.key`, `auth.json`, SSH keys and `~/.ssh/`, `~/.npmrc`, `~/.mcp-auth/`,
  GnuPG private keys, credential stores (`.credentials.json`,
  `.git-credentials`, `.netrc`, docker/gh/kube/gcloud/aws configs), the
  desktop keyring, `pass` and browser profiles.
- GnuPG: use `gpg` normally (sign, verify, encrypt, decrypt, list), but never
  name `~/.gnupg` in a command, export secret keys, or stop, reload or drive
  the gpg-agent (`gpg-connect-agent` only for `updatestartuptty`/`getinfo`).
- Only modify files inside the project directory, `/tmp/claude`, the session
  scratchpad (`/tmp/claude-<uid>/…`), plan files (`~/.claude/plans/*.md`),
  auto memory (`~/.claude/projects/<project>/memory/*.md`) and, outside the
  strict policy, Claude's `settings.json` (user or project scope). Never
  touch shell startup files (`.bashrc`, `.profile`, …), autostart entries,
  systemd user units, `~/.local/bin`, `~/.local/share/claude`, git hooks or
  `.git/config`, `.claude/settings.local.json`, `/etc/claude-code` or
  `/opt/claude-guard`.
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
of operating against a remote.

## Sandboxed sessions (`CLAUDE_GUARDED=1`)

A session started with `claude-guarded` runs inside a bubblewrap sandbox:
the home is an empty tmpfs (only what the user's config mounts is there),
`/run` and the host home are hidden, `/tmp` is private, `.git` is usually
read-only and the environment holds only what the user passed. Missing
files, tools or variables are the sandbox's design, not a fault to work
around: say what is missing and how the user can add it (`mount.ro=`,
`env.pass=` or the env file in `~/.config/claude-guard/`). Updates, plugins
and logins (`claude update`, `claude plugin`, `/login`) belong outside the
sandbox.

## Tool usage

The hooks read a command the way the shell splits it and judge the program
each part runs and the files it names: a word in a commit message, a heredoc
body written to a file or a `grep` pattern is text. In strict mode the
vendored rules also match words anywhere in the command, so there never
write the word for the root privilege tool; say "privilege escalation"
instead. Avoid dumping the environment. If a rule blocks a legitimate task,
tell the user instead of working around it.
