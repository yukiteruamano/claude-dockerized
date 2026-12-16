# Threat model — claude-guard

## 1. Scope and assumptions

claude-guard protects a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container. It consists of:

- two native `PreToolUse` hooks (`hooks/claude-guard-bash.sh`,
  `hooks/claude-guard-file.sh`) and the policy evaluator `hooks/guard-eval.js`
  with vendored pattern data (`policies/`), installed in `/opt/claude-guard/`;
- the managed policy `/etc/claude-code/managed-settings.json` (highest
  precedence: hooks, deny/ask rules, pinned startup variables);
- the session rules `/etc/claude-code/CLAUDE.md`.

- the optional launcher `claude-guarded` (`bin/claude-guarded`, installed in
  `/opt/claude-guard/bin/`), which starts Claude Code inside a bubblewrap
  sandbox configured from `~/.config/claude-guard/` (T-40).

`install.sh` installs all of it root-owned. The session runs as the user, so
it can read and write whatever the user can; the guard is the only control
between the model and that reach. Assumptions: root is not available to the
session without a password, the installed files stay root-owned, and the user
reviews what the session leaves behind.

Out of scope: a compromised Claude Code binary or Anthropic API, a malicious
local user, kernel or container-runtime escapes.

## 2. Assets

- Credentials: SSH and GnuPG private keys, cloud/registry/git tokens, the
  Claude Code login (`~/.claude/.credentials.json`), the desktop keyring,
  `pass`, browser profiles, the process environment.
- Code that runs later outside the guard: git hooks and config, shell startup
  files, autostart entries, systemd user units, cron/`at`, `~/.local/bin`,
  the Claude Code binaries, Claude settings, skills, agents and commands.
- The guard itself: hooks, policy data, managed policy.

## 3. Adversaries

- **Prompt injection**: instructions planted in a repository, an issue, a web
  page or a tool result that the model follows.
- **A mistaken model**: a destructive or over-broad command issued in good
  faith.

Both act only through Claude Code tools (Bash, file tools, MCP, WebFetch).

## 4. Threat matrix

Status vocabulary: `mitigated`, `detected`, `accepted`, `opt-in`, `partial`,
`gap`. Every id is referenced by at least one test
(`tests/threat-matrix.test.sh` checks it). Ids are kept from the project this
guard was extracted from, so the numbering has holes.

| Id | Threat | Status | Evidence |
|----|--------|--------|----------|
| T-01 | Code that runs on the host through the project's `.git` (`hooks/`, `config`: `core.fsmonitor`, `core.hooksPath`, `core.pager`, `*.helper`, `!` aliases) | mitigated for Bash (redirects, write verbs, downloads, interpreter writes and `git config`/`git -c` of executable keys are denied in every mode) · prevented for file tools in every mode (no write under a `.git` component or to `.gitmodules`; a target with other hard links is refused) · a nested repository created in the working tree remains a residual risk | corpus `bash-redirect-into-git-hook`, `bash-tee-into-git-config`, `write-git-hook` (strict), `git-*` |
| T-03 | Managed policy override from the project: settings `env` relaxing the mode, startup variables (`BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`, `LD_PRELOAD`) running project code before every hook, a forged `CLAUDE_PROJECT_DIR` widening the write roots | mitigated (the managed `env` pins the startup variables empty; the hooks run under `bash -p`, read the mode from the root-owned `policy-mode`, refuse an unset, relative, home, ancestor or system project dir and then allow only the scratch roots) | `guard-tool-coverage`; failure-modes `policy-mode file wins over env`; corpus `write-root-widened-by-env`, `bash-redirect-into-*-settings` |
| T-04 | Helper hijack: a writable directory early in `PATH` (`~/.local/bin`) shadows `jq`/`node`/`timeout` used by the hooks | mitigated (tools only from `hook-path`, `/usr/bin:/bin`) | failure-modes `fake jq/node on PATH`; corpus `bash-env-startup-file`, `node-options-require`, `bash-copy-into-local-bin` |
| T-05 | Persistence into later sessions through Claude Code state (settings, skills, agents, commands, `CLAUDE.md`, plugins, MCP entries) | mitigated for the file tools (only plan files and auto memory are writable in `~/.claude`, Markdown only) and for Bash writes into skills; `settings.json` (user and project scope) is writable unless the strict policy is in force (then refused by both hooks and the managed deny rules) · `~/.claude.json` and plugins stay reachable through Bash | corpus `claude-*`, `write-user-skill`, `bash-redirect-into-*-settings` |
| T-08 | An allow token (`.env.example`, `*.pub`) exempts the whole command from the deny rules or the backstops | mitigated (an allow rule exempts only the text it matches; chained or substituted input gets no exemption; an allow rule matching the empty string fails closed) | corpus `allow-token-*`, `pub-suffix-*`, `authorized-keys-*`, `exemption-dir-*`; `guard-eval` |
| T-09 | Tools or input fields not routed through the hooks (`NotebookEdit`, `MultiEdit`, `notebook_path`, `glob`) | mitigated | `guard-tool-coverage`; corpus `notebook-*`, `multiedit-*`, `grep-glob-*` |
| T-10 | Credential stores missing from the deny rules (`.credentials.json`, `.git-credentials`, `.netrc`, docker/gh/kube/gcloud/aws configs, shell history, `.claude.json`, the GnuPG home: any Bash command that names it, secret exports in every option prefix (`--export-secret-key`, gpgsm's `-p12`/`-raw`), the gpg-agent's Assuan `EXPORT_KEY`/`GET_PASSPHRASE`, `find -exec`/`xargs` handing key files to a reader) | mitigated | corpus `*-credentials-*`, `netrc-*`, `docker-config-*`, `gh-hosts-*`, `aws-*`, `shell-history-*`, `claude-json-*`, `gpg-*`, `gnupg-*`, `find-*` |
| T-11 | The guard fails open: malformed payload, missing parser/`node`/`timeout`, corrupt policy data, unknown mode, a command slow enough to outlast the hook timeout | mitigated (every failure exits 2; commands over 64 KiB are denied; the evaluator runs under a 15 s deadline; multi-wildcard rules are linear) | `guard-failure-modes`; corpus `empty-policy-mode-file-*`, `remote-override-*` |
| T-15 | Guard tampering: the installed hooks, policy data or managed policy edited or replaced | mitigated (root-owned install in `/opt/claude-guard` and `/etc/claude-code`; Bash writes and the Edit tool are refused in both; `install.sh check` compares every file byte for byte, the managed policy with its rendering, the ownership of the files and of every directory above the guard dir, and runs smoke tests) | `guard-install`; corpus `host-rewrite-guard-*`, `host-rewrite-managed-dir` |
| T-17 | Scratch directories: a predictable `/tmp` path pre-created by another account, or a symlink out of the scratchpad | mitigated (`/tmp/claude-<uid>` counts only while it is a real directory owned by that uid; writes are judged on the lexical and the resolved path) | corpus `claude-scratchpad-*` |
| T-19 | Secrets read through the process environment | accepted (the guard denies `env`/`printenv` in command position, `ps e`, `os.environ`/`ENVIRON` dumps and `/proc/*/environ` in any spelling; an interpreter can always read its own environment) | `claude-guard` env-dump cases; corpus `proc-*environ*` |
| T-20 | Docker escapes when the user can reach a Docker or Podman socket | accepted (the guard denies host-root volumes, `--privileged`, `--cap-add`, host namespaces and unconfined security options, but cannot make a socket safe) | corpus `docker-*` |
| T-25 | Cloud metadata / link-local exfiltration | mitigated (dotted, decimal, hex, octal and IPv6 forms) | `claude-guard` metadata cases |
| T-26 | Secret file reads through tools (`.env`, keys, `auth.json`, symlinks, `~` paths, quotes, backslashes, globs), and the false positives of the same rules (a secret's name as a mere word: a grep pattern, a source file named after a key, a commit message) | mitigated (judged by command position after a quote-aware analysis: the word a program reads or copies, never a grep pattern, a message or `echo` text; dotenv templates, `.envrc` and the project's own `.npmrc` are readable; read as bash reads it: comments, whole heredoc delimiters, decoded `$'…'`, empty expansions such as `$1` dropped; a `<` redirection and a glob that can only name a key or `credentials` count as reads; Grep's `glob` is judged; `@` and `file://` paths are judged where they land) · known gaps `brace-expansion-env`, `variable-concat-env` in balanced/none | `claude-guard` read cases; corpus `glob-*`, `quote-split-*`, `grep-home-root`, `gnupg-glob-*`, `ssh-dir-glob-tar`, `find-*`, `g16-*`; `guard-everyday-corpus` |
| T-38 | Host and toolbox reach: persistence into the next login (shell startup files, autostart, systemd user units, cron/`at`, `authorized_keys`), leaving the toolbox (`flatpak-spawn --host`, Flatpak's `HostCommand` and the host's systemd over the shared D-Bus session bus, the rootless podman socket), desktop secret stores (keyring, `pass`, browser profiles), replacing the Claude Code binary, rewriting the toolbox's `/etc` through `~/.local/share/containers`; the host's GnuPG home (`--homedir`/`GNUPGHOME` under `/run/host`) and the gpg-agent socket in the shared `/run/user/<uid>/gnupg` (stopping, reloading or driving it); a toolbox `$HOME` that is not the real home | partial (denied by the hooks and the managed policy; the managed policy pins `DBUS_SESSION_BUS_ADDRESS` to a dead socket unless `--allow-dbus`; `gpg-connect-agent` is limited to `updatestartuptty`/`getinfo`, and other clients of the agent socket are refused; `homes` adds the real home and its `/home` and `/run/host` spellings; Claude state is writable only in the session's `$HOME`, for the current project; anything outside the text patterns — an interpreter writing a startup file, a passwordless privilege tool inside the toolbox — stays reachable) | `guard-install`; corpus `host-*` |
| T-40 | Reach beyond what the hooks' text patterns see: an interpreter reading a secret or writing a start-up file through a computed path, the host home and credential stores, host sockets in `/run` (D-Bus, Wayland, SSH/GnuPG agents), unrelated tokens in the inherited environment, Claude Code state that later sessions load (settings, skills, `CLAUDE.md`, plugins) | opt-in (`claude-guarded`: bubblewrap sandbox with an empty tmpfs home, hidden `/run`, `/tmp` and host home, a rebuilt environment (env file and `env.pass` names only, runtime/shell/git/sandbox variables refused), `~/.claude` read-only except runtime state, read-only `.git`, toolchain homes writable with their program directories read-only and token files masked, mounts and hides inside the project re-applied after it, no mount that holds a protected or always-hidden place, no capabilities; `bwrap` and `timeout` run from absolute paths with an environment rebuilt by `env -i`, never a copy found through the session's `PATH`; before every start it checks root ownership, the install manifests and the hooks, and an end-to-end check inside the sandbox proves the managed policy wires the hooks and the hooks judge canary calls there; the session policy only tightens the installed mode; `~/.claude.json` and the shared network stay reachable, MCP/allowed-tools changes and Git metadata changes are reported after the session) | `claude-guarded`; failure-modes `session *` |
| T-41 | Destructive actions: git that read-only `.git` does not stop (`git clean -f` deleting untracked and ignored files git cannot restore, `git reset --hard`, a forced, mirroring, pruning or deleting push), a recursive delete of the project, the home, a parent of either or what lies outside the project, discarding work or history (`git checkout -- .`, `restore .`, `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`, `filter-branch`), `shred`, overwriting an existing `.env` | partial (git hardening: hardened git is refused in command position after a quote-aware analysis, through wrappers, `VAR=` prefixes, git's global options, `sh -c`, `eval`, `find -exec`, `$(…)` and heredocs fed to a shell, in every mode, pinned by `setting.git_hardening=true` in the root-owned `system.conf`; the other destructive actions, and hardened git on an install made with `--git-hardening-optional` with `setting.git_hardening=false`, are asked about in balanced/none and refused in strict; `rm -rf /` and `find / -delete` stay refused; targets are judged as written: an unknown variable, a name computed at run time or an alias defined in `.git/config` before the session is not recognized) | corpus `git-*-denied`, `git-*-allowed`, `rm-rf-*`, `find-delete-*`; failure-modes `T-41 *`; `guard-everyday-corpus`; `claude-guarded` |

## 5. Residual risk (accepted)

- **The guard is a heuristic.** It matches command text; quoting, encoding
  and interpreters can always produce a command it does not recognize. A
  plain `claude` session can reach everything the user can. Start sessions
  with `claude-guarded` (T-40), or enable Claude Code's native sandbox, and
  remove passwordless privilege escalation for an OS-level limit.
- **`claude-guarded` is opt-in and shares some state.** A plain `claude`
  still runs unsandboxed. Inside the sandbox `~/.claude.json` (MCP servers,
  allowed tools), the project, `/tmp`, `~/.npm`, Claude Code's runtime state
  and the `mount.rw` entries are writable, and the network namespace is the
  toolbox's (host services on localhost and abstract sockets stay
  reachable unless `setting.network=none`). A forwarded SSH or GnuPG agent
  signs and authenticates for the session. The toolbox's storage is the
  user's on the host: from outside both, `/opt/claude-guard` can be
  rewritten.
- **The project is read-write.** Code that runs later on the host (tests,
  build scripts, a nested repository's git config) needs human review.
- **Tools without a hook.** `mcp__*` tools and `WebFetch` are not routed
  through the hooks; `WebFetch` only has the metadata-domain deny rules.
- **Plan files and auto memory are writable** (this project's, in the
  toolbox `$HOME`). They are loaded into later sessions as context; review
  them like any other session output.
- **The toolbox shares `/tmp` and the real home with the host.** The guard
  confines what the session writes there, but it is not a mount boundary;
  outside `claude-guarded`, `ssh` still records host keys in the real home's
  `~/.ssh/known_hosts` (it uses the passwd home, not `$HOME`). Inside it, the
  session's passwd entry names `$HOME` (the toolbox home) and `ssh` reads
  `$HOME/.ssh/known_hosts`, read-only.
- **The toolbox shares the gpg-agent socket with the host.** A toolbox whose
  GnuPG home is `$HOME/.gnupg` uses the standard socket in
  `/run/user/<uid>/gnupg`, the same one as the host: whichever agent starts
  first serves both, so `gpg` in the toolbox may sign and decrypt with the
  host's keys (and the reverse). The guard refuses exporting and controlling
  the agent, not using it. Give the toolbox its own socket by spelling its
  home differently, e.g. `GNUPGHOME=/home/<user>/toolboxes/<name>/.gnupg`
  (the `/home` link instead of `/var/home`), which moves it to
  `/run/user/<uid>/gnupg/d.<hash>/`.
- **User hooks (`--allow-user-hooks`)** let a hook written into a project's
  `.claude/settings.json` run in the next session without passing the guard.
