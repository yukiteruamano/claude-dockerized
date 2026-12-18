# Threat model — claude-guard

## 1. Scope and assumptions

claude-guard protects a Claude Code installed with the native installer on a
Linux host or inside a toolbox/distrobox container. It consists of:

- two native `PreToolUse` hooks (`hooks/claude-guard-bash.sh`,
  `hooks/claude-guard-file.sh`), their shared verdict and audit-log helpers
  (`hooks/guard-log.sh`), the policy evaluator `hooks/guard-eval.js` with
  vendored pattern data (`policies/`) and the audit-log reader
  `hooks/guard-audit.js`, installed in `/opt/claude-guard/`;
- the managed policy `/etc/claude-code/managed-settings.json` (highest
  precedence: hooks with `onFailure: block`, deny rules, pinned startup
  variables; the questions are the hooks', no managed ask rule repeats them);
- the session rules `/etc/claude-code/CLAUDE.md`;
- the optional launcher `claude-guarded` (`bin/claude-guarded`, installed in
  `/opt/claude-guard/bin/`), which starts Claude Code inside a bubblewrap
  sandbox configured from `~/.config/claude-guard/` (T-40).

`install.sh` installs all of it root-owned: it runs as the user, renders and
self-tests a stage, and hands it to `install-system.sh`, the only code that
runs as root, which copies a closed list of files and swaps the guard
directory in (R-27). The session runs as the user, so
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
| T-01 | Code that runs on the host through the project's `.git` (`hooks/`, `config`: `core.fsmonitor`, `core.hooksPath`, `core.pager`, `*.helper`, `!` aliases) | mitigated for Bash (redirects, write verbs, downloads, interpreter writes and `git config`/`git -c` of executable keys are denied in every mode) · mitigated for file tools in every mode (no write under a `.git` component or to `.gitmodules`; a target with other hard links is refused) · a nested repository created in the working tree remains a residual risk | corpus `bash-redirect-into-git-hook`, `bash-tee-into-git-config`, `write-git-hook`, `git-*` |
| T-03 | Managed policy override from the project: settings `env` relaxing the mode, startup variables (`BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`, `LD_PRELOAD`) running project code before every hook, a forged `CLAUDE_PROJECT_DIR` widening the write roots | mitigated (the managed `env` pins the startup variables empty; the hooks run under `bash -p`, read the mode from the root-owned `policy-mode`, refuse an unset, relative, home, ancestor or system project dir and then allow only the scratch roots; a project MCP server (`.mcp.json` written by a file tool or from Bash, `claude mcp add`) and `settings.json` are asked about in balanced/none and refused in strict: both run commands or change permissions in the next session) | `guard-tool-coverage`; failure-modes `policy-mode file wins over env`; corpus `write-root-widened-by-env`, `bash-redirect-into-*-settings`, `bash-redirect-into-mcp-json`, `write-project-mcp-json-asks`, `claude-mcp-*` |
| T-04 | Helper hijack: a writable directory early in `PATH` (`~/.local/bin`) shadows `jq`/`node`/`timeout` used by the hooks | mitigated (tools only from `hook-path`, `/usr/bin:/bin`; the launcher runs with that `PATH` too, and its synthetic gitconfig ignores the caller's git variables, so a project `.envrc` chooses neither its helpers nor the file it copies as the global git ignore file) | failure-modes `fake jq/node on PATH`; `claude-guarded` `T-04 *`; corpus `bash-env-startup-file`, `node-options-require`, `bash-copy-into-local-bin` |
| T-05 | Persistence into later sessions through Claude Code state (settings, skills, agents, commands, `CLAUDE.md`, plugins, MCP entries) | mitigated for the file tools (in `~/.claude` only plan files and auto memory are writable, Markdown only, and `settings.json` after a question outside strict) and for Bash writes into what later sessions load from `~/.claude` (skills, `CLAUDE.md`, commands, agents, hooks, rules, output styles, workflows, plugins, key bindings) and links planted inside `~/.claude` (`ln -s .. ~/.claude/projects/up`); the project's `.claude/commands`, `agents`, `skills` and `workflows` are asked about by both hooks (refused in strict; `skills` since bash 25) and `claude update`/`plugin`/`--bare` are refused (bash 24 / file 18); `settings.json` (user and project scope) is asked about in balanced/none by both hooks and refused in strict (also by the managed deny rules) · `~/.claude.json` stays reachable through Bash (`claude-guarded` reports the MCP servers and allowed tools a session added) | corpus `claude-*`, `write-user-skill`, `bash-append-user-claude-md`, `bash-copy-user-command`, `bash-tee-user-agent`, `bash-move-user-hook`, `s12a-symlink-*`, `audit-project-skill-*`, `audit-home-skill-*` (the settings writes are T-03's evidence) |
| T-08 | An allow token (`.env.example`, `*.pub`) exempts the whole command from the deny rules or the backstops | mitigated (an allow rule exempts only the text it matches; chained or substituted input gets no exemption; an allow rule matching the empty string fails closed) | corpus `allow-token-*`, `pub-suffix-*`, `authorized-keys-*`, `exemption-dir-*`; `guard-eval` |
| T-09 | Tools or input fields not routed through the hooks (`NotebookEdit`, `MultiEdit`, `notebook_path`, `glob`), and tools that take local paths in fields of their own: `LSP`, `Artifact`, `WebFetch`, every MCP tool (`mcp__*`) | mitigated for the file tools · mitigated for local paths handed to the other tools (the file hook's matcher covers them; every string of the input shaped like a local path, wherever it sits, is judged as a read: a secret is refused in every mode, a path outside the project that exists on this machine and git metadata are asked about in every mode (not for LSP, which only reads), more than 64 paths in one call are refused; a tool name the hook does not know is judged as a file tool) · an MCP tool's other values (bash 24 / file 18, as Pi guard 22): a value under a command-like key, or any value of a tool whose name says it executes, is judged by the Bash hook; a short value naming a dotenv file is refused; a tool whose name says it deletes is asked about (refused in strict); prose and payload keys (`body`, `thought`, `data`) are not judged, and what a server does with the rest is not known: balanced relies on Claude Code's own permission prompt, strict asks about every such call | `guard-tool-coverage`; failure-modes `T-09 *`; corpus `notebook-*`, `multiedit-*`, `grep-glob-*`, `lsp-*`, `artifact-*`, `mcp-*`, `unknown-tool-*`, `webfetch-*`, `l2-mcp-*` |
| T-10 | Credential stores missing from the deny rules (`.credentials.json`, `.git-credentials`, `.netrc`, docker/gh/kube/gcloud/aws configs, shell history, `.claude.json`, the GnuPG home: any Bash command that names it, secret exports in every option prefix (`--export-secret-key`, gpgsm's `-p12`/`-raw`), the gpg-agent's Assuan `EXPORT_KEY`/`GET_PASSPHRASE`, `find -exec`/`xargs` handing key files to a reader) | mitigated | corpus `*-credentials-*`, `netrc-*`, `docker-config-*`, `gh-hosts-*`, `aws-*`, `shell-history-*`, `claude-json-*`, `gpg-*`, `gnupg-*`, `read-known-hosts-refused`, `read-ssh-config-refused` |
| T-11 | The guard fails open: malformed payload, missing parser/`node`/`timeout`, corrupt policy data, unknown mode, a command slow enough to outlast the hook timeout, a hook killed or stopped before it answers | mitigated (every failure exits 2, and an exit 0 that is not the end of the judgment is turned into 2; an unknown policy mode is read as strict; commands over 64 KiB are denied; the evaluator runs under a 15 s deadline; multi-wildcard rules are linear; both matchers carry `onFailure: block`, so a hook that is killed, crashes or times out refuses the call instead of letting it through, and the template does not render without it; commands that stop the guard's own processes (`pkill`/`killall`/`kill $(pgrep …)` on `claude-guard`, `guard-eval`) are refused; a log that cannot be written changes no verdict) | `guard-failure-modes`; `guard-tool-coverage`; `guard-audit`; corpus `empty-policy-mode-file-*`, `remote-override-*`, `guard-process-*` |
| T-15 | Guard tampering: the installed hooks, policy data or managed policy edited or replaced | mitigated (root-owned install in `/opt/claude-guard` and `/etc/claude-code`, written by a root step that copies only a closed list of files, checks the configuration files and writes the manifests itself; Bash writes and the Edit tool are refused in both; `install.sh check` compares every file byte for byte, the managed policy with its rendering, the ownership of the files and of every directory above the guard dir, and runs smoke tests; every refusal and every question is written to an audit log, `~/.local/state/claude-guard/audit.jsonl` of a home `install.sh` recorded, with the rule that decided, credentials redacted and file content never included; the session cannot write the log through Bash or the file tools, and a symlinked log or log directory is never followed) · detected, not prevented, where the session runs code of its own: an interpreter can still append to or truncate a log its own user owns | `guard-install`; `guard-audit`; `claude-guarded`; corpus `host-rewrite-guard-*`, `audit-log-*`, `s12a-*-audit-log`, `l2-write-launcher-config`, `host-rewrite-managed-dir` |
| T-17 | Scratch directories: a predictable `/tmp` path pre-created by another account, or a symlink out of the scratchpad | mitigated (`/tmp/claude-<uid>` counts only while it is a real directory owned by that uid; writes are judged on the lexical and the resolved path) | corpus `claude-scratchpad-*` |
| T-19 | Secrets read through the process environment | accepted (the guard denies `env`/`printenv` in command position, `ps e`, `os.environ`/`ENVIRON`/`process.env`/`Bun.env` dumps, `jq -n env`, `systemctl show-environment`, `/proc/*/environ` in any spelling, a credential printed by name (`echo "$GITHUB_TOKEN"`, `print(os.environ["GITHUB_TOKEN"])`) and one a program hands out (`gh auth token`, `gcloud auth print-access-token`, `kubectl config view --raw`) when printed; an interpreter can always read its own environment) | `claude-guard` env-dump cases; corpus `proc-*environ*`, `env-dump-*`, `secret-print-*`, `r22-*`, `l2-env-*`, `l2-kubectl-*`, `l2-oc-*` |
| T-20 | Docker escapes when the user can reach a Docker or Podman socket | accepted (the guard denies, for `docker`, `podman` and `nerdctl`, host-root volumes, `--privileged`, `--cap-add`, host namespaces, unconfined security options, the engine's socket handed to a container, host devices other than `/dev/fuse`, `/dev/kvm`, `/dev/dri` and `/dev/net/tun`, `podman`/`buildah unshare` and the rootless container storage, but cannot make a socket safe) | corpus `docker-*`, `s12a-docker-*`, `s12a-podman-*`, `s12a-buildah-*`, `s12a-nerdctl-*`, `s12a-container-storage` |
| T-25 | Cloud metadata / link-local exfiltration | mitigated (dotted, decimal, hex, octal and IPv6 forms; the file hook judges a WebFetch URL the same way) | `claude-guard` metadata cases; corpus `s12a-webfetch-*` |
| T-26 | Secret file reads through tools (`.env`, keys, `auth.json`, symlinks, `~` paths, quotes, backslashes, globs), and the false positives of the same rules (a secret's name as a mere word: a grep pattern, a source file named after a key, a commit message) | partial (judged by command position after a quote-aware analysis: the word a program reads or copies, never a grep pattern, a message or `echo` text; the text rules and the vendored tool rules judge the command without its data words (a grep pattern, a commit, tag or stash message, text echoed or here-documented into a file), and a data word exempts only itself: piped to a shell, expanded, or next to another command it is code again (T-08); dotenv templates, `.envrc` and the project's own `.npmrc` are readable; read as bash reads it: comments, whole heredoc delimiters, decoded `$'…'`, empty expansions such as `$1` dropped; a `<` redirection and a glob that can only name a key or `credentials` count as reads; Grep's `glob` is judged; `@` and `file://` paths are judged where they land; brace lists are expanded one level for the text rules; text written to a file is judged when the same command runs that file or reads names from it; wrappers that run their arguments (`flock`, `strace`, `bwrap`, `tmux`, `script -c`, …) are seen through; bash 24 / file 18: a dotenv file by any name, `.prod.env`, `*.env`, `pro[d].env`, `-F f=@prod.env`, a quoted name in inline code, while gh titles and bodies, `find -name '.env*'` that only lists and text appended to a file are data) · known gaps `brace-expansion-env`, `variable-concat-env` in balanced/none | `claude-guard` read cases; corpus `glob-*`, `quote-split-*`, `grep-home-root`, `gnupg-glob-*`, `ssh-dir-glob-tar`, `find-*`, `g16-*`, `data-*`, `r11-*`, `r12-*`, `r24-*`, `s12a-*`, `dotenv-*`, `l2-*`; `guard-everyday-corpus`; `guard-shared-corpus` |
| T-38 | Host and toolbox reach: persistence into the next login (shell startup files, autostart, systemd user units, cron/`at`, `authorized_keys`), leaving the toolbox (`flatpak-spawn --host`, Flatpak's `HostCommand` and the host's systemd over the shared D-Bus session bus, the rootless podman socket), desktop secret stores (keyring, `pass`, browser profiles), replacing the Claude Code binary, rewriting the toolbox's `/etc` through `~/.local/share/containers`; the host's GnuPG home (`--homedir`/`GNUPGHOME` under `/run/host`) and the gpg-agent socket in the shared `/run/user/<uid>/gnupg` (stopping, reloading or driving it); a toolbox `$HOME` that is not the real home | partial (denied by the hooks and the managed policy; `crontab` is judged where it runs: only listing (`-l`) passes, and a listing next to an install, a pipe into it, a nested shell or a name the analysis cannot read is refused; the managed policy pins `DBUS_SESSION_BUS_ADDRESS` to a dead socket unless `--allow-dbus`; `gpg-connect-agent` is limited to `updatestartuptty`/`getinfo`, and other clients of the agent socket are refused; `homes` adds the real home and its `/home` and `/run/host` spellings, and the Bash hook reads every home listed there as a home wherever it lives; the D-Bus clients (`dbus-send`, `busctl`, `gdbus`, `qdbus`, `dbus-monitor`), the global git hooks dir and the file tools' reads under `/run/host` and `/run/user` are refused (a toolbox's `/etc/hosts` and the other files it links there stay readable); the guard dir is protected wherever `--prefix` put it; Claude state is writable only in the session's `$HOME`, for the current project; anything outside the text patterns — an interpreter writing a startup file, a passwordless privilege tool inside the toolbox — stays reachable) | `guard-install`; corpus `host-*`, `crontab-*`, `s12a-dbus-*`, `s12a-busctl-*`, `s12a-read-run-host`, `l2-redirect-*`, `l2-rm-pi-package-config`; failure-modes `R-14 *` |
| T-40 | Reach beyond what the hooks' text patterns see: an interpreter reading a secret or writing a start-up file through a computed path, the host home and credential stores, host sockets in `/run` (D-Bus, Wayland, SSH/GnuPG agents), unrelated tokens in the inherited environment, Claude Code state that later sessions load (settings, skills, `CLAUDE.md`, plugins) | opt-in (`claude-guarded`: bubblewrap sandbox with an empty tmpfs home, hidden `/run`, `/tmp` and host home, a rebuilt environment (env file and `env.pass` names only, runtime/shell/git/sandbox variables refused), `~/.claude` read-only except runtime state, read-only `.git`, toolchain homes read-only with their download directories following `setting.cache` (`setting.tool_homes`) and token files masked, `~/.config` hidden but for the `config.ro`/`config.rw` directories, the project's dotenv files masked (they read as empty; `setting.dotenv=env` hands the variables of `.env` to the session instead, `visible` leaves them to the hooks), `hide=` of a file masking it, `~/.local/state/claude-guard` as the only writable part of `~/.local/state`, mounts and hides inside the project re-applied after it, no mount that holds a protected or always-hidden place, no capabilities; `bwrap` and `timeout` run from absolute paths with an environment rebuilt by `env -i`, never a copy found through the session's `PATH`; before every start it checks root ownership, the install manifests and the hooks, and an end-to-end check inside the sandbox proves the managed policy wires the hooks and the hooks judge canary calls there; the session policy only tightens the installed mode; `HOME` must be the passwd home or a recorded one and the config is read only from `~/.config/claude-guard`, owned by the user, so a project's `.envrc` cannot hand the launcher a config of its own; `~/.claude.json` and the shared network stay reachable, MCP/allowed-tools changes, `settings.json` keys that run commands or grant permissions and Git metadata changes are reported after the session, also after a closed terminal (kept for the next start)) | `claude-guarded` (`R-9`, `R-19` cases); failure-modes `session *` |
| T-41 | Destructive actions: git that read-only `.git` does not stop (`git clean -f` deleting untracked and ignored files git cannot restore, `git reset --hard`, a forced, mirroring, pruning or deleting push), a recursive delete of the project, the home, a parent of either or what lies outside the project, discarding work or history (`git checkout -- .`, `restore .`, `stash clear`, `branch -D`, `reflog expire`, `gc --prune=now`, `filter-branch`), `shred`, overwriting an existing `.env`, pruning containers and volumes (`docker`/`podman system prune`, `system reset`, `volume prune`), rewriting history with `git rebase` | partial (git hardening: hardened git is refused in command position after a quote-aware analysis, through wrappers, `VAR=` prefixes, git's global options, `sh -c`, `eval`, `find -exec`, `$(…)` and heredocs fed to a shell, in every mode, pinned by `setting.git_hardening=true` in the root-owned `system.conf`; the other destructive actions, and hardened git on an install made with `--git-hardening-optional` with `setting.git_hardening=false`, are asked about in balanced/none and refused in strict (`git rebase` is asked about in every mode, `--continue`/`--abort`/`--skip` pass); the hooks put these questions themselves, so the managed policy carries no ask rule and `rm -rf node_modules` prompts nobody; `rm -rf /` and `find / -delete` stay refused; targets are judged as written: an unknown variable, a name computed at run time or an alias defined in `.git/config` before the session is not recognized) | corpus `git-*-denied`, `git-*-allowed`, `git-rebase-*`, `rm-rf-*`, `find-delete-*`, `docker-system-prune-asks`, `podman-system-reset-asks`, `audit-git-push-still-asked`; failure-modes `T-41 *`; `guard-everyday-corpus`; `claude-guarded` |
| T-42 | An untrusted repository (the strict policy): local data sent out of the machine (a request body, form or file with `curl`/`wget`, a URL built from an expansion, `nc`-like clients fed from a file or a pipe, `scp`/`rsync`/`rclone`/cloud CLIs with a remote destination, `gh gist create`, `wget2 --post-file`, `wcurl` with sending curl options, `svn commit`/`import`, inline interpreter code that sends a request body to a remote host, a network client sending a credential program's output), code from the network run unseen (a download piped into a shell), and everything else a planted instruction can ask for | partial (strict refuses what balanced refuses, the destructive catalog and the uploads it recognizes: by command position, through nested shells and a program or option named by an expansion, with the vendored upload rules as a backstop outside data words; a request to this machine (`localhost`) is no upload; everything it does not refuse is asked about, command by command and write by write, with the vendored rule that matched as the reason, and `disableBypassPermissionsMode` plus the hook's own `ask` leave no mode that skips the question; reads, searches and code intelligence stay free unless they name a secret, as do the scratch directories, plan files and auto memory; balanced and none keep remote flows open and ask before a download is piped into a shell or an interpreter) · the upload catalog is a heuristic: an interpreter or a tool it does not list is asked about, not refused | corpus `upload-*`, `download-*`, `strict-*`, `rsync-pull-asked`, `scp-pull-asked`, `s11-*`, `l2-bearer-token-upload`, `audit-strict-upload-*`; `guard-eval`; `guard-install`; `claude-guarded` |
| T-53 | The project's dotenv files read by a program the hooks do not see (a dotenv loader in the code under test, a build script, a test runner), anywhere in the tree and under any spelling (`.env.local`, `.env-prod`, `.env_local`, `prod.env`) | mitigated under `claude-guarded` (every dotenv file of the tree, down to `DOTENV_SCAN_DEPTH`, is an empty read-only file in the sandbox; templates, `.envrc` and `.envoy.yaml` stay readable; `setting.dotenv=env` hands `.env`'s variables to the session without the file, minus the names that steer the runtime) · partial in a plain `claude` session: the hooks refuse a command that names the file (T-26), not a program that opens it by itself | `claude-guarded` `T-53` and dotenv cases (the hooks' own dotenv reads are T-26) |
| T-54 | The guard aimed at the wrong home: `$HOME` moved by settings `env` or by a project's `.envrc`, a toolbox home the install did not record (no audit log, its other spellings unknown), a home inside the project | mitigated (the hooks judge `~` and every home listed in the root-owned `homes` whatever `$HOME` says, and log only to a recorded home; `install.sh` runs as the user from the toolbox, so its `$HOME` is recorded (R-13); the launcher refuses a `$HOME` that is neither the passwd home nor recorded, or a relative one, before it reads any config, and its diagnostics warn about a home the install did not record) | `guard-audit` `T-54`; `claude-guarded` `T-54 R-9`, `T-54 R-13` |
| T-55 | The audit log as a target or a blind spot: a session rewriting, truncating or redirecting it (a planted symlink), a verdict that changes because the log cannot be written, a refusal or a question that leaves no line | mitigated (one line per refusal and per question, written through `guard-log.sh` by both hooks; never through a symlink, only into a private directory and a file of the user's own; a log that cannot be written changes no verdict; Bash writes to it are refused and the sandbox binds only its directory) · detected, not prevented, for code the session runs itself (T-15): it is the user's file, for tuning, not forensics | `guard-audit` (`T-55`, `T-11`); `claude-guarded` `T-15` |
| T-58 | Writes outside the project: the file tools through `../`, an absolute path, a symlink out of the project or another account's `/tmp` path; Bash writes to system or home files | mitigated for the file tools (only the project, `/tmp/claude`, the session scratchpad, plan files and auto memory, judged on the lexical and the resolved path) · partial for Bash in a plain session (the start-up files, credential stores, Claude state and the guard are refused by name; a write elsewhere is judged as written) · under `claude-guarded` the home is an empty tmpfs and only the project and the listed mounts are writable | `claude-guard` (writes confined, `T-58`); corpus `write-through-symlink-below-missing-dir`; `claude-guarded` (`T-40 the home is an empty tmpfs`) |

Pi's T-50 and T-51 (a process-wide hook for isolated subagents) have no
counterpart here: Claude Code runs the hooks in every subagent
([DIVERT D-2](../DIVERT.md)). Pi's T-52 (package settings as a key store)
and T-57 (settings that run commands) map to the asked or refused writes to
`settings.json`, `.mcp.json` and what later sessions load from `~/.claude`
(T-05, [DIVERT D-8](../DIVERT.md)). Pi's T-56 has no row here yet: L7
step 50 left it open, `[To be verified]` against Pi's matrix.

## 5. Residual risk (accepted)

- **The guard is a heuristic.** It matches command text; quoting, encoding
  and interpreters can always produce a command it does not recognize. A
  plain `claude` session can reach everything the user can. Start sessions
  with `claude-guarded` (T-40), or enable Claude Code's native sandbox, and
  remove passwordless privilege escalation for an OS-level limit.
- **Claude Code's own login is in reach** (R-1). The session needs its
  OAuth token (`~/.claude/.credentials.json`, mounted read-write so the
  token can be refreshed): the hooks refuse a tool that reads it, but any
  program the session runs (tests, `npm install` scripts, a build) can read
  it and, with the network open, send it out; so can the env file's
  secrets, which are in the environment. Only `setting.network=none` takes
  the channel away.
- **`claude-guarded` is opt-in and shares some state.** A plain `claude`
  still runs unsandboxed. Inside the sandbox `~/.claude.json` (MCP servers,
  allowed tools), the project, `/tmp`, `~/.npm`, Claude Code's runtime state
  and the `mount.rw` entries are writable, and the network namespace is the
  toolbox's (host services on localhost and abstract sockets stay
  reachable unless `setting.network=none`). A forwarded SSH or GnuPG agent
  signs and authenticates for the session. The toolbox's storage is the
  user's on the host: from outside both, `/opt/claude-guard` can be
  rewritten.
- **`~/.cache` is writable in the sandbox, toolchain homes on request.**
  With `setting.cache=persist` (the default below strict) `~/.cache` and
  `~/.npm` are the toolbox's: a wheel, a ccache object or a Go build
  artifact a session leaves there is used by a later build outside it.
  `setting.cache=session` (the default under strict) gives each session an
  empty directory of its own, deleted when it ends (left behind only by a
  launcher killed with SIGKILL, and then deleted at the next start); the
  cost is a cold cache every time. `mount.rw` entries persist in both modes.
  `mount.tool` homes are read-only by default (`setting.tool_homes`). With
  `setting.tool_homes=cache` (the default since L5) the directories the
  tool downloads into (Cargo's `registry/` and `git/`, Go's `pkg/mod`,
  Bun's `install/cache`, the pnpm store) follow `setting.cache`: under
  `persist` they carry the same risk as `~/.cache` (a crate source or a
  Go toolchain a session alters there is built or run later outside;
  R-6), under `session` (strict) they start empty and go with the
  session. `setting.tool_homes=ro` keeps them read-only too. With
  `setting.tool_homes=rw` the homes keep their `bin/`, start-up files and
  configuration read-only, but a toolchain or a package the session
  installs there (a rustup toolchain, a Go module's binary) runs later
  outside the sandbox too: that is what the setting means.
  `config.ro`/`config.rw` show one directory of `~/.config` by name, never
  one that holds logins or runs at login, never writable for git, shells,
  editors or package managers, with token files masked.
- **Dotenv masking goes by name.** The launcher masks and the hooks refuse
  `.env` with any suffix after `.`, `-` or `_` and any name ending in
  `.env` (`prod.env`); a secret file under another name (`secrets.yaml`,
  `config.local.json`) is an ordinary file to both: name it with `hide=`.
  A name with a template word (`.env.local.example`, `example.env`) is
  readable by design, so real values never belong in one.
- **Credentials a program hands out, printed in ways no rule knows.**
  `gh auth token`, `gcloud auth print-access-token`, `kubectl config view
  --raw`, password managers and the like are refused when printed (T-19),
  and interpreter code that prints a credential variable by name; a CLI the
  list does not know, a variable with another name, or code that encodes
  the value first is not recognized. The sandbox mounts none of those
  CLIs' credential stores; a plain `claude` session has what the user has.
- **Uploads in balanced.** Sending local data out (`curl -d @file`, `scp`,
  `rsync` to a remote) is refused as such only under strict: in balanced it
  is ordinary development (API calls, deploys). What balanced refuses is
  naming a secret on the way (a dotenv file, a key, a credential store, the
  home as a volume or a search root) and the few shapes the vendored set
  keeps (`curl -d "$VAR"`, `wget --post-data`/`--post-file`, a `wget` URL
  built from a variable, known webhook sites); a file of the project sent
  out is the user's to review.
- **The project is read-write.** Code that runs later on the host (tests,
  build scripts, a nested repository's git config) needs human review.
- **What an MCP server does.** `mcp__*` tools, `Artifact`, `LSP` and
  `WebFetch` go through the file hook, which judges the local paths in their
  input (T-09). The rest of the input (a query, a remote path, an id) and
  what the server does with it are not judged; an MCP server is a program
  the user chose to run. `WebFetch` keeps its metadata-domain deny rules.
- **Write now, run later.** A script written by a file tool or a here-document
  and run by a later command is judged when it is written only as a path,
  and when it runs only as `bash script.sh`: its content is not re-read.
  The masking of data words (T-26) relies on the same boundary: text that
  is written to a file is text. Under `claude-guarded` the damage is bounded
  by the sandbox; in strict every such command is asked about.
- **Strict asks, it does not understand.** Outside the refusals it
  recognizes, the strict policy puts every command and write in front of
  the user (T-42); a user who confirms without reading gets balanced.
- **The audit log is the user's file.** The hooks and the managed rules keep
  the session's tools away from it, but code the session runs as the user
  can change it (T-15). It is a tuning aid, not evidence.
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
