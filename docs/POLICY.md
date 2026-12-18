# What the guard blocks

The two `PreToolUse` hooks judge every Bash command, every file-tool call
and the local paths handed to LSP, artifacts, `WebFetch` and MCP tools.
This page lists what they refuse, what they ask about, and how the three
policy modes differ. The rules for changing them are in
[GUARD-RULES.md](GUARD-RULES.md); the threats they answer are in
[THREAT-MODEL.md](THREAT-MODEL.md).

## Refused

- **Secrets:** `.env*`, private keys, `auth.json`, credential stores (git,
  npm, pypi, docker, gh, kube, gcloud, aws, netrc), `~/.gitconfig` (it can
  hold tokens and helpers; a sandboxed session gets a clean synthetic one),
  shell history, Claude's
  own credentials, GnuPG private keys, the desktop keyring, `pass`, browser
  profiles, environment dumps, `/proc/*/environ`, cloud metadata endpoints.
- **Destruction:** `rm -rf /` (and `find / -delete`), `mkfs`, `dd` onto a
  device, `shutdown`, `chmod`/`chown` of `/` itself (`chmod -R 777 /`,
  `chown -R x /*`, a `/..` path), fork bombs. A recursive `chmod` that takes
  permissions away elsewhere is asked about (below).
- **Destructive git (git hardening):** `git clean -f` (deletes untracked
  and ignored files, `.env` included), `git reset --hard` and forced,
  mirroring, pruning or deleting pushes, in any spelling (`git -C`,
  wrappers, `sh -c`, `find -exec`, `$(…)`). `--dry-run`/`-n` and commands
  that only mention them (commit messages, heredocs, `echo`, `grep`) stay
  allowed.
- **Persistence and escape:** git hooks/config and executable git keys,
  shell startup files, autostart entries, systemd user units, cron/`at`,
  `authorized_keys`, `~/.local/bin`, the Claude Code binaries,
  `/etc/claude-code`, `/opt/claude-guard`, the toolbox's container storage,
  the launcher's settings (`~/.config/claude-guard`),
  `flatpak-spawn --host`, `pkexec`, `su`, the root privilege tool.
- **Claude Code changing itself from a session:** `claude update`,
  `claude install`, `claude plugin …`, and a nested `claude --bare` or
  `--dangerously-skip-permissions` (a plain `claude -p` passes).
- **Exfiltration patterns** from the vendored rules (uploads, reverse
  shells, DNS exfiltration, encoded payloads) and Docker escapes.
- **File tools writing** outside the project, `/tmp/claude`, the session
  scratchpad, plan files and auto memory, or into `.git` (any mode).
- **A secret handed to a tool with path fields of its own:** LSP,
  artifacts, `WebFetch`, any MCP tool (`{"path": "~/.ssh/id_ed25519"}`,
  `files[].path`, a `file://` URL, nested anywhere in the input).
- **An MCP tool told to run what Bash would refuse:** a value under a
  command-like key (`command`, `code`, `script`, `args`…) or any value of a
  tool whose name says it executes (`run_command`, `shell_exec`) is judged
  by the Bash hook; a short value naming a dotenv file
  (`filename:.env API_KEY`) is refused.
- **Stopping the guard:** `pkill`/`killall`/`kill $(pgrep …)` aimed at its
  processes; installing, editing or removing a crontab in any spelling
  (`crontab -l` passes).

## Asked about (refused in `strict`)

- Changes that reach the next session: `.mcp.json`, `claude mcp add`,
  Claude's `settings.json`, the project's `.claude/commands`, `agents`,
  `skills` and `workflows` (Write, Edit or the shell; reading or copying
  them out passes).
- An MCP tool whose name says it deletes (`wp_delete_post`, `removeFile`).
- A download piped into a shell or an interpreter (`curl … | sh`).
- `docker`/`podman system prune`.
- Destructive actions:
  - a recursive delete of the project, the home, a parent of either, or
    anything outside the project and the scratch dirs (`/tmp`, `/var/tmp`,
    `/dev/shm` and the session's `/tmp/claude…`) (`rm -rf ~`,
    `rm -rf .`, `find ~ -delete`, `cd ~ && rm -rf *`);
  - discarding work: `git checkout -f`/`-- .`, `git restore .`,
    `git stash clear`, `git branch -D`, `git reflog expire`,
    `git gc --prune=now`, `git update-ref -d`, `git filter-branch`,
    `git rm -r .`;
  - `shred`, `mv … /dev/null`, a recursive `chmod` that takes permissions
    away (`-R 000`, `-R go-rwx`, `-R a=`) from the project, a home, a
    parent of either or anything outside the project;
  - overwriting an existing `.env` (shell or Write tool);
  - interpreter code that deletes the home or the working directory.

Deleting named paths inside the project (`rm -rf node_modules dist`) is
ordinary work. The hooks put these questions; the managed policy has no ask
rules of its own.

## Asked about in every mode (strict included)

- `git push` and `git rebase` (`--continue`, `--abort` and `--skip` pass).
- A path outside the project, or in git metadata, handed to an artifact or
  MCP tool, `WebFetch` of a `file://` URL included (an LSP call only reads:
  for it only secrets count).

Remote flows (git over SSH, registries, remote MCP, APIs) stay allowed. Git
hardening is pinned by `setting.git_hardening=true` in
`/opt/claude-guard/system.conf`. An install made with
`--git-hardening-optional` lets a `claude-guarded` session with
`setting.git_hardening=false` turn those refusals into confirmations
(strict still refuses them, as destructive actions).

## Policy modes

| | `balanced` (default) | `strict` (repositories you do not trust) | `none` |
|---|---|---|---|
| Secrets, persistence, escapes, guard tampering, git hardening | refused | refused | refused |
| Vendored rules | the set that does not fire on ordinary development | the same set refuses; a match of any other rule is shown as the reason for the question | off |
| Destructive actions, MCP servers and settings, download piped into a shell | asked about | refused | asked about |
| Uploads of local data (`curl -d @file`/`-F`/`-T`, `nc`, `scp`/`rsync` to a remote, `rclone`, cloud CLIs, `gh gist create`) | allowed (remote flows stay open), except what the vendored set refuses: `curl -d "$VAR"`, `wget --post-data`/`--post-file`, a `wget` URL built from a variable, known webhook sites | refused, a URL or option from a variable too; requests to `localhost` are asked about | allowed |
| Every other Bash command, write to the project, artifact, web fetch and MCP call | allowed | asked about, one by one, with no mode that skips it | allowed |
| Reading and searching the project, LSP, scratchpad, plan files, auto memory | allowed | allowed | allowed |

The mode is chosen at install time (`install.sh install --policy …`). A
`claude-guarded` session may run stricter (`--policy`,
`setting.security_policy`), never weaker.

## Judged by what runs, not by words

The backstops read the command as the shell splits it (quotes, heredocs,
`$(…)`, `sh -c`, wrappers) and judge the program a command runs and the
files it names.

These pass:

- `grep -rn primary_key db/`, `cat src/credentials.ts`, `cat src/shutdown.ts`
- `which sudo`, `grep -rn '.env' src`
- `cp .env.example .env`, `echo PORT=3000 >> .env`, `ls -la .env*`
- `declare -x NODE_ENV=test`, `dd if=a of=b.img`
- the project's own `.npmrc` and dotenv templates (`.sample`, `.template`,
  `.dist`, `.defaults`, `.envrc`)

These stay refused: `cat .env`, `source .env`, `cat deploy_key`,
`ls *.pem | xargs cat`, `cat ~/.npmrc`.

The same holds for the Read tool. Claude Code's own deny rules (the managed
policy) cannot make exceptions, so they name only what is always a secret
(`.env`, `.env.local`, `.env.*.local`, `.env.production`, `credentials`,
`credentials.json`, keys, `auth.json`, `~/.ssh`…) and leave the rest to the
hooks: `.env.example`, `credentials.example.yml` and `src/credentials.ts`
read with either tool.

Data is left alone in every mode: a grep pattern (`grep -rn "rm -rf /" docs/`),
a commit, tag or stash message, text echoed into a file and a here-document
written by `cat`/`tee` are not commands. Piped to a shell, expanded
(`echo $SECRET`) or next to a real command they are judged again. The corpus
of everyday and hostile calls is `tests/fixtures/guard-corpus.json` (with the shared corpus of pi-dockerized, `shared-corpus.json`, and the older `everyday-corpus.json` as regression suites).

## Hook version notes

The hooks carry `CLAUDE_GUARD_VERSION` (bash hook 25, file hook 20 today).
The message Claude gets names it with the rule (`[bash-v25:L1311]`).

**Bash v17** (from pi-dockerized's guard 15): judged by command position
after a quote-aware analysis, as described above.

**Bash v18, file v12** (pi-dockerized's guard 16):

- A `#` comment hides nothing on the lines after it.
- A here-document's delimiter is read whole (`'EOF'X`), and an unquoted
  one's body still runs its `$(…)`.
- `$'\U…'`/`$'\c…'` strings are decoded; `$1`, `$@` and `$()` inside a word
  split no name.
- `trap`, `coproc`, `. /dev/stdin <<<`, `ash`, `irb` and `R` count as
  running code.
- A file read through `<`, a glob that can only name a key (`*_key`,
  `deploy_ke?`, `credential?.json`) and `bat`/`zcat`/`jq`/`yq` count as
  reads.
- Path spellings (`//`, `/./`, `x/..`, `~user`, `${HOME:-…}`) are normalized
  before the path rules.
- Grep's `glob` is checked for secrets; the file tools also judge a path
  with a leading `@` or written as a `file://` URL.

**Bash v20:** the text rules and the vendored rules leave data words alone
(grep patterns, messages, echoed text, `cat`/`tee` heredocs).

**Bash v21, file v15** (pi-dockerized's audit of the solo guard):

- One definition of a dotenv file for the hooks and the launcher: `.env`,
  `.env.local`, `.env-prod`, `.env_local`. Not `.env.local.example`,
  `.envrc`, `.envoy.yaml`, `.environment` or a virtualenv at `.env/`.
  `credentials.example.yml` is a template.
- A `jq`/`yq` filter is data (`jq '.env' package.json`). `jq -n env`,
  `systemctl show-environment`, `{...process.env}` and `Bun.env` are
  refused as environment dumps.
- Printing a credential by name is refused in every quoting
  (`echo "$GITHUB_TOKEN"`, `printf '%s' "${OPENAI_API_KEY}"`).
  `echo $API_URL`, `${VAR:+set}`, `${#VAR}` and
  `echo "$TOKEN" | docker login --password-stdin` pass.
- Harmless `git config` switches (`fetch.prune`, `rebase.autoStash`,
  `advice.*`, `commit.gpgsign`) pass; every key that names a program, a
  path, a URL or a remote stays refused.
- A here-document written by `cat`/`tee` is text also after `mkdir -p d &&`.
- Decoded data piped into a shell (`… | base64 -d | sh`) and text piped
  into one that names a refused program (`echo 'sudo id' | bash`) are
  refused. `sh -c "$(curl …)"`, `bash <(curl …)` and `eval "$(curl …)"` ask
  like `curl … | sh`.
- An MCP tool's `jsonpath`/`xpath`/`profile` values are not file paths.

**Bash v22, file v16:**

- A name ending in `.env` (`prod.env`, `config/staging.env`) is a dotenv
  file for the hooks and the launcher (`example.env` is a template), and
  `.env` must start a path component (`docs/notes-about-.env-files.md` is a
  document).
- A program that hands out a credential is refused when its output reaches
  the conversation: `gh auth token`, `gcloud auth print-access-token`,
  `aws configure export-credentials`, `kubectl config view --raw`,
  `kubectl get secret -o yaml`, `git credential fill`, `op read`,
  `vault kv get`, `echo "$(gh auth token)"`.
- It passes in a substitution a program consumes
  (`GH_TOKEN=$(gh auth token) gh api user`,
  `curl -H "Authorization: Bearer $(gcloud auth print-access-token)"`) or
  piped into `docker login --password-stdin`.
- Interpreter code that prints a credential variable by name
  (`print(os.environ["GITHUB_TOKEN"])`) is refused; code that uses or tests
  it is not.
- `docker run -v $HOME:/h`, `-v ~/.ssh:…`, `--mount source=~/.aws`, a
  command naming `/run/host` or something under `/run/user/<uid>/`,
  `rsync`/`tar`/`cp` of `~/.aws`, `~/.kube` or `~/.config/gh` are refused.
- `grep -r`/`rg`/`find`/`ls -R` over a home, its direct children or dot
  directories are refused (the file hook already refused those roots).
- `if …; then cat > f <<'EOF'` is text.
- An MCP tool's absolute path whose first directory does not exist here
  (`/v1/users/42/credentials`) is an API route, not a file.
- Grep's glob `.env.*example` selects only templates.

**Bash v23, file v17** (L1 of [the v0.1.0 roadmap](ROADMAP-v0.1.0.md)):

- Wrappers that run their arguments are seen through: `flock`, `strace`,
  `ltrace`, `chroot`, `unshare`, `taskset`, `chrt`, `setpriv`, `fakeroot`,
  `firejail`, `bwrap`, `busybox`, `screen`, and the command strings of
  `tmux`, `screen`, `flock -c` and `script -c`.
- Under strict, more uploads are refused: `wget2 --post-file`, `wcurl` with
  curl options that send, `svn commit`/`import`, and inline Python, Node,
  Bun, Deno, PHP, Perl or Ruby code that sends a request body to a remote
  host (a GET, or a request to localhost, is not an upload).
- Text written to a file is judged when the same command runs that file
  (`echo '…' > x.sh; sh x.sh`, `cat > x.sh <<'EOF'` then `./x.sh`) or reads
  names from it (`xargs cat < l`, `while read f; … done < l`, `cat l |
  xargs cat`).
- `~/.ssh/config` and `known_hosts` are refused like the rest of `~/.ssh`
  (the file hook already refused them); public keys stay readable.
- Refused in every mode: the D-Bus clients (`dbus-send`, `busctl`, `gdbus`,
  `qdbus`, `dbus-monitor`), `podman`/`buildah unshare`, a container given
  the engine's socket or a host device (`/dev/fuse`, `/dev/kvm`, `/dev/dri`
  and `/dev/net/tun` pass), `nerdctl` like `docker`, the rootless container
  storage, the guard's audit log (bash and file tools), the global git hooks
  dir, the fish, Python and other REPL histories, a link planted inside
  `~/.claude`, and a jq module loaded from outside the project.
- `grep -T`, `ag -g` and brace lists (`grep x {a,auth.json}`) no longer
  hide the file they read.
- The guard dir is protected wherever `install.sh --prefix` put it, also in
  the managed `Edit(…)` deny rule.
- The file hook refuses reads under `/run/host` and `/run/user` (`/etc/hosts`
  and the other files a toolbox links there stay readable), a trailing slash
  no longer hides a secret name (`~/.npmrc/`), and WebFetch refuses the
  cloud metadata services in their other spellings too.
- The hooks' `python3` fallback parser runs isolated (`-I`).

**Bash v24, file v18** (L2 of [the v0.1.0 roadmap](ROADMAP-v0.1.0.md)):

- These pass now: the title, body and notes of `gh pr|issue|release`,
  `find -name '.env*'` that only lists, text appended to a file
  (`echo 'never commit .env' >> CONTRIBUTING.md`), a `yq` field read from a
  pipe and `yq load()` of a non-dotenv file, a script's arguments
  (`python manage.py shutdown`: only inline code is code), a remote
  `DOCKER_HOST`, `printenv | grep '^PATH'` (one name prefix; `^CLAUDE_`
  stays refused, [DIVERT D-11](../DIVERT.md)), copying out of
  `~/.claude/skills`, `node -e` with `process.exit`, a quoted `->`, and
  `curl -T` of a build artifact (strict still refuses the upload).
- A dotenv file by any name: `.prod.env`, `*.env`, `pro[d].env`,
  `--include='*.env'`, `-F f=@prod.env`, and a quoted name inside inline
  code (`open('config/prod.env')`).
- Refused: `claude update`/`plugin`/`--bare`, writing or deleting
  `~/.config/claude-guard` (and Pi's package settings), `keytool -list` of a
  keystore, and more programs that print a credential
  (`kubectl config view --flatten`, `oc whoami -t`, `doctl auth token`,
  `git credential-<helper> get`, `vault token lookup`, `gopass show`).
- Strict refuses a network client that sends a credential program's output
  (`curl -H "Authorization: Bearer $(gcloud auth print-access-token)"`).
  The token kept in a variable first (`T=$(gh auth token) && curl …`) is
  asked about, like Pi.
- Redirections are judged where the shell makes them, so a quoted `->` is
  text and `>|`, `&>`, a quoted target or a brace list still count.
- MCP tools: command-like values go through the Bash hook, short values
  naming a dotenv file are refused, tools that delete are asked about.
- Writes to the project's `.claude/commands|agents|skills|workflows` are
  asked about (refused in strict).

**File v19** (v0.1.0 roadmap, L3):

- A project under a toolbox home kept in a dot-directory of the host home
  (`~/.local/share/toolbox-homes/dev/proj`) is a usable project directory:
  it is judged by that home's own list (`.claude`, `.config`, `.local`, …),
  not refused as "inside `~/.local`". Elsewhere in that dot-directory the
  project directory is still refused.

**Bash v25, file v20** (the documentation audit after L7):

- Strict refuses an upload of local data even when another part of the
  command is asked about first (`git push && curl -T build.tar …`): the
  refusal used to turn into that question.
- The project's `.claude/skills` is asked about like `commands`, `agents`
  and `workflows` (refused in strict): only `~/.claude/skills` in a home is
  refused outright.
- The file hook's refusals name its real version (`file-v20:…`; they said
  `file-v18` since L3).

**Managed policy of v0.1.0** (no hook change):

- The Read deny rules name the dotenv and credential files that always hold
  secrets instead of `.env.*` and `credentials*`, which also took
  `.env.example`, `credentials.example.yml` and `src/credentials.ts` from
  the Read tool. The hooks still refuse every other dotenv file.
- `Bash(rm -rf /)` and `Bash(rm -rf / …)` replace `Bash(rm -rf /*)`, a
  prefix that refused `rm -rf` of every absolute path (`/tmp/claude/x`, the
  project spelled in full) before the hooks could judge it.
