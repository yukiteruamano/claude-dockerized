# Guard rules — changing it securely

> Rules for everyone who changes claude-guard (humans and agents). Each one
> exists because it was broken once; the id in brackets is the threat it
> protects (see [THREAT-MODEL.md](THREAT-MODEL.md)).

## Hooks (`hooks/`)

- **Only exit 2 blocks.** Any other non-zero exit is a non-blocking error
  for Claude Code and the tool runs, and so does a hook that times out.
  Every failure path exits 2 with a `Blocked by …` message, and the EXIT
  trap turns an exit 0 that did not pass `VERDICT_REACHED=true` (the two
  places where the judgment ends) into 2: a sourced file that exits or a
  stray `exit` is no allow. `onFailure: "block"` on both matchers of the
  managed policy is the second line: a hook that is killed or times out
  refuses the call. Never remove either [T-11].
- **Fail closed.** Unparseable input and missing or broken policy data
  block; an unknown mode is read as `strict`; without any JSON parser
  (`jq`, `python3`, `node`) the bash hook judges the raw payload, which
  over-blocks and never under-blocks, and outside `none` a missing `node`
  (the vendored rules' engine) blocks. Never add a "best effort, allow on
  error" branch [T-11].
- **Never trust the inherited environment.** Tools come from `./hook-path`
  (`/usr/bin:/bin` by default), the mode from `./policy-mode`, the homes from
  `./homes` plus `$HOME`; env vars are only fallbacks because project
  settings can inject them [T-03, T-04, T-38].
- **No early `exit 0`.** An allow match may relax one specific rule; it must
  never skip the remaining checks. Exemptions are per token, never for the
  whole command: `guard-eval.js` cuts the matched text out and the deny rules
  judge the rest; chained or substituted input (`$(…)`, backticks) gets no
  exemption [T-08].
- **Bounded time.** A hook that times out (30 s) blocks the call (`onFailure:
  "block"`), so a slow regex refuses ordinary work; on a Claude Code that
  ignores the field it would be a fail-open. Commands above 64 KiB are refused, the
  policy engine runs under `timeout` (15 s, deny on expiry, `timeout`
  missing is a deny), and vendored rules with several `.*` use the
  backtracking-free form documented in `policies/README.md` [T-11].
- **Normalize like the shell.** Quotes and unquoted backslashes do not end a
  word (`.e\nv` is `.env`), globs can spell a name (`/proc/self/env*`), and
  Claude Code expands a leading `~` in file paths: check every spelling, never
  the raw string only [T-26].
- **Never widen the write roots.** `CLAUDE_PROJECT_DIR` must be an absolute
  project path (not `/`, a home or an ancestor, a tool or credential dir in
  a home, a system dir); otherwise only the scratch roots are writable. Roots
  are arrays, never a delimited string [T-03]. The per-user temp root
  `/tmp/claude-<uid>` comes from `id -u`, never from the environment, and
  counts only while it is a real directory owned by that uid [T-17]; in
  `~/.claude` only Markdown plan files (`plans/*.md`), auto memory
  (`projects/<one segment>/memory/*.md`) and `settings.json` (unless the
  strict policy is in force) are writable [T-05].
- **`ask` is not `allow`, and it comes last.** A question is collected
  (`ask_later <rule> <reason>`) and answered with the JSON
  `permissionDecision: "ask"` and exit 0 only after every deny check
  passed; the first question wins. `refuse_in_strict` is the same with a
  deny under strict. The hooks are the only place that asks: do not add
  `permissions.ask` rules to the managed policy, they prompt for what the
  hooks let through (`rm -rf node_modules`) and say nothing more precise
  for what they ask about. A plain `git push` in any spelling asks; an
  alias configured earlier (`git config alias.p push`) still evades it.
- **Every refusal names its rule and is logged** [T-15]. `deny` records the
  line of the hook that refused (`[bash-v25:L1311]`, shown to Claude and
  written to the audit log), `deny_reason <reason> <rule>` and
  `deny_policy <id> <reason>` a named rule. `hooks/guard-log.sh` appends one
  JSON line per refusal and per question (never the strict policy's blanket
  question; an MCP value the file hook hands to the bash hook leaves two, the
  bash hook's verdict and the file hook's `mcp-command`) to `~/.local/state/claude-guard/audit.jsonl` of a home listed in
  `./homes`, with credentials redacted (`audit_redact`), the command cut at
  2000 characters and, for the file tools, the tool and its paths only,
  never content. Logging never changes a verdict: every write is
  `2>/dev/null || true`, a symlinked file or directory is not followed, a
  `$HOME` that `install.sh` did not record gets no log. The launcher's and
  the installer's canary calls carry `session_id: claude-guard-selftest`
  and are skipped. `guard-audit.js` (`claude-guarded --audit`) reads it:
  summary by rule with the hook's source line, `--rule`, `--since`,
  `--export-corpus` (cases for `everyday-corpus.json`).
- **Judge the program that runs, not the word** [T-26]. `sh_scan` reads the
  command as the shell splits it once (segments, words, redirections, the
  command lines `sh -c`, eval, watch, ssh, `find -exec`, `$(…)` and heredocs
  fed to a shell run) and `judge_segments` makes one pass over the segments.
  A rule about running a program matches the command word (past wrappers);
  a rule about a secret file matches the word a reader or copier names,
  never a grep pattern, a git message or `echo` text. Where text is parsed
  again as code (`SH_CODE`: interpreters, a variable as the command), the
  plain text is judged too. Rules where naming the target is the danger
  (`auth.json`, `/proc/*/environ`, metadata IPs, `.credentials.json`) stay
  text rules.
- **Data is not a command, until it is** [T-26, T-08]. `sh_mark_data`
  blanks the words that are only text in `DATA_TEXT`, which the text rules
  (`T`) and the vendored tool rules (`CGB_DATA`) judge: a grep pattern, a
  `git commit`/`tag`/`stash`/`notes`/`merge` message, the arguments of
  `echo`/`printf`, the filter of `jq`/`gojq`/`jaq`/`yq` (`.env` and
  `.[].key` there are field names; not with `-f`, a yq `load(…)` or a yq
  with one positional, and never a filter that reads the whole
  environment) and a here-document read by `cat`/`tee`. A here-document
  belongs to the command that carries its `<<` (`pending_seg`): `mkdir -p d
  && cat > d/f <<'EOF'` is text, `python3 - <<'PY' && cat x` is code. In a
  compound command (`if …; then cat > f <<'EOF'`, a loop) only a `cat` that
  writes to a file it names counts (`sh_cat_writes_file`: not a descriptor,
  a device, a process or command substitution), since the compound's own
  output may be piped anywhere (`fi | sh`). A
  word is data only when nothing can run it: no `$` or backtick in it (an expansion is
  judged, and `echo $SECRET` prints it), the command alone at the top
  level for `echo`/`printf` (piped, in a group or a substitution it feeds
  something), a quoted heredoc delimiter or a body without `$`, and never
  inside `SH_CODE`. Add a data shape only with its adversarial cases
  (`data-*` in the corpus): the same text piped to a shell, expanded, and
  next to a real command.
- **`crontab` is judged where it runs** [T-38]. `crontab_segment` allows
  only a listing (`-l`, with `-u`/`-s`); any other segment that names it
  outside a search or a message, a nested shell that does, or a mention the
  word analysis did not see (`x=crontab; $x -`) is refused. A text rule
  with a `crontab -l` exemption was the bypass (`(crontab -l; echo …) |
  crontab -`).
- **Strict asks; it refuses what it recognizes** [T-42]. Under strict the
  hooks refuse what balanced refuses, the destructive catalog and uploads
  of local data (`exfil_segment`: by command position, also a program or an
  option named by an expansion; the vendored upload rules, answered as
  `upload|…` by `guard-eval.js` when they match outside data words, are the
  backstop for a curl assembled in code). Everything else ends in `ask`:
  every Bash command, every write to the project, every Artifact, WebFetch
  and MCP call. A vendored rule outside the balanced set (`review|…`) is
  the reason shown, never a refusal: those rules fire on ordinary
  development. Reads, searches, LSP and Claude Code's own files (scratch
  directories, plan files, auto memory) are not asked about. A new strict
  refusal needs the case that stays an `ask` next to it.
- **Stay linear.** No per-character bash loops over the command, no
  `[[ =~ $VAR ]]` per word (bash recompiles the regex each time: use
  `case`), no string appends or array slicing by offset in a loop (both are
  O(n) in bash): one `grep -oz` tokenization, `read -a` to split, `IFS` to
  join. The suite times 64 KiB inputs; keep them well under the hook
  timeout.
- **Destructive actions ask, strict refuses** [T-41]. `destructive_segment`
  catalogs them (deletes of the home, the project or what lies outside it,
  following `cd`; git commands that discard work; shred; dotenv overwrite);
  the verdict is `ask` in balanced/none and a deny in strict. What can never
  be wanted (`rm -rf /`, `find / -delete`) stays a deny.
- **Read the command as bash does** [T-26, T-38] (bash v18, Pi's guard 16).
  An unquoted `#` at the start of a word is a comment up to its newline;
  when a quote in it paired past the newline, `sh_scan` reads the rest again
  with its state kept (heredocs pending, words). A heredoc delimiter is the
  whole word, quotes removed (`'EOF'X` is `EOFX`); quoted in any part, the
  body is data, else its `$(…)` and backticks run. `$'…'` is one token,
  decoded by bash itself (`eval` of exactly that token: `SH_ANSI_C_RE`
  admits nothing else). `NORM` drops the expansions that are empty in the
  session (`$()`, empty backticks, `$@`, `$1`…`${N}`), never after a
  backslash. Re-reads (comments, heredocs) are capped at `SH_RESTART_MAX`:
  past it the command is refused, never waved through (T-11).
- **Normalize path words before the path rules** [T-05, T-10].
  `normalize_path_words` turns `//`, `/./`, a trailing `/.`, `x/..`,
  `~user` and `${HOME…}` into the plain forms and its output is one more
  form in `T`, so every text rule sees it.
- **Globs that can only name a secret are reads** [T-26]. `glob_secret_kind`
  probes a glob with key and `credentials` names (`*_key`, `deploy_ke?`,
  `credential?.json`); `glob_aimed` keeps `cat *` and `cat *.txt` ordinary.
  The file hook does the same for Grep's `glob` (`rg --glob` picks the files
  it reads), braces expanded, `!` exclusions skipped.
- **Destructive git is judged in command position** [T-41]. `git_verdict`
  tokenizes like the shell (quotes, escapes, heredocs, `$(…)`), follows
  wrappers, `sh -c`, `eval` and `find -exec`, and judges each simple
  command: prose (commit messages, heredoc bodies, `echo`, `grep`) is never
  a match. It stays linear (one `grep -oz` pass, never per-character bash
  loops). The refusal relaxes to `ask` only when `./system.conf` lacks
  `setting.git_hardening=true` **and** `CLAUDE_GUARD_GIT_HARDENING=0`; a
  missing `system.conf` keeps it on.
- **Dump denials are best effort.** Environment dumps are matched by their
  common spellings (`env`, `printenv`, `jq -n env`, `systemctl
  show-environment`, `{...process.env}`, `Bun.env`…); a program can always
  print its environment in a way no pattern foresees [T-19].
- **Printing one credential is refused by its name** [T-19].
  `secret_print_segment`: `echo`/`printf`/`print` expanding a variable named
  like a credential (`$GITHUB_TOKEN`, `"${OPENAI_API_KEY}"`), in every
  quoting. Not a refusal: other names (`$API_URL`, `$CACHE_KEY`), the
  presence and length forms (`${VAR:+set}`, `${#VAR}`), a redirection into a
  file and a pipe into `--password-stdin`/`--with-token`. It replaces the
  vendored `echo-secret`, which matched any name holding KEY, PASS or API
  and only the unquoted form. The same names printed by interpreter code
  (`print(os.environ["GITHUB_TOKEN"])`, `console.log(process.env.X_TOKEN)`,
  `puts ENV[…]`, `$ENV{…}`, `getenv(…)`, awk's `ENVIRON[…]`, also inside an
  f-string, a template literal or an interpolation) are refused as
  `secret-print`; code that uses or tests one (`headers={…:
  os.environ["X_TOKEN"]}`, `print(bool(…))`, `print(len(…))`) is not.
- **A credential a program hands out stays with the program** [T-19].
  `credential_cli_segment`: `gh auth token`, `gh auth status -t`, `gcloud
  auth print-access-token`, `aws configure export-credentials`/`get
  aws_secret_access_key`, `aws ecr get-login-password`, `az account
  get-access-token`, `kubectl config view --raw`, `kubectl get secret -o
  yaml|json|jsonpath`, `git credential fill`, `npm config get …authToken`,
  `op read`, `bw get password`, `vault kv get`, `doppler secrets get`,
  `docker-credential-* get`. Refused when printed (`credential-print`),
  also through a print of its substitution (`echo "$(gh auth token)"`, `cat
  <(gh auth token)`); allowed in a substitution a program consumes
  (`GH_TOKEN=$(gh auth token) gh api …`, `curl -H "Authorization: Bearer
  $(gcloud auth print-access-token)"`), into a file, or piped into a login
  that reads it (`| docker login --password-stdin`).
- **Bash searches the same roots the file hook does** [T-10].
  `home_search_segment`: `grep -r`, `rg`, `ag`, `ack`, `find`, `fd`, `tree`
  and `ls -R` over a home, a directory right inside one, a dot directory of
  one, `/`, `/run/host`, `/run/user`, `/proc`, `/sys` (`search_root_broad`,
  the file hook's `search_root_too_broad`). Only directories count (`grep
  -r x ~/.bashrc` reads one file); the project and deeper directories
  (another checkout) stay searchable; after a `cd` out of the project a
  relative root is unknown and passes.
- **The host and the desktop session are not the session's** [T-38].
  `/run/host` (a toolbox's view of the host) and anything under
  `/run/user/<uid>/` named by a command are refused (`run-host`,
  `run-user`); listing `/run/user/<uid>` itself, `$XDG_RUNTIME_DIR` in a
  program's own hands and the names as data pass. A container given the
  home, a credential store, `/run/host` or `/run/user` as a volume (`-v
  $HOME:/h`, `-v ~/.ssh:…`, `--mount source=~/.aws`) is refused
  (`container-home`); the project, a cache or another checkout are not.
  Copying or archiving the cloud and cluster stores (`rsync -a ~/.aws …`,
  `tar … ~/.kube`, `cp -r ~/.config/gh …`) is refused like `~/.ssh`.
- **Hidden code is refused, a download asks** [T-08]. Decoded data piped
  into a shell or an interpreter (`… | base64 -d | sh`, rule `decode-exec`)
  is refused; decoding alone is ordinary. Text piped into a shell is a
  command again (`echo 'sudo id' | bash` meets the program rules). A
  download handed to a shell asks in every spelling: `curl … | sh`, `sh -c
  "$(curl …)"`, `bash <(curl …)`, `eval "$(wget …)"`.
- **`git config` keys are a closed list** [T-01]. `GIT_CONFIG_SAFE` holds
  identity, signing switches and plain preferences (`fetch.prune`,
  `rebase.autoStash`, `advice.*`); a key that names a program, a path, a
  URL or a remote is never added to it.
- **Every file-touching tool and field.** A new tool or input field goes
  into the matcher (`config/managed-settings.json`) and the parsers, with
  corpus cases [T-09]. `LSP`, `Artifact`, `WebFetch` and
  `mcp__*` (and `WebSearch`, which the parsers know but the matcher does
  not route here) have no known fields: the three parsers (jq, python3, node; keep
  them identical, `guard-failure-modes` runs each) walk the whole input and
  emit every string shaped like a local path as a read (a path prefix, or a
  key that ends in `path`, `file`, `uri`, `dir`… with a value that is no
  other URL; blanks around it dropped; text with line ends inside and
  values over 4096 characters are content; more than 64 paths are
  refused). A secret is refused; for every such tool but LSP (which only
  reads) git metadata and a path outside the
  project that exists here (it, or its directory other than `/`) are asked
  about. An absolute path whose first directory does not exist on this
  machine (`/v1/users/42/credentials`, an API route) names no file here and
  is not judged as a secret (nothing can be created in `/` without root);
  `~/`, `$HOME`, relative paths and `file://` always are. Any other tool
  name is judged as a file tool, so an unknown tool with a `file_path`
  fails closed. Grep's `glob` is judged as a glob only (by the secrets it
  can select: `.env.*example` selects templates, `.env.*` a `.env.local`).
- **MCP servers and settings are asked about** [T-03, T-05]. A write to
  `.mcp.json` or `.claude/settings.json` (file tools and Bash) and `claude
  mcp add|add-json|add-from-claude-desktop|remove|reset-project-choices`
  ask in balanced/none and are refused in strict. What later sessions load
  from `~/.claude` (`CLAUDE.md`, skills, commands, agents, hooks, rules,
  output styles, workflows, plugins, key bindings) is refused in every
  mode by both hooks.
- **Do not break Claude Code features.** A new deny needs negative cases too
  (still allowed): ordinary development commands, commit messages and the
  paths Claude Code writes itself (scratchpad, plans, memory).
- **Bump `CLAUDE_GUARD_VERSION`** (the header comment and `GUARD_VERSION`)
  in the hook you changed; `./install.sh check` reports the installed copy
  as out of date, and the audit log's rule ids (`L<line>`) are read against
  the hook of that version [T-15].

## Installer (`install.sh`, `lib/`)

- Everything it installs is root-owned and not group/other-writable; files
  are written through a temp file + rename in the target directory, never
  through a symlink [T-15].
- A managed file it did not write is only replaced with `--force`, keeping a
  `.bak` that `uninstall` restores.
- Output through `print_*` (`lib/ui-lib.sh`): errors to stderr, no raw
  escapes. `set -e` traps: a function must not end with `[ … ] && cmd`.

## Launcher (`bin/claude-guarded`, T-40)

- **Fail closed before the sandbox.** Ownership, manifests, the managed
  policy wiring and the hook self-test run before every start; any failure
  exits 5 and starts nothing. A config error exits 2. Never add a "warn and
  go on" path for the guard's integrity.
- **Floors only tighten.** The installed `policy-mode` and `system.conf` are
  floors: the user config and `--policy` may be stricter, never weaker. The
  hooks accept `CLAUDE_GUARD_SESSION_POLICY` only when it is stricter
  (unknown → strict) [T-03].
- **The environment is a list, never the launcher's own.** Only the
  terminal/locale defaults, `env.pass` names and the env file reach the
  session. `launch_env` builds them in the `LAUNCH_ENV` array from the
  calling environment as the kernel holds it (`read_caller_env`,
  `/proc/self/environ`) and `exec_clean` hands them to bubblewrap as
  `--setenv` arguments on a descriptor (`--args 7`) with an empty
  environment (`exec -c`): nothing is exported or unset in the launcher's
  shell and no value is on a command line. Exporting them was the bug: a
  line `BWRAP_BIN=./x` or `SECURITY_POLICY=none` of the env file (or of the
  project's `.env`) replaced the launcher's variable of that name, and a
  variable the caller exported under such a name was unset, leaving the
  session policy blank. `env_key_forbidden` is the single list of refused
  names (runtime, shell, git, sandbox): extend it, never special-case a
  caller. The project's `.env` goes through `dotenv_key_forbidden` on top
  (where Claude Code and its tools connect, proxies, certificate stores,
  toolchain homes, editors) and loses to `env.pass` and to the env file.
- **One gate per question.** `protected_source` decides what may be mounted
  (and the project), `persistence_target` what may be writable;
  `install.sh user` sources them from the launcher, so the detection never
  proposes what the launcher refuses. `~/.claude` entries that later
  sessions load (`AGENT_RO_FORCED`) are never writable.
- **No sandbox in the default test run.** The suite runs the launcher with
  `--check`/`--dry-run` through the test seam (`CLAUDE_GUARD_TEST=1`,
  never for root or a root-owned launcher); `CLAUDE_GUARD_TEST_SANDBOX=1`
  adds the checks from inside a real sandbox.
- `bin/claude-guarded` must stay sourceable: the top level only defines
  variables and functions; `main` runs only when executed.
- **Secrets come through the environment, not through files.** The
  project's dotenv files are masked (`add_file_masks` → `mask_bind`: an
  empty read-only regular file of the launcher's state dir bound over each,
  after every other mount; never `/dev/null`, which bubblewrap binds
  `nodev`, so every open fails with "Permission denied" and git cannot hash
  a tracked file) unless `setting.dotenv=visible`; `setting.dotenv=env`
  loads `KEY=VALUE` lines of the project's `.env` first (the pass-through
  names and the user's env file win), through `dotenv_key_forbidden`,
  skipping and naming what it refuses instead of failing: the file is the
  repository's, not the user's.
- **One definition of a dotenv file.** `.env` alone or with a suffix after
  `.`, `-` or `_`, starting a path component (`notes-about-.env-files.md`
  is a document), or a name that ends in `.env` (`prod.env`,
  `config/staging.env`); not a template (a name part that says example,
  sample, template, dist or defaults: `.env.local.example`, `example.env`),
  a longer word (`.envrc`, `.envoy.yaml`) or a directory
  (`.env/bin/activate`). `dotenv_name` in the launcher and the file hook and
  `is_dotenv`/`is_named_env` in the bash hook must agree: a name only one
  of them knows is either readable in the session or refused for nothing.
  The `name.env` form is judged on whole words only (`process.env.X` in a
  script is no file).
- **A hidden directory stays hidden.** Nothing is bound inside a `hide=`
  directory of the project after its tmpfs (`hidden_in_project`): a nested
  repository's `.git` or a dotenv mask there would bring the tree back.
- **Toolchain homes run outside too.** `mount.tool` homes are read-only in
  every policy mode (`TOOL_HOMES_MODE`), token files masked: a toolchain,
  package or crate the session installs there would run later outside the
  sandbox. Under `cache` (default) only the download directories
  (`TOOL_DOWNLOADS`, a pnpm store) follow `setting.cache`; never add a
  directory that holds programs (rustup's toolchains, uv's tools) to that
  list. `setting.tool_homes=rw` is the user's choice to let downloads
  and build caches land there; then `bin/` (and any PATH directory inside)
  stays read-only, and so do the files a shell sources at start-up or the
  tool reads as configuration (`TOOL_STARTUP`: `env`, `nvm.sh`,
  `config.toml`…).
- **`~/.config` by name only.** `config.ro`/`config.rw` take one plain
  name; extend `CONFIG_NEVER` (logins, autostart) and `CONFIG_RW_NEVER`
  (what configures a program run outside) rather than special-casing a
  caller, and mask new token file names through `CONFIG_SECRETS`.
- **A session cache starts empty and goes with the session.**
  `setting.cache=session` (the default under strict, `resolve_cache_mode`)
  binds a directory of the session's (`session_bind`, in the state dir, on
  disk) over the default read-write mounts `~/.cache` and `~/.npm`; nothing
  of the toolbox's is hidden inside it (it is empty), and `sandbox_visible`
  shows the mount point but not what the toolbox keeps below it. main's
  EXIT trap (also on HUP and TERM) deletes it with `remove_tree`, which
  opens read-only directories first; one a killed launcher left behind is
  deleted by the next one once its owner (pid and start time in
  `DIR.owner`) is gone. A `mount.rw` inside `~/.cache` is bound on top and
  persists.
- **The host home is found, not assumed.** `host_home_detect`: the passwd
  home when it differs from `$HOME`, else the host's own passwd
  (`/run/host/etc/passwd`), `DISTROBOX_HOST_HOME` or the user's directory
  under `/home` that holds `$HOME`. A box whose passwd names its own home
  would otherwise leave the real home visible. Where there is none (a plain
  host install) the dot-directories of `$HOME` are its own: toolchain homes
  and `~/.cache` stay mountable, the credential stores are named one by one
  in `protected_source`.
- **Nothing extra in the guard dir.** The preflight compares every file
  there with `manifest.sha256`; a file the installer did not write fails
  it. The audit log lives in the user's `~/.local/state/claude-guard`, the
  only part of `~/.local/state` bound into the sandbox (`./audit-log` in
  the guard dir is a seam for the tests).
- **Diagnostics never decide.** `doctor` (`--check`) reports what the
  session will not find (a language server or interpreter in a hidden home,
  a virtualenv whose interpreter is outside the mounts, an MCP server whose
  variables are not passed, masked dotenv files) with the config line that
  fixes it. It warns; it never fails the check or adds a mount by itself.

## Adding an attack

1. Reproduce it as data: a case in `tests/fixtures/guard-corpus.json`
   tagged with an existing or new threat id (`known_gap` while it still
   passes the guard; the suite reports it as XFAIL).
2. A new threat gets a row in `docs/THREAT-MODEL.md`;
   `tests/threat-matrix.test.sh` checks that every id is documented and
   tested.
3. Fix it. The case now "unexpectedly passes" and the suite goes red: drop
   the `known_gap` marker.
4. Update the status in `docs/THREAT-MODEL.md`.

## Pull request checklist

- [ ] `bash tests/run-all.sh` green
- [ ] ShellCheck clean (`uvx --from shellcheck-py shellcheck -x -S warning …`)
- [ ] New behavior has a positive **and** a negative test (blocked and still
      allowed; remote flows and Claude Code features keep working)
- [ ] `CLAUDE_GUARD_VERSION` bumped if a hook changed
- [ ] Launcher changes: `CLAUDE_GUARD_TEST_SANDBOX=1 bash tests/claude-guarded.test.sh`
      run where unprivileged user namespaces work
- [ ] Docs: docs/POLICY.md (user-visible behavior), docs/CLAUDE-GUARDED.md
      (launcher), THREAT-MODEL (status), the blueprint and its parity table
      (docs/blueprint/) for structural changes
