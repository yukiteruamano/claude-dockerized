# Guard rules — changing it securely

> Rules for everyone who changes claude-guard (humans and agents). Each one
> exists because it was broken once; the id in brackets is the threat it
> protects (see [THREAT-MODEL.md](THREAT-MODEL.md)).

## Hooks (`hooks/`)

- **Only exit 2 blocks.** Any other non-zero exit is a non-blocking error
  for Claude Code and the tool runs, and so does a hook that times out.
  Every failure path exits 2 with a `Blocked by …` message [T-11].
- **Fail closed.** Unparseable input, a missing parser, missing or broken
  policy data and unknown modes block. Never add a "best effort, allow on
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
- **Bounded time.** Claude Code runs the tool when a hook times out (30 s),
  so a slow regex is a fail-open. Commands above 64 KiB are refused, the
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
- **`ask` is not `allow`.** The bash hook answers a plain `git push` in any
  spelling with the JSON `permissionDecision: "ask"` and exit 0, after every
  deny check passed. An alias configured earlier (`git config alias.p push`)
  still evades it.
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
  text rules. `strict` keeps the vendored word rules.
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
- **Destructive git is judged in command position** [T-41]. `git_scan`
  tokenizes like the shell (quotes, escapes, heredocs, `$(…)`), follows
  wrappers, `sh -c`, `eval` and `find -exec`, and judges each simple
  command: prose (commit messages, heredoc bodies, `echo`, `grep`) is never
  a match. It stays linear (one `grep -oz` pass, never per-character bash
  loops). The refusal relaxes to `ask` only when `./system.conf` lacks
  `setting.git_hardening=true` **and** `CLAUDE_GUARD_GIT_HARDENING=0`; a
  missing `system.conf` keeps it on.
- **Dump denials are best effort.** Environment dumps are matched by their
  common spellings; a program can always print its environment in a way no
  pattern foresees [T-19].
- **Every file-touching tool and field.** A new tool or input field goes
  into the matcher (`config/managed-settings.json`) and the parsers, with
  corpus cases [T-09].
- **Do not break Claude Code features.** A new deny needs negative cases too
  (still allowed): ordinary development commands, commit messages and the
  paths Claude Code writes itself (scratchpad, plans, memory).
- **Bump `CLAUDE_GUARD_VERSION`** in the hook you changed;
  `./install.sh check` reports the installed copy as out of date [T-15].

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
- **The environment is rebuilt, never inherited.** Only the terminal/locale
  defaults, `env.pass` names and the env file reach the session, exported in
  a subshell (never on a command line). `env_key_forbidden` is the single
  list of refused names: extend it, never special-case a caller.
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
- [ ] Docs: README (user-visible), THREAT-MODEL (status)
