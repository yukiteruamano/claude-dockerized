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
  `~/.claude` only Markdown plan files (`plans/*.md`) and auto memory
  (`projects/<one segment>/memory/*.md`) are writable [T-05].
- **`ask` is not `allow`.** The bash hook answers `git push` in any spelling
  with the JSON `permissionDecision: "ask"` and exit 0, after every deny
  check passed. An alias configured earlier (`git config alias.p push`)
  still evades it.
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
- [ ] Docs: README (user-visible), THREAT-MODEL (status)
