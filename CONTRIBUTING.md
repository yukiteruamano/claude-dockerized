# Contributing

Thanks for helping improve claude-guard: two Bash hooks, one Node.js policy
evaluator, vendored JSON policy data, an installer, a sandbox launcher and
their tests. AI coding agents: start with [AGENTS.md](AGENTS.md) (Claude
Code also reads [CLAUDE.md](CLAUDE.md)). How the pieces fit together is in
[docs/ARCHITECTURE_BLUEPRINT.md](docs/ARCHITECTURE_BLUEPRINT.md).

## Checks (run before opening a PR)

CI runs the equivalent of these (ShellCheck through its own action,
`run-all.sh --verbose` on Node 22 and 24, the sandbox checks in a job of
their own):

```bash
# 1. Syntax
for f in install.sh install-system.sh autoinstall.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh scripts/*.sh tests/*.sh tests/lib/*.sh; do bash -n "$f"; done
node --check hooks/guard-eval.js
node --check hooks/guard-audit.js
node --check lib/render-managed-settings.js
for f in tests/*.mjs tests/lib/*.mjs scripts/*.mjs; do node --check "$f"; done

# 2. ShellCheck (/usr/bin/shellcheck, else uvx --from shellcheck-py shellcheck)
shellcheck -x -S warning install.sh install-system.sh autoinstall.sh bin/claude-guarded bin/claude-guarded-e2e lib/*.sh hooks/*.sh scripts/*.sh tests/*.sh tests/lib/*.sh

# 3. All test suites (Node.js 22+)
bash tests/run-all.sh                 # guard, corpus, evaluator, installer, launcher, threat matrix
bash tests/run-all.sh --verbose       # …and list every documented known gap
bash tests/run-all.sh --no-skip       # fail instead of skipping a suite that skips itself
CLAUDE_GUARD_TEST_SANDBOX=1 bash tests/claude-guarded.test.sh   # launcher checks inside a real sandbox
```

To try a change end to end without touching `/opt` or `/etc`:

```bash
./install.sh install --staging --root /tmp/claude-guard-stage
./install.sh check --staging --root /tmp/claude-guard-stage
```

The launcher against that tree (a throwaway `HOME`; never the real one):

```bash
HOME=/tmp/cg-home ./install.sh user --staging --root /tmp/claude-guard-stage
cd /some/project && HOME=/tmp/cg-home CLAUDE_GUARD_TEST=1 \
    CLAUDE_GUARD_TEST_ROOT=/tmp/claude-guard-stage /tmp/cg-home/.local/bin/claude-guarded --dry-run
```

## Style

- Follow [AGENTS.md](AGENTS.md): kebab-case scripts, snake_case functions,
  UPPER_SNAKE constants, quoted variables, `$()`.
- Executable scripts start with `#!/bin/bash` + `set -e`; `lib/*.sh` is
  sourced and must not use `set -e`; the hooks use `set -u` and exit 2 on
  every failure path.
- Security first: never weaken a deny rule without a documented reason and a
  test.
- Everything in English (code comments, messages, docs), and every Markdown
  file under 500 lines: split into `docs/` and link instead of growing one.

## Guard changes

Read [docs/GUARD-RULES.md](docs/GUARD-RULES.md) first: it holds the
non-negotiable rules for the hooks, the "Adding an attack" workflow and the
PR checklist.
