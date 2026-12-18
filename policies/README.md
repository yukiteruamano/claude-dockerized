# Security pattern data (ported)

The `*.json` files in this directory are the rule sets from
**[opencode-policy](https://github.com/tjvjk/opencode-policy)** (`opencode-policy@0.1.4`
on npm), vendored verbatim (apart from `allow-patterns.json`, which is ours):

- `unsafe-tool-patterns.json` — unsafe shell/tool patterns (denies secret exposure,
  exfiltration, reverse shells, destructive commands, cross-workspace access, …)
- `prompt-injection-patterns.json` — instruction-override / prompt-injection patterns
- `allow-patterns.json` — **local**, not upstream: anchored allow rules (templates such as
  `.env.example`, public keys). The text an allow rule matches is cut out of the command
  and the vendored deny rules still judge the rest; the built-in backstops in the hook
  always run, and `guard-eval.js` gives no exemption to chained or substituted input
  (`;`, `&`, `|`, newlines, `$(…)`, backticks, parentheses). An allow rule that matches
  the empty string makes the engine fail closed.

## Local changes to the vendored rules

The upstream data is kept verbatim except for these edits (ids unchanged):

- **Backtracking-free forms.** Rules shaped `A.*B[.*C…]` take quadratic or cubic time
  on a long line that repeats `A` (`python -c ` × 3000 took 70 s for
  `python-while-true`, past the 30 s hook timeout). They are rewritten to
  `^(?=(?<g1>.*?A))\k<g1>(?=(?<g2>.*?B))\k<g2>.*C` with the `m` flag: per line, the
  first `A`, then the first `B` after it, is found once and never revisited (the
  lookahead + backreference makes the step atomic). The first occurrence is always the
  best one when `.*` follows it, so the rule matches exactly the same lines. Rewritten:
  `echo-base64-pipe-decode`, `python-while-true`, `fork-bomb-3`, `fork-bomb-4`,
  `npx-test-json`, `node-e-json`, `dns-exfil-4`, `symlink-etc`, `symlink-root`,
  `symlink-home`, `symlink-proc`, `time-exfil-sleep`, `reverse-shell-perl`,
  `reverse-shell-telnet`, `sed-exec`, `python-base64-decode-eval`, `awk-system`,
  `base64-payload-1`, `base64-payload-2` (the last two first lose their redundant
  `{40,}={0,2}` tail: `{40}` matches the same strings).
- **Upload options in any spelling** (case-sensitive): `curl-post-1` matches
  `-d`/`--data*`/`--json` attached (`-d@f`, `--json @f`, `--data-urlencode @f`) and
  inside a short-option cluster (`-sd@f`); `curl-form` and `curl-upload-1` do the same
  for `-F` and `-T` (`-sT/tmp/x`).

The remaining single `.*` rules stay quadratic on adversarial input; the hook bounds
them instead (commands above 64 KiB are refused and `guard-eval.js` runs under a 15 s
deadline that denies on expiry). `tests/guard-eval.test.mjs` checks that every rewritten
rule carries the `m` flag and still matches its attack.

Upstream ships them for a different agent's plugin API, so instead of depending
on that package, the install copies the rule sets, `VERSION` and
`LICENSE.opencode-policy` root-owned to `/opt/claude-guard/policies/`
(`install.sh` stages them, the root step `install-system.sh` copies them; this
README and `.upstream-version` stay in the repo) and our native hook
(`hooks/claude-guard-bash.sh` via `hooks/guard-eval.js`) evaluates them with
the same first-match semantics (`new RegExp(pattern, flags ?? "i")`).

A rule may carry `admin_bypass: true` (upstream flag for rules aimed at cloud
tenants): `balanced` mode drops those, plus the IDs listed as excluded in
`hooks/guard-eval.js` (broad whole-string rules that fire on ordinary development;
since bash hook v20 also `cat-secret`, `ld-preload`, `ld-library-path`, `curl-sh-1`,
`wget-sh` and `curl-bash`: the hook judges secret reads by the word a reader names,
lets `LD_LIBRARY_PATH=… cmd` and `LD_PRELOAD=… cmd` through (a library the session
can load is a program it can run) and asks before a download is piped into a shell;
since bash hook v21 also `env-direct-4`, `echo-secret`, `cat-idrsa` and `base64-pipe-1`:
the hook refuses a bare `export`, a credential printed by name (`secret-print`), a key
file read and decoded data piped into a shell (`decode-exec`) by what runs, so `next
export`, `echo $API_URL`, `cat src/id_rsa_parser.ts` and `base64 -d <<< …` pass; the
`source-remote` rule is overridden to let a tool's own completion script through,
`source <(kubectl completion bash)`). `strict` refuses the same set as balanced;
a match of any other rule is answered `review|<id>|<reason>` and becomes the reason
of the question strict asks about every command, and an upload rule (`curl-post-1`,
`curl-post-2`, `curl-form`, `curl-put`) that matches outside the command's data words
is answered `upload|<id>|<reason>`, which the hook refuses unless it saw the request
go to this machine. `none` skips the vendored set and keeps only the built-in
backstops.

The tool rules judge the command without its data words (`CGB_DATA`: grep patterns,
commit messages, text echoed or here-documented into a file are blanked by the
hook), the prompt-injection rules its literal form (`CGB_LITERAL`).

To refresh the rules, run `scripts/refresh-policies.sh` (a report) and then
`scripts/refresh-policies.sh --apply`. `.upstream-version` names the release
the vendored files come from (`opencode-policy` 0.1.4) and its sha512; the
script downloads that release and the new one (checked against the registry's
integrity, unpacked and read as JSON only) and merges each rule set by id
(`scripts/policy-merge.mjs`): an upstream change is taken where the vendored
rule is still the base's, a local change above is kept where upstream left the
rule alone, and a rule both changed is a conflict that writes nothing (merge
it by hand, keeping the `[{ "id", "pattern", "reason", "flags"? }]` shape).
`--apply` bumps `VERSION` (a plain integer) and records the new base; then run
the hook suites and update the list above. The script exits 0 when the vendored
files are current, 1 when there is something to merge or review (also after a
successful `--apply`: the change still needs its review and the suites), and 2
on an error or a conflict. `./install.sh check` reports an
installed copy that differs from the repo; rerun `./install.sh install` to
refresh it.

## License / attribution

See `LICENSE.opencode-policy` (MIT License, Copyright (c) 2026, tjvjk). Pattern
research adapted in part from `vakovalskii/topsha` (per upstream README).
