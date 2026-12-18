#!/bin/bash
# Documentation <-> tests traceability for docs/THREAT-MODEL.md: every threat
# in the matrix has a status from the documented vocabulary and names its
# evidence, and is referenced by at least one test; every threat id used in
# the tests exists in the matrix; a "gap" status has an open known-gap marker
# and vice versa.
#
# Usage: bash tests/threat-matrix.test.sh
# shellcheck disable=SC2317  # helpers run via check

set -u

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
T_SUITE="threat-matrix"
# shellcheck source=tests/lib/assert.sh
source "$SCRIPT_DIR/lib/assert.sh"

TM="$REPO_DIR/docs/THREAT-MODEL.md"
SELF="$(basename "${BASH_SOURCE[0]}")"

check "THREAT-MODEL.md exists" [ -s "$TM" ]
check "SECURITY.md links the threat model" grep -q 'docs/THREAT-MODEL.md' "$REPO_DIR/SECURITY.md"

# Matrix rows: "| T-xx | threat | status | evidence |".
rows="$(grep -E '^\| T-[0-9]{2} \|' "$TM")"
ids="$(sed -E 's/^\| (T-[0-9]{2}) \|.*/\1/' <<<"$rows" | sort -u)"
check "the matrix lists threats" [ -n "$ids" ]
assert_eq "$(wc -l <<<"$rows" | tr -d ' ')" "$(wc -l <<<"$ids" | tr -d ' ')" "threat ids are unique"

# Test sources (the suites and the corpus), without this file.
test_refs="$(grep -rhoE 'T-[0-9]{2}' "$REPO_DIR/tests" --exclude="$SELF" | sort -u)"
# Open known-gap markers: corpus known_gap values (a threat id, or a map of
# them per policy mode, parsed as JSON) and Bash `gap T-xx`.
corpus_gaps() {
    node -e '
const fs = require("fs"), path = require("path");
const dir = process.argv[1], out = new Set();
const walk = (v) => {
  if (Array.isArray(v)) return v.forEach(walk);
  if (!v || typeof v !== "object") return;
  for (const [k, x] of Object.entries(v)) {
    if (k !== "known_gap") { walk(x); continue; }
    (typeof x === "string" ? [x] : Object.values(x ?? {})).forEach((t) => out.add(String(t)));
  }
};
for (const f of fs.readdirSync(dir).filter((f) => f.endsWith(".json")))
  walk(JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")));
console.log([...out].join("\n"));
' "$REPO_DIR/tests/fixtures"
}
corpus_gaps_parse() { corpus_gaps >/dev/null; }
check "the corpus known gaps parse" corpus_gaps_parse
open_gaps="$(
    {
        corpus_gaps
        grep -rhoE '^[[:space:]]*gap T-[0-9]{2}' "$REPO_DIR/tests" --exclude="$SELF" --exclude=assert.sh
        grep -rhoE 'report\.check\([^)]*"T-[0-9]{2}"\)' "$REPO_DIR/tests" --exclude="$SELF"
    } | grep -oE 'T-[0-9]{2}' | sort -u
)"

in_list() { grep -qxF -- "$1" <<<"$2"; }
status_ok() { grep -qE '^(mitigated|detected|accepted|opt-in|partial|gap)' <<<"$1"; }

while IFS= read -r id; do
    [ -n "$id" ] || continue
    row="$(grep -E "^\| $id \|" <<<"$rows")"
    status="$(awk -F'|' '{print $4}' <<<"$row" | sed 's/^ *//;s/ *$//')"
    evidence="$(awk -F'|' '{print $5}' <<<"$row" | sed 's/^ *//;s/ *$//')"
    check "$id has a status" [ -n "$status" ]
    check "$id names its evidence" [ -n "$evidence" ]
    check "$id status uses the vocabulary ($status)" status_ok "$status"
    check "$id is referenced by a test" in_list "$id" "$test_refs"
    if grep -qE '^gap' <<<"$status"; then
        check "$id (gap) has an open known-gap marker" in_list "$id" "$open_gaps"
    fi
done <<<"$ids"

while IFS= read -r id; do
    [ -n "$id" ] || continue
    check "$id used in tests exists in the matrix" in_list "$id" "$ids"
done <<<"$test_refs"

# Evidence names real corpus cases of its own threat: every name or glob
# after "corpus" in a row's evidence matches a case of guard-corpus.json
# whose threat is that row's (a case cited under the wrong threat is not
# evidence for it).
corpus_evidence_problems() {
    node -e '
const fs = require("fs");
const [tm, corpusFile] = process.argv.slice(1);
const cases = JSON.parse(fs.readFileSync(corpusFile, "utf8")).cases;
const glob = (g) => new RegExp("^" + g.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
for (const line of fs.readFileSync(tm, "utf8").split("\n")) {
  const m = line.match(/^\| (T-\d\d) \|/);
  if (!m) continue;
  const cells = line.split("|");
  for (const part of cells[cells.length - 2].split(";")) {
    const at = part.indexOf("corpus");
    if (at < 0) continue;
    for (const [, name] of part.slice(at).matchAll(/`([^`]+)`/g)) {
      const re = glob(name), hits = cases.filter((c) => re.test(c.id));
      if (!hits.some((c) => c.threat === m[1]))
        console.log(`${m[1]} cites ${name}: ${hits.length ? "tagged " + [...new Set(hits.map((c) => c.threat))].join(",") : "no such case"}`);
    }
  }
}
' "$TM" "$REPO_DIR/tests/fixtures/guard-corpus.json"
}
evidence_out="$(corpus_evidence_problems 2>&1)"
check "every corpus case a row cites is tagged with that row's threat${evidence_out:+ ($evidence_out)}" [ -z "$evidence_out" ]

gap_status() { grep -qE '\| (gap|partial)' <<<"$1"; }
while IFS= read -r id; do
    [ -n "$id" ] || continue
    row="$(grep -E "^\| $id \|" <<<"$rows")"
    check "$id has an open known gap, so its status is gap/partial" gap_status "$row"
done <<<"$open_gaps"

t_summary
