#!/bin/bash
# scripts/refresh-policies.sh and scripts/policy-merge.mjs, offline
# (--upstream-dir): an upstream change is taken where the vendored rule is the
# base's, a local edit is kept where upstream left the rule alone, a rule both
# changed is a conflict that writes nothing, and --apply records the release.
#
# Usage: bash tests/refresh-policies.test.sh

set -u

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
T_SUITE="refresh-policies"
# shellcheck source=tests/lib/assert.sh
source "$SCRIPT_DIR/lib/assert.sh"

REFRESH="$REPO_DIR/scripts/refresh-policies.sh"
TMP="$(t_tmpdir)"
trap 'rm -rf "$TMP"' EXIT

if ! command -v node >/dev/null 2>&1; then
    echo "refresh-policies: skipped (node missing)"
    exit 0
fi

rule() { printf '{"id":"%s","pattern":"%s","reason":"r"}' "$1" "$2"; }
rules() {
    local IFS=,
    printf '[%s]\n' "$*"
}
# pkg <dir> <version> <unsafe rules...>: an unpacked package (prompt-injection
# rules stay the same in every version).
pkg() {
    local d="$1" v="$2"
    shift 2
    mkdir -p "$d/package/src/policies"
    printf '{"name":"opencode-policy","version":"%s"}\n' "$v" >"$d/package/package.json"
    rules "$@" >"$d/package/src/policies/unsafe-tool-patterns.json"
    rules "$(rule pi-1 'forget')" >"$d/package/src/policies/prompt-injection-patterns.json"
}
# vendored <unsafe rules...>: a policies/ dir whose base is 1.0.0.
vendored() {
    rm -rf "$TMP/pol"
    mkdir -p "$TMP/pol"
    rules "$@" >"$TMP/pol/unsafe-tool-patterns.json"
    rules "$(rule pi-1 'forget')" >"$TMP/pol/prompt-injection-patterns.json"
    echo 3 >"$TMP/pol/VERSION"
    printf '# base\npackage=opencode-policy\nversion=1.0.0\n' >"$TMP/pol/.upstream-version"
}
# shellcheck disable=SC2120 # arguments come through rc_refresh
refresh() { "$REFRESH" --upstream-dir "$TMP/base" "$TMP/new" --policies "$TMP/pol" "$@" 2>&1; }
rc_refresh() { rc_of refresh "$@"; }
ids() { node -e 'console.log(require(process.argv[1]).map(r=>r.id+"="+r.pattern).join(" "))' "$TMP/pol/unsafe-tool-patterns.json"; }

pkg "$TMP/base" 1.0.0 "$(rule a 'aa')" "$(rule b 'bb')" "$(rule c 'cc')"

# Nothing new upstream; a local edit stays.
pkg "$TMP/new" 1.0.0 "$(rule a 'aa')" "$(rule b 'bb')" "$(rule c 'cc')"
vendored "$(rule a 'aa-local')" "$(rule b 'bb')" "$(rule c 'cc')"
assert_eq "$(rc_refresh)" 0 "refresh: the same release has nothing to take"
check "refresh: a local edit is counted as kept" has_text "1 local edit(s) kept" "$(refresh)"

# Upstream adds, changes and removes rules the vendored copy left alone.
rm -rf "$TMP/new"
pkg "$TMP/new" 1.1.0 "$(rule a 'aa')" "$(rule b 'bb2')" "$(rule d 'dd')"
vendored "$(rule a 'aa-local')" "$(rule b 'bb')" "$(rule c 'cc')"
out="$(refresh)"
assert_eq "$(rc_refresh)" 1 "refresh: upstream changes are reported (exit 1)"
check "refresh: an added rule is named" has_text "added d" "$out"
check "refresh: a changed rule is named" has_text "changed b" "$out"
check "refresh: a removed rule is named" has_text "removed c" "$out"
assert_eq "$(ids)" "a=aa-local b=bb c=cc" "refresh: nothing is written without --apply"
assert_eq "$(rc_refresh --apply)" 1 "refresh --apply: applied (exit 1: review the change)"
assert_eq "$(ids)" "a=aa-local b=bb2 d=dd" "refresh --apply: upstream taken, the local edit kept"
assert_eq "$(cat "$TMP/pol/VERSION")" 4 "refresh --apply: policies/VERSION is bumped"
check "refresh --apply: the new base is recorded" grep -qx 'version=1.1.0' "$TMP/pol/.upstream-version"
check "refresh --apply: the header comment stays" grep -qx '# base' "$TMP/pol/.upstream-version"

# Upstream changed a rule the vendored copy edits: a conflict writes nothing.
rm -rf "$TMP/new"
pkg "$TMP/new" 1.1.0 "$(rule a 'aa-up')" "$(rule b 'bb')" "$(rule c 'cc')"
vendored "$(rule a 'aa-local')" "$(rule b 'bb')" "$(rule c 'cc')"
assert_eq "$(rc_refresh --apply)" 2 "refresh: a rule changed on both sides is a conflict (exit 2)"
check "refresh: the conflict is named" has_text "conflict a" "$(refresh)"
assert_eq "$(ids)" "a=aa-local b=bb c=cc" "refresh: a conflict writes nothing"
check "refresh: the base is not moved on a conflict" grep -qx 'version=1.0.0' "$TMP/pol/.upstream-version"

# A rule set that is not a list of rules is refused.
echo '{"rules":[]}' >"$TMP/pol/unsafe-tool-patterns.json"
assert_eq "$(rc_refresh)" 2 "refresh: a malformed vendored file is an error"
assert_eq "$(rc_of "$REFRESH" --bogus)" 2 "refresh: an unknown option is an error"

# The repository's own base: every vendored rule set has one.
check "refresh: policies/.upstream-version names the vendored release" grep -qx 'version=0.1.4' "$REPO_DIR/policies/.upstream-version"
check "refresh: ...with its integrity" grep -q '^integrity=sha512-' "$REPO_DIR/policies/.upstream-version"

t_summary
