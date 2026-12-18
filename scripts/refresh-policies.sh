#!/bin/bash
set -e # Exit on first error

# refresh-policies.sh - compare the vendored rule sets (policies/) with an
# opencode-policy release and, with --apply, take its changes.
#
# The base is the release policies/.upstream-version names. Each rule set is
# merged by id (scripts/policy-merge.mjs): an upstream change is taken where
# the vendored rule is still the base's, a local edit (policies/README.md) is
# kept where upstream did not touch the rule, and a rule both changed is a
# conflict, left as vendored for a review by hand.
#
# Packages are downloaded from the npm registry with curl into a new empty
# directory, checked against the registry's sha512 integrity, unpacked with
# tar and read as JSON; nothing in them is run.
#
# Usage: scripts/refresh-policies.sh [--to VERSION] [--apply]
#   --to VERSION        the release to compare with (default: the latest)
#   --apply             write the merged rule sets, bump policies/VERSION and
#                       record the release in policies/.upstream-version
#   --upstream-dir BASE NEW
#                       two unpacked packages instead of downloads (offline,
#                       tests); NEW's version is read from its package.json
#   --policies DIR      the vendored directory (default: the repository's)
#   -h, --help          this help
#
# Exit: 0 nothing to take, 1 upstream changes to take (applied with --apply),
# 2 a conflict or an error. After --apply run the hook suites, review
# policies/README.md and bump CLAUDE_GUARD_VERSION if the verdicts change.

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
RULE_SETS=(unsafe-tool-patterns.json prompt-injection-patterns.json)
POLICIES="$REPO_ROOT/policies"
TO=""
APPLY=false
BASE_DIR=""
NEW_DIR=""

usage() { awk 'NR > 3 && /^#/ { sub(/^# ?/, ""); print; next } NR > 3 { exit }' "${BASH_SOURCE[0]}"; }
fail() {
    printf 'refresh-policies: %s\n' "$1" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
    --to)
        [ $# -ge 2 ] || fail "--to needs a version"
        TO="$2"
        shift
        ;;
    --apply) APPLY=true ;;
    --upstream-dir)
        [ $# -ge 3 ] || fail "--upstream-dir needs two directories"
        BASE_DIR="$2" NEW_DIR="$3"
        shift 2
        ;;
    --policies)
        [ $# -ge 2 ] || fail "--policies needs a directory"
        POLICIES="$2"
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *) fail "unknown option: $1 (see --help)" ;;
    esac
    shift
done

UPSTREAM_FILE="$POLICIES/.upstream-version"
[ -f "$UPSTREAM_FILE" ] || fail "$UPSTREAM_FILE is missing"
upstream_value() { sed -n "s/^$1=//p" "$UPSTREAM_FILE" | head -n1; }
PACKAGE="$(upstream_value package)"
BASE_VERSION="$(upstream_value version)"
BASE_INTEGRITY="$(upstream_value integrity)"
[[ "$PACKAGE" =~ ^[a-z0-9][a-z0-9._-]*$ ]] && [ -n "$BASE_VERSION" ] || fail "$UPSTREAM_FILE names no package and version"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# fetch VERSION DIR [INTEGRITY]: the package unpacked in DIR/x; prints its
# integrity.
fetch() {
    local version="$1" dir="$2" want="${3:-}" url got
    [[ "$version" =~ ^[0-9A-Za-z.+-]+$ ]] || fail "not a version: $version"
    command -v npm >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 ||
        fail "npm, curl and openssl are needed to download (or pass --upstream-dir)"
    url="$(npm view "$PACKAGE@$version" dist.tarball 2>/dev/null)"
    [ -n "$want" ] || want="$(npm view "$PACKAGE@$version" dist.integrity 2>/dev/null)"
    [[ "$url" == https://registry.npmjs.org/* ]] || fail "unexpected tarball URL for $PACKAGE@$version: $url"
    [[ "$want" == sha512-* ]] || fail "no sha512 integrity for $PACKAGE@$version"
    mkdir -p "$dir/x"
    curl -fsSL --proto '=https' --max-time 60 -o "$dir/pkg.tgz" "$url" || fail "download of $url failed"
    got="sha512-$(openssl dgst -sha512 -binary "$dir/pkg.tgz" | base64 -w0)"
    [ "$got" = "$want" ] || fail "$PACKAGE@$version does not match its integrity ($want)"
    tar -xzf "$dir/pkg.tgz" -C "$dir/x" --no-same-owner --no-same-permissions
    printf '%s' "$got"
}

# The directory of a package that holds the rule sets.
rules_dir() {
    local f
    f="$(find "$1" -name "${RULE_SETS[0]}" -type f -print -quit)"
    [ -n "$f" ] || fail "no ${RULE_SETS[0]} in $1"
    dirname "$f"
}

NEW_INTEGRITY=""
if [ -n "$BASE_DIR" ]; then
    manifest="$(find "$NEW_DIR" -maxdepth 2 -name package.json -type f -print -quit)"
    NEW_VERSION="$(node -e 'try { console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version || "") } catch { console.log("") }' "${manifest:-/dev/null}")"
    [ -n "$NEW_VERSION" ] || NEW_VERSION="${TO:-unknown}"
else
    NEW_VERSION="$TO"
    if [ -z "$NEW_VERSION" ]; then
        NEW_VERSION="$(npm view "$PACKAGE" version 2>/dev/null)" || fail "cannot ask npm for the latest $PACKAGE"
    fi
    fetch "$BASE_VERSION" "$WORK/base" "$BASE_INTEGRITY" >/dev/null
    BASE_DIR="$WORK/base/x"
    NEW_INTEGRITY="$(fetch "$NEW_VERSION" "$WORK/new")"
    NEW_DIR="$WORK/new/x"
fi
BASE_RULES="$(rules_dir "$BASE_DIR")"
NEW_RULES="$(rules_dir "$NEW_DIR")"

printf 'refresh-policies: %s %s (vendored base) -> %s\n' "$PACKAGE" "$BASE_VERSION" "$NEW_VERSION"
total_taken=0 total_conflicts=0
for f in "${RULE_SETS[@]}"; do
    [ -f "$NEW_RULES/$f" ] || fail "$PACKAGE@$NEW_VERSION has no $f"
    report="$(node "$REPO_ROOT/scripts/policy-merge.mjs" "$BASE_RULES/$f" "$NEW_RULES/$f" "$POLICIES/$f" "$WORK/$f")" ||
        fail "cannot merge $f"
    read -r _ taken kept conflicts < <(grep '^summary ' <<<"$report")
    printf '  %s: %d upstream change(s), %d local edit(s) kept, %d conflict(s)\n' "$f" "$taken" "$kept" "$conflicts"
    grep -Ev '^(summary|kept-local) ' <<<"$report" | sed 's/^/    /' || true
    total_taken=$((total_taken + taken))
    total_conflicts=$((total_conflicts + conflicts))
done

if [ "$total_conflicts" -gt 0 ]; then
    printf 'refresh-policies: %d conflict(s): merge those rules by hand; nothing written\n' "$total_conflicts" >&2
    exit 2
fi
if [ "$total_taken" -eq 0 ]; then
    printf 'refresh-policies: nothing to take\n'
    if [ "$APPLY" = true ] && [ "$NEW_VERSION" != "$BASE_VERSION" ] && [ -n "$NEW_INTEGRITY" ]; then
        printf 'package=%s\nversion=%s\nintegrity=%s\n' "$PACKAGE" "$NEW_VERSION" "$NEW_INTEGRITY" >"$WORK/upstream"
        { grep '^#' "$UPSTREAM_FILE"; cat "$WORK/upstream"; } >"$WORK/upstream.new"
        mv -f "$WORK/upstream.new" "$UPSTREAM_FILE"
        printf 'refresh-policies: recorded %s as the base\n' "$NEW_VERSION"
    fi
    exit 0
fi
if [ "$APPLY" = false ]; then
    printf 'refresh-policies: rerun with --apply to take them\n'
    exit 1
fi
for f in "${RULE_SETS[@]}"; do cp "$WORK/$f" "$POLICIES/$f"; done
version="$(cat "$POLICIES/VERSION" 2>/dev/null || echo 0)"
[[ "$version" =~ ^[0-9]+$ ]] || version=0
printf '%s\n' "$((version + 1))" >"$POLICIES/VERSION"
{
    grep '^#' "$UPSTREAM_FILE"
    printf 'package=%s\nversion=%s\n' "$PACKAGE" "$NEW_VERSION"
    [ -n "$NEW_INTEGRITY" ] && printf 'integrity=%s\n' "$NEW_INTEGRITY"
} >"$WORK/upstream.new"
mv -f "$WORK/upstream.new" "$UPSTREAM_FILE"
printf 'refresh-policies: applied; policies/VERSION is now %s. Run the hook suites and review policies/README.md\n' "$((version + 1))"
exit 1
