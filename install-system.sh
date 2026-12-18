#!/bin/bash -p
set -eu # Exit on first error and on unset variables

# install-system.sh - the root step of claude-guard (R-27). `install.sh
# install`, run as yourself, renders and self-tests a stage, then runs this
# script through the privilege tool. Nothing else runs as root.
#
# It runs nothing from the stage or the repository: it copies a closed list of
# files (read with the stage owner's privileges, so a link in the stage reaches
# nothing that user cannot read), checks the small configuration files, writes
# the manifests itself, and swaps the new guard directory in with
# `mv --exchange` (two renames when coreutils lacks it).
#
# Usage: install-system.sh install --stage DIR [options]
#        install-system.sh uninstall [options]
#   --stage DIR   the stage `install.sh install` prepared (DIR/guard, DIR/managed)
#   --prefix DIR  guard directory (default /opt/claude-guard)
#   --root DIR    prepend DIR to the guard and managed directories (scratch tree)
#   --staging     no root and no ownership changes, for a --root tree
#   --force       replace a managed-settings.json/CLAUDE.md not written by
#                 claude-guard (the previous copy is kept as .bak)
#
# Run `./install.sh install` or `./install.sh uninstall` instead of calling
# this script yourself: they prepare the stage and pass these options.

PATH=/usr/bin:/bin
export PATH
umask 022
unset BASH_ENV ENV CDPATH GLOBIGNORE LD_PRELOAD LD_LIBRARY_PATH NODE_OPTIONS NODE_PATH \
    PYTHONPATH PYTHONHOME PYTHONSTARTUP

# The guard directory, file by file (path:mode). install.sh's stage must hold
# exactly these files (tests/guard-install.test.sh keeps the two in step).
GUARD_FILES=(
    claude-guard-bash.sh:755
    claude-guard-file.sh:755
    guard-log.sh:755
    guard-eval.js:644
    guard-audit.js:644
    policies/unsafe-tool-patterns.json:644
    policies/prompt-injection-patterns.json:644
    policies/allow-patterns.json:644
    policies/VERSION:644
    policies/LICENSE.opencode-policy:644
    VERSION:644
    bin/claude-guarded:755
    bin/claude-guarded-e2e:755
    config.example:644
    system.conf:644
    hook-path:644
    policy-mode:644
    homes:644
    .installed-by-claude-guard:644
)
GUARD_DIRS=(policies bin)
MANAGED_FILES=(managed-settings.json CLAUDE.md)
MARKER=.installed-by-claude-guard
MANIFEST=manifest.sha256
MANAGED_MANIFEST=managed.sha256
STATE_NAME=.claude-guard
TRUSTED_PATH="/usr/bin:/bin"
RULES_HEADING="# Security Rules — claude guard"
# No file of the guard is near this size (the largest is ~200 KiB).
MAX_BYTES=4194304

ACTION=""
STAGE=""
PREFIX=/opt/claude-guard
MANAGED_DIR=/etc/claude-code
ROOT=""
PREFIX_SET=false
STAGING=false
FORCE=false

say() { printf 'install-system: %s\n' "$1"; }
warn() { printf 'install-system: warning: %s\n' "$1" >&2; }
fail() {
    printf 'install-system: error: %s\n' "$1" >&2
    exit 1
}
usage() { awk 'NR > 3 && /^#/ { sub(/^# ?/, ""); print; next } NR > 3 { exit }' "${BASH_SOURCE[0]}"; }

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
        install | uninstall) ACTION="$1" ;;
        --stage | --prefix | --root)
            [ $# -ge 2 ] || fail "$1 needs a directory"
            case "$1" in
            --stage) STAGE="$2" ;;
            --prefix) PREFIX="$2" PREFIX_SET=true ;;
            --root) ROOT="$2" ;;
            esac
            shift
            ;;
        --staging) STAGING=true ;;
        --force) FORCE=true ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) fail "unknown option: $1" ;;
        esac
        shift
    done
    [ -n "$ACTION" ] || fail "say install or uninstall (see --help)"
    local d
    for d in "$PREFIX" ${ROOT:+"$ROOT"} ${STAGE:+"$STAGE"}; do
        case "$d" in /?*) ;; *) fail "directories must be absolute paths (not /): $d" ;; esac
        case "$d" in *[[:space:]\"\\]*) fail "directories must not contain spaces, quotes or backslashes: $d" ;; esac
    done
    ROOT="${ROOT%/}"
    HOOK_DIR="$ROOT${PREFIX%/}"
    DEST="$ROOT$MANAGED_DIR"
    LEGACY_DIR="$DEST/hooks-guard"
    STATE_FILE="$DEST/$STATE_NAME"
    RECORDED=""
    if [ -f "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ]; then
        IFS= read -r RECORDED <"$STATE_FILE" || true
        case "$RECORDED" in /?*) ;; *) RECORDED="" ;; esac
    fi
    if [ "$ACTION" = uninstall ] && [ "$PREFIX_SET" = false ] && [ -n "$RECORDED" ]; then
        HOOK_DIR="$RECORDED"
    fi
    if [ "$STAGING" = false ] && [ "$(id -u)" -ne 0 ]; then
        fail "$ACTION writes to $HOOK_DIR and $DEST and needs root: run ./install.sh $ACTION as yourself, it calls the privilege tool"
    fi
}

# Is DIR a guard directory written by claude-guard?
ours() { [ -n "$1" ] && [ -f "$1/$MARKER" ] && [ ! -L "$1" ]; }

make_dir() {
    [ -L "$1" ] && fail "refusing a symlink at $1"
    mkdir -p "$1"
    chmod 755 "$1"
    [ "$STAGING" = true ] || chown 0:0 "$1"
}

# Is the managed file F the one the current install wrote? Its hash in that
# install's managed.sha256; for an install from before the manifest, its
# content (the policy wires the guard, the rules carry their heading).
# 0: written by claude-guard and unchanged (its hash in a manifest of ours);
# 2: claude-guard's but edited since (the hash differs, the content is
# still the guard's: the policy wires our hook, the rules carry our
# heading); 1: anything else, a link included.
managed_ours() {
    local f="$1" name dir want
    [ -L "$f" ] && return 1
    [ -f "$f" ] || return 1
    name="$(basename "$f")"
    for dir in "$RECORDED" "$HOOK_DIR" "$LEGACY_DIR"; do
        ours "$dir" || continue
        # An install older than the managed manifest: its files are taken
        # as the guard's, edited or not (a copy is kept).
        [ -f "$dir/$MANAGED_MANIFEST" ] || return 2
        want="$(awk -v n="$name" '$2 == n { print $1; exit }' "$dir/$MANAGED_MANIFEST")"
        [ -n "$want" ] || continue
        [ "$(sha256sum <"$f" | cut -d' ' -f1)" = "$want" ] && return 0
        break
    done
    case "$name" in
    managed-settings.json) grep -q 'claude-guard-bash\.sh' "$f" 2>/dev/null && return 2 ;;
    CLAUDE.md) [[ "$(head -n1 "$f" 2>/dev/null)" == "$RULES_HEADING"* ]] && return 2 ;;
    esac
    return 1
}

# The guard's own file is replaced (an edit since the install is kept as
# $f.edited, never restored by uninstall: it wires hooks uninstall removes);
# a file that is not the guard's is kept unless --force (then backed up as
# $f.bak, restored by uninstall).
claim_file() {
    local f="$1" rc=0
    [ -e "$f" ] || [ -L "$f" ] || return 0
    managed_ours "$f" || rc=$?
    case "$rc" in
    0) return 0 ;;
    2)
        cp -a "$f" "$f.edited"
        warn "$f was changed since the install: replaced, the edited copy kept as $f.edited"
        return 0
        ;;
    esac
    [ "$FORCE" = true ] || fail "$f exists and was not written by claude-guard; rerun with --force to replace it (kept as $f.bak)"
    cp -a "$f" "$f.bak"
    warn "backed up $f to $f.bak"
}

# The stage is read with its owner's privileges (the user who prepared it),
# never root's: a link or a swapped file in it reaches only what that user
# can read.
stage_reader() {
    READER=()
    [ -d "$STAGE" ] && [ ! -L "$STAGE" ] || fail "no stage at $STAGE"
    [ -d "$STAGE/guard" ] && [ ! -L "$STAGE/guard" ] && [ -d "$STAGE/managed" ] && [ ! -L "$STAGE/managed" ] ||
        fail "$STAGE is not a stage made by ./install.sh install"
    [ "$STAGING" = true ] && return 0
    local owner group perms invoker=""
    owner="$(stat -c %u "$STAGE")"
    group="$(stat -c %g "$STAGE")"
    perms="$(stat -c %a "$STAGE")"
    if [ -n "${SUDO_UID:-}" ]; then
        invoker="$SUDO_UID"
    elif [ -n "${PKEXEC_UID:-}" ]; then
        invoker="$PKEXEC_UID"
    elif [ -n "${DOAS_USER:-}" ]; then
        invoker="$(id -u "$DOAS_USER" 2>/dev/null)" || invoker=""
    fi
    [ "$owner" != 0 ] || fail "the stage $STAGE belongs to root: prepare it as yourself with ./install.sh install"
    [ -z "$invoker" ] || [ "$owner" = "$invoker" ] ||
        fail "the stage $STAGE does not belong to the user who called the privilege tool"
    case "$perms" in *[2367]? | *[2367]) fail "the stage $STAGE is group/other-writable ($perms)" ;; esac
    command -v setpriv >/dev/null 2>&1 || fail "setpriv (util-linux) is needed to read the stage as its owner"
    READER=(setpriv --reuid="$owner" --regid="$group" --clear-groups --no-new-privs --)
}

# copy_in SRC DST MODE: a regular file of the stage, at most MAX_BYTES,
# through a temporary file and a rename in DST's directory.
copy_in() {
    local src="$1" dst="$2" mode="$3" tmp size
    [ -f "$src" ] && [ ! -L "$src" ] || fail "the stage has no regular file ${src#"$STAGE"/}"
    tmp="$(mktemp "$(dirname "$dst")/.tmp.XXXXXX")"
    if ! "${READER[@]}" timeout 30 head -c "$((MAX_BYTES + 1))" -- "$src" >"$tmp"; then
        rm -f "$tmp"
        fail "cannot read ${src#"$STAGE"/} from the stage"
    fi
    size="$(stat -c %s "$tmp")"
    if [ "$size" -gt "$MAX_BYTES" ]; then
        rm -f "$tmp"
        fail "${src#"$STAGE"/} is larger than $MAX_BYTES bytes"
    fi
    chmod "$mode" "$tmp"
    [ "$STAGING" = true ] || chown 0:0 "$tmp"
    mv -fT "$tmp" "$dst"
}

# The stage holds the closed list and nothing else.
check_stage_list() {
    local kind rel entry d ok
    while IFS=' ' read -r kind rel; do
        ok=false
        if [ "$kind" = d ]; then
            for d in "${GUARD_DIRS[@]}"; do [ "$rel" = "$d" ] && ok=true; done
        else
            for entry in "${GUARD_FILES[@]}"; do [ "$rel" = "${entry%:*}" ] && ok=true; done
        fi
        [ "$ok" = true ] || fail "the stage holds guard/$rel, which is not in the closed list (install.sh and install-system.sh differ?)"
    done < <(find "$STAGE/guard" -mindepth 1 \( -type d -printf 'd %P\n' -o -printf 'f %P\n' \))
    while IFS= read -r rel; do
        case " ${MANAGED_FILES[*]} " in *" $rel "*) ;; *) fail "the stage holds managed/$rel, which is not in the closed list" ;; esac
    done < <(find "$STAGE/managed" -mindepth 1 -printf '%P\n')
}

json_ok() {
    if command -v jq >/dev/null 2>&1; then
        jq empty <"$1" >/dev/null 2>&1
    elif command -v python3 >/dev/null 2>&1; then
        python3 -I -c 'import json, sys; json.load(sys.stdin)' <"$1" >/dev/null 2>&1
    elif command -v node >/dev/null 2>&1; then
        node -e 'JSON.parse(require("fs").readFileSync(0, "utf8"))' <"$1" >/dev/null 2>&1
    else
        fail "no JSON parser (jq, python3 or node) in $TRUSTED_PATH"
    fi
}

# The small files the hooks and the launcher read as configuration, checked
# on the root-owned copies.
check_copies() {
    local g="$1" m="$2" line
    [ "$(cat "$g/hook-path")" = "$TRUSTED_PATH" ] || fail "hook-path must be $TRUSTED_PATH"
    case "$(cat "$g/policy-mode")" in strict | balanced | none) ;; *) fail "policy-mode must be strict, balanced or none" ;; esac
    grep -Evq '^[[:space:]]*(#.*)?$|^setting\.(git_readonly=true|git_hardening=true|network=none)$' "$g/system.conf" &&
        fail "system.conf holds a setting other than the floors"
    [ -s "$g/homes" ] || fail "homes is empty"
    while IFS= read -r line; do
        case "$line" in /?*) ;; *) fail "homes holds a line that is not an absolute path other than /: $line" ;; esac
    done <"$g/homes"
    grep -Eqx '[0-9a-f]{40,64}|unknown' "$g/$MARKER" || fail "$MARKER must hold a commit id"
    grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' "$g/VERSION" && [ "$(wc -l <"$g/VERSION")" -eq 1 ] ||
        fail "VERSION must hold one release number (major.minor.patch)"
    json_ok "$m/managed-settings.json" || fail "managed-settings.json is not valid JSON"
    for line in claude-guard-bash.sh claude-guard-file.sh; do
        grep -qF "\"$HOOK_DIR/$line\"" "$m/managed-settings.json" ||
            fail "managed-settings.json does not wire $HOOK_DIR/$line (staged for another --prefix or --root?)"
    done
    [ "$(grep -c '"onFailure": *"block"' "$m/managed-settings.json")" -ge 2 ] ||
        fail "managed-settings.json lets a failing hook through (onFailure)"
    grep -q '"disableAllHooks"' "$m/managed-settings.json" && fail "managed-settings.json disables the hooks"
    return 0
}

# Swap NEW in at HOOK_DIR: one atomic exchange where coreutils has it (9.5+),
# else two renames (the hooks fail closed in between).
swap_in() {
    local new="$1" old
    if [ -L "$HOOK_DIR" ]; then fail "refusing a symlink at $HOOK_DIR"; fi
    if [ ! -e "$HOOK_DIR" ]; then
        mv -T "$new" "$HOOK_DIR"
        return 0
    fi
    if ! ours "$HOOK_DIR"; then
        [ -d "$HOOK_DIR" ] && [ -z "$(ls -A "$HOOK_DIR")" ] ||
            fail "$HOOK_DIR exists and was not written by claude-guard"
        rmdir "$HOOK_DIR"
        mv -T "$new" "$HOOK_DIR"
        return 0
    fi
    if mv --exchange -T "$new" "$HOOK_DIR" 2>/dev/null; then
        old="$new"
    else
        old="$new.old"
        mv -T "$HOOK_DIR" "$old"
        mv -T "$new" "$HOOK_DIR"
    fi
    rm -rf -- "$old"
}

# Every existing directory above the guard dir must be root's and writable by
# no one else, with no symlink on the way: whoever can rename one of them
# can put other hooks where the managed policy looks (what `check` and the
# launcher refuse afterwards, refused here before anything is swapped in).
check_prefix() {
    [ "$STAGING" = true ] && return 0
    local d perms
    d="$(realpath -m "$HOOK_DIR")"
    [ "$d" = "$HOOK_DIR" ] || fail "$HOOK_DIR resolves to $d (a symlink on the way): choose another --prefix"
    d="$(dirname "$d")"
    while :; do
        if [ -e "$d" ]; then
            [ -L "$d" ] && fail "$d is a symlink: choose another --prefix"
            [ "$(stat -c %u "$d")" = 0 ] || fail "$d is not owned by root: choose another --prefix"
            perms="$(stat -c %a "$d")"
            case "$perms" in
            *[2367]? | *[2367]) fail "$d is writable by group or others ($perms): choose another --prefix" ;;
            esac
        fi
        [ "$d" != / ] || break
        d="$(dirname "$d")"
    done
}

do_install() {
    [ -n "$STAGE" ] || fail "install needs --stage (run ./install.sh install, which prepares it)"
    check_prefix
    stage_reader
    check_stage_list
    make_dir "$DEST"
    claim_file "$DEST/managed-settings.json"
    claim_file "$DEST/CLAUDE.md"
    # (an existing parent, /opt or /usr/local/lib, keeps its own mode)
    [ -d "$(dirname "$HOOK_DIR")" ] || make_dir "$(dirname "$HOOK_DIR")"

    local new mnew entry rel f
    new="$(mktemp -d "$(dirname "$HOOK_DIR")/.claude-guard.new.XXXXXX")"
    mnew="$(mktemp -d "$DEST/.claude-guard.new.XXXXXX")"
    CLEANUP=("$new" "$mnew")
    trap 'rm -rf -- "${CLEANUP[@]}"' EXIT
    chmod 755 "$new"
    [ "$STAGING" = true ] || chown 0:0 "$new"
    for rel in "${GUARD_DIRS[@]}"; do make_dir "$new/$rel"; done
    for entry in "${GUARD_FILES[@]}"; do
        rel="${entry%:*}"
        copy_in "$STAGE/guard/$rel" "$new/$rel" "${entry##*:}"
    done
    for f in "${MANAGED_FILES[@]}"; do copy_in "$STAGE/managed/$f" "$mnew/$f" 644; done
    printf '%s\n' "$HOOK_DIR" >"$mnew/$STATE_NAME"
    chmod 644 "$mnew/$STATE_NAME"
    check_copies "$new" "$mnew"

    # The manifests claude-guarded checks before every launch, from the
    # root-owned copies.
    (cd "$new" && find . -type f ! -path "./$MANIFEST" ! -path "./$MANAGED_MANIFEST" -printf '%P\n' |
        LC_ALL=C sort | xargs -d '\n' sha256sum) >"$new/$MANIFEST"
    (cd "$mnew" && sha256sum "${MANAGED_FILES[@]}" "$STATE_NAME") >"$new/$MANAGED_MANIFEST"
    chmod 644 "$new/$MANIFEST" "$new/$MANAGED_MANIFEST"
    [ "$STAGING" = true ] || chown 0:0 "$new/$MANIFEST" "$new/$MANAGED_MANIFEST" "$mnew/$STATE_NAME"

    swap_in "$new"
    for f in "${MANAGED_FILES[@]}" "$STATE_NAME"; do mv -fT "$mnew/$f" "$DEST/$f"; done
    rmdir "$mnew"
    trap - EXIT
    local old
    for old in "$LEGACY_DIR" "$RECORDED"; do
        if [ "$old" != "$HOOK_DIR" ] && ours "$old"; then
            rm -rf -- "$old"
            say "removed the previous install in $old"
        fi
    done
    say "guard installed in $HOOK_DIR (managed policy in $DEST)"
}

# The sha256 managed.sha256 recorded for a managed file, if any.
recorded_hash() {
    [ -f "$HOOK_DIR/$MANAGED_MANIFEST" ] || return 0
    awk -v n="$1" '$2 == n { print $1; exit }' "$HOOK_DIR/$MANAGED_MANIFEST"
}

do_uninstall() {
    if ! ours "$HOOK_DIR" && ! ours "$LEGACY_DIR"; then
        fail "no guard installed by claude-guard in $HOOK_DIR"
    fi
    # Only the files claude-guard wrote: a managed policy that no longer wires
    # the guard, or rules that are not ours, were put there by someone else
    # after the install and stay.
    if grep -q 'claude-guard-bash\.sh' "$DEST/managed-settings.json" 2>/dev/null; then
        rm -f "$DEST/managed-settings.json"
    elif [ -e "$DEST/managed-settings.json" ]; then
        warn "kept $DEST/managed-settings.json: it does not wire the guard"
    fi
    local want got=""
    want="$(recorded_hash CLAUDE.md)"
    [ -f "$DEST/CLAUDE.md" ] && got="$(sha256sum <"$DEST/CLAUDE.md" | cut -d' ' -f1)"
    if [ -n "$got" ] && { [ "$got" = "$want" ] || [[ "$(head -n1 "$DEST/CLAUDE.md")" == "$RULES_HEADING"* ]]; }; then
        rm -f "$DEST/CLAUDE.md"
    elif [ -e "$DEST/CLAUDE.md" ]; then
        warn "kept $DEST/CLAUDE.md: it is not the guard's session rules"
    fi
    rm -f "$STATE_FILE"
    if ours "$HOOK_DIR"; then rm -rf -- "$HOOK_DIR"; fi
    if ours "$LEGACY_DIR"; then rm -rf -- "$LEGACY_DIR"; fi
    local f
    # A backup comes back only where the guard's file was removed: a file
    # kept above is someone else's and stays as it is, with its backup.
    for f in managed-settings.json CLAUDE.md; do
        [ -f "$DEST/$f.bak" ] || continue
        if [ -e "$DEST/$f" ] || [ -L "$DEST/$f" ]; then
            warn "left $DEST/$f.bak in place: $DEST/$f was kept"
        else
            mv -f "$DEST/$f.bak" "$DEST/$f"
            say "restored $DEST/$f from its backup"
        fi
    done
    rmdir "$DEST" 2>/dev/null || true
    say "guard removed from $HOOK_DIR and $DEST"
}

parse_args "$@"
case "$ACTION" in
install) do_install ;;
uninstall) do_uninstall ;;
esac
