#!/bin/bash
set -e # Exit on first error

# install.sh - install claude-guard (native PreToolUse hooks + vendored
# policy data + managed policy) on a host or toolbox install of Claude Code
# (T-38).
#
# Everything is root-owned, so the session (which runs as the user) cannot
# rewrite its own guard:
#   /opt/claude-guard/                       hooks, guard-eval.js, policies/,
#                                            hook-path, policy-mode, homes
#   /etc/claude-code/managed-settings.json   rendered from config/managed-settings.json
#                                            by lib/render-managed-settings.js,
#                                            wires the hooks in /opt/claude-guard
#   /etc/claude-code/CLAUDE.md               config/session-rules.md
# Claude Code reads the managed policy and rules only from /etc/claude-code.
#
# Usage: ./install.sh [install|check|uninstall] [options]
#   --policy MODE      strict | balanced (default) | none
#   --home DIR         extra home the file hook treats as the home (repeatable);
#                      default: $HOME and the user's passwd home (in a toolbox
#                      they differ and both are reachable)
#   --no-autoupdate    keep DISABLE_AUTOUPDATER=1 (default: native updates on)
#   --allow-user-hooks let user, project and plugin hooks run too (default:
#                      only the guard's managed hooks; see README.md)
#   --allow-dbus       let session commands reach the D-Bus session bus
#                      (default: cut; in a toolbox it is the host's bus and
#                      Flatpak's HostCommand runs commands on the host)
#   --force            replace a managed-settings.json/CLAUDE.md not written
#                      by this installer (the previous copy is kept as .bak)
#   --prefix DIR       guard directory (default /opt/claude-guard)
#   --root DIR         prepend DIR to the guard and managed directories (a
#                      scratch tree; Claude Code never reads it)
#   --staging          no root and no ownership checks, for a --root tree used
#                      for inspection or tests
#   -h, --help         this help
#
# Without --staging, install and uninstall need root: run them with your
# privilege tool, e.g. `sudo --preserve-env=HOME ./install.sh` (HOME
# keeps the toolbox home), or pass --home explicitly.

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
# shellcheck source=lib/ui-lib.sh
source "$REPO_ROOT/lib/ui-lib.sh"

HOOK_FILES=(claude-guard-bash.sh claude-guard-file.sh guard-eval.js)
POLICY_FILES=(unsafe-tool-patterns.json prompt-injection-patterns.json allow-patterns.json VERSION)
MARKER=".installed-by-claude-guard"
# In the managed dir: the guard dir of the current install (one absolute path).
STATE_NAME=".claude-guard"
TRUSTED_PATH="/usr/bin:/bin"

ACTION=install
POLICY=balanced
AUTOUPDATE=keep
HOOKS=managed
DBUS=off
FORCE=false
STAGING=false
PREFIX=/opt/claude-guard
MANAGED_DIR=/etc/claude-code
ROOT=""
PREFIX_SET=false
EXTRA_HOMES=()

# The header comment above, from its first line to the first non-comment line.
usage() { awk 'NR > 3 && /^#/ { sub(/^# ?/, ""); print; next } NR > 3 { exit }' "${BASH_SOURCE[0]}"; }

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
        install | check | uninstall) ACTION="$1" ;;
        --policy)
            [ $# -ge 2 ] || { print_error "--policy needs a value"; exit 1; }
            POLICY="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            [ "$POLICY" = off ] && POLICY=none
            shift
            ;;
        --home)
            [ $# -ge 2 ] || { print_error "--home needs a directory"; exit 1; }
            EXTRA_HOMES+=("$2")
            shift
            ;;
        --no-autoupdate) AUTOUPDATE=off ;;
        --allow-user-hooks) HOOKS=user ;;
        --allow-dbus) DBUS=keep ;;
        --force) FORCE=true ;;
        --prefix | --root)
            [ $# -ge 2 ] || { print_error "$1 needs a directory"; exit 1; }
            if [ "$1" = --prefix ]; then PREFIX="$2"; PREFIX_SET=true; else ROOT="$2"; fi
            shift
            ;;
        --staging) STAGING=true ;;
        -h | --help) usage; exit 0 ;;
        *) print_error "Unknown option: $1"; usage >&2; exit 1 ;;
        esac
        shift
    done
    case "$POLICY" in
    strict | balanced | none) ;;
    *) print_error "Unknown policy mode: $POLICY (strict, balanced or none)"; exit 1 ;;
    esac
    local d
    for d in "$PREFIX" ${ROOT:+"$ROOT"}; do
        case "$d" in
        /?*) ;;
        *) print_error "Directories must be absolute paths (not /): $d"; exit 1 ;;
        esac
        case "$d" in
        *[[:space:]\"\\]*) print_error "Directories must not contain spaces, quotes or backslashes: $d"; exit 1 ;;
        esac
    done
    ROOT="${ROOT%/}"
    HOOK_DIR="$ROOT${PREFIX%/}"
    DEST="$ROOT$MANAGED_DIR"
    # Where the pre-/opt installer put the hooks (removed by install).
    LEGACY_DIR="$DEST/hooks-guard"
    STATE_FILE="$DEST/$STATE_NAME"
    RECORDED=""
    if [ -f "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ]; then
        IFS= read -r RECORDED <"$STATE_FILE" || true
        case "$RECORDED" in /?*) ;; *) RECORDED="" ;; esac
    fi
    # check and uninstall find the install where it was put.
    if [ "$ACTION" != install ] && [ "$PREFIX_SET" = false ] && [ -n "$RECORDED" ]; then
        HOOK_DIR="$RECORDED"
    fi
}

# Is DIR a guard directory written by this installer?
ours() { [ -n "$1" ] && [ -f "$1/$MARKER" ] && [ ! -L "$1" ]; }

# The user the guard protects: the one who invoked the privilege tool, else us.
# The user the guard protects: the one who ran sudo, pkexec or doas (run as
# root without any of them, e.g. su -c, only --home and $HOME count).
target_user() {
    local name=""
    if [ "$(id -u)" -eq 0 ]; then
        if [ -n "${SUDO_USER:-}" ]; then
            name="$SUDO_USER"
        elif [ -n "${PKEXEC_UID:-}" ]; then
            name="$(getent passwd "$PKEXEC_UID" 2>/dev/null | cut -d: -f1)"
        elif [ -n "${DOAS_USER:-}" ]; then
            name="$DOAS_USER"
        fi
    fi
    [ -n "$name" ] || name="$(id -un)"
    printf '%s' "$name"
}

# Homes for ./homes: --home values, $HOME (unless it is root's) and the passwd
# home of the target user, canonical, deduplicated, with every other spelling
# that reaches the same directory (T-38): the /home -> /var/home symlink of an
# ostree host, and the host filesystem a toolbox mounts at /run/host.
add_home() {
    local h="${1%/}" existing
    [ -n "$h" ] || return 0
    for existing in "${HOMES[@]}"; do [ "$existing" = "$h" ] && return 0; done
    HOMES+=("$h")
}

collect_homes() {
    local user passwd_home h real alias
    local -a raw=("${EXTRA_HOMES[@]}")
    user="$(target_user)"
    passwd_home="$(getent passwd "$user" 2>/dev/null | cut -d: -f6)"
    [ -n "${HOME:-}" ] && [ "$HOME" != /root ] && raw+=("$HOME")
    [ -n "$passwd_home" ] && raw+=("$passwd_home")
    HOMES=()
    for h in "${raw[@]}"; do
        case "$h" in
        /?*) ;;
        *) print_error "Home must be an absolute path: $h"; exit 1 ;;
        esac
        case "$h" in
        *$'\n'* | *$'\r'*) print_error "Home must not contain line breaks"; exit 1 ;;
        esac
        real="$(realpath -m "$h")"
        [ "$real" = / ] && { print_error "/ is not a home"; exit 1; }
        add_home "$real"
        [ "$h" != "$real" ] && add_home "$h"
        # /home/<user> when it resolves to the same directory (/home -> /var/home)
        case "$real" in
        /var/home/?*)
            alias="/home/${real#/var/home/}"
            [ "$(realpath -m "$alias")" = "$real" ] && add_home "$alias"
            ;;
        esac
        # the same directory through the host filesystem of a toolbox
        if [ -d "/run/host$real" ] && [ "$(stat -c '%d:%i' "/run/host$real" 2>/dev/null)" = "$(stat -c '%d:%i' "$real" 2>/dev/null)" ]; then
            add_home "/run/host$real"
        fi
    done
    [ "${#HOMES[@]}" -gt 0 ] || { print_error "No home found; pass --home"; exit 1; }
}

# The hooks run tools from TRUSTED_PATH only, never the user's PATH (T-04).
check_trusted_tools() {
    local tool missing=() parser=false
    for tool in bash node timeout sed grep tr realpath cat dirname; do
        PATH="$TRUSTED_PATH" command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
    done
    for tool in jq python3 node; do
        PATH="$TRUSTED_PATH" command -v "$tool" >/dev/null 2>&1 && parser=true
    done
    if [ "${#missing[@]}" -gt 0 ] || [ "$parser" = false ]; then
        print_error "The guard needs these tools in $TRUSTED_PATH: ${missing[*]:-a JSON parser (jq, python3 or node)}"
        print_info "Install them with the system package manager (e.g. dnf install nodejs jq), not with nvm or into ~/.local/bin"
        exit 1
    fi
}

require_root() {
    [ "$STAGING" = true ] && return 0
    if [ "$(id -u)" -ne 0 ]; then
        print_error "$ACTION writes to $HOOK_DIR and $DEST and needs root."
        print_info "Run: sudo --preserve-env=HOME $0 $ACTION ${ORIG_ARGS[*]}"
        exit 1
    fi
}

# Install SRC as DEST_FILE with MODE (root:root unless staging), via a temp
# file + rename in the same directory, never through a symlink.
put_file() {
    local src="$1" dst="$2" mode="$3" tmp
    tmp="$(mktemp "$(dirname "$dst")/.tmp.XXXXXX")"
    cat "$src" >"$tmp"
    chmod "$mode" "$tmp"
    [ "$STAGING" = true ] || chown 0:0 "$tmp"
    mv -fT "$tmp" "$dst"
}

put_text() {
    local text="$1" dst="$2" tmp
    tmp="$(mktemp)"
    printf '%s\n' "$text" >"$tmp"
    put_file "$tmp" "$dst" 644
    rm -f "$tmp"
}

make_dir() {
    local d="$1"
    if [ -L "$d" ]; then print_error "Refusing a symlink at $d"; exit 1; fi
    mkdir -p "$d"
    chmod 755 "$d"
    [ "$STAGING" = true ] || chown 0:0 "$d"
}

# A managed file we did not write is kept unless --force (then backed up).
claim_file() {
    local f="$1"
    [ -e "$f" ] || [ -L "$f" ] || return 0
    if ours "$HOOK_DIR" || ours "$LEGACY_DIR" || ours "$RECORDED"; then return 0; fi
    if [ "$FORCE" != true ]; then
        print_error "$f exists and was not written by this installer; rerun with --force to replace it (kept as $f.bak)"
        exit 1
    fi
    cp -a "$f" "$f.bak"
    print_warning "Backed up $f to $f.bak"
}

render_settings() {
    node "$REPO_ROOT/lib/render-managed-settings.js" "$REPO_ROOT/config/managed-settings.json" "$HOOK_DIR" "$POLICY" "$AUTOUPDATE" "$HOOKS" "$DBUS"
}

do_install() {
    require_root
    check_trusted_tools
    collect_homes
    local f
    # global: the EXIT trap runs after this function's locals are gone
    RENDERED="$(mktemp)"
    trap 'rm -f "$RENDERED"' EXIT
    render_settings >"$RENDERED"

    make_dir "$DEST"
    claim_file "$DEST/managed-settings.json"
    claim_file "$DEST/CLAUDE.md"
    make_dir "$HOOK_DIR"
    make_dir "$HOOK_DIR/policies"
    for f in "${HOOK_FILES[@]}"; do
        case "$f" in *.sh) put_file "$REPO_ROOT/hooks/$f" "$HOOK_DIR/$f" 755 ;; *) put_file "$REPO_ROOT/hooks/$f" "$HOOK_DIR/$f" 644 ;; esac
    done
    for f in "${POLICY_FILES[@]}"; do
        put_file "$REPO_ROOT/policies/$f" "$HOOK_DIR/policies/$f" 644
    done
    put_text "$TRUSTED_PATH" "$HOOK_DIR/hook-path"
    put_text "$POLICY" "$HOOK_DIR/policy-mode"
    put_text "$(printf '%s\n' "${HOMES[@]}")" "$HOOK_DIR/homes"
    put_text "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)" "$HOOK_DIR/$MARKER"
    put_file "$RENDERED" "$DEST/managed-settings.json" 644
    put_file "$REPO_ROOT/config/session-rules.md" "$DEST/CLAUDE.md" 644
    put_text "$HOOK_DIR" "$STATE_FILE"
    local old
    for old in "$LEGACY_DIR" "$RECORDED"; do
        if [ "$old" != "$HOOK_DIR" ] && ours "$old"; then
            rm -rf "$old"
            print_info "Removed the previous install in $old"
        fi
    done

    print_success "Guard installed in $HOOK_DIR (policy: $POLICY; managed policy in $DEST)"
    print_info "Homes protected: ${HOMES[*]}"
    [ "$HOOKS" = user ] && print_warning "User, project and plugin hooks are allowed: a hook planted in a project's .claude/settings.json runs unchecked in the next session"
    local hint="$0 check"
    [ "$PREFIX" = /opt/claude-guard ] || hint="$hint --prefix $PREFIX"
    [ -n "$ROOT" ] && hint="$hint --root $ROOT"
    [ "$STAGING" = true ] && hint="$hint --staging"
    print_info "Restart running Claude Code sessions; verify with: $hint"
}

# --- check ---------------------------------------------------------------

PROBLEMS=0
problem() { print_error "$1"; PROBLEMS=$((PROBLEMS + 1)); }

# Root-owned and not writable by group/other (the session runs as the user).
check_owner() {
    local p="$1" owner perms
    [ "$STAGING" = true ] && return 0
    [ -L "$p" ] && { problem "$p is a symlink"; return 0; }
    owner="$(stat -c '%u' "$p" 2>/dev/null)" || { problem "$p is missing"; return 0; }
    perms="$(stat -c '%a' "$p")"
    [ "$owner" = 0 ] || problem "$p is not owned by root (uid $owner): the session could rewrite it"
    case "$perms" in
    *[2367]? | *[2367]) problem "$p is group/other-writable ($perms)" ;;
    esac
}

# Every directory above the guard: a writable one would let the session swap
# the guard directory itself.
check_ancestors() {
    local d
    [ "$STAGING" = true ] && return 0
    d="$(realpath -m "$HOOK_DIR")"
    [ "$d" = "$HOOK_DIR" ] || problem "$HOOK_DIR resolves to $d (a symlink on the way)"
    d="$(dirname "$d")"
    while [ "$d" != / ]; do
        check_owner "$d"
        d="$(dirname "$d")"
    done
}

# Run an installed hook on PAYLOAD; prints its exit code.
smoke() {
    local hook="$1" payload="$2" rc=0
    printf '%s' "$payload" | env -i HOME="${HOMES[0]}" CLAUDE_PROJECT_DIR="$SMOKE_PROJECT" \
        "$HOOK_DIR/$hook" >/dev/null 2>&1 || rc=$?
    printf '%s' "$rc"
}

do_check() {
    local f d want got
    [ -d "$HOOK_DIR" ] || { print_error "No guard installed in $HOOK_DIR"; exit 1; }
    for d in "$DEST" "$HOOK_DIR" "$HOOK_DIR/policies"; do check_owner "$d"; done
    check_ancestors
    [ -e "$LEGACY_DIR" ] && problem "$LEGACY_DIR is left from a previous install (reinstall to remove it)"
    for f in "${HOOK_FILES[@]}"; do
        check_owner "$HOOK_DIR/$f"
        cmp -s "$REPO_ROOT/hooks/$f" "$HOOK_DIR/$f" || problem "$HOOK_DIR/$f differs from the repo copy (reinstall)"
    done
    for f in "${POLICY_FILES[@]}"; do
        check_owner "$HOOK_DIR/policies/$f"
        cmp -s "$REPO_ROOT/policies/$f" "$HOOK_DIR/policies/$f" || problem "$HOOK_DIR/policies/$f differs from the repo copy (reinstall)"
    done
    for f in hook-path policy-mode homes managed-settings.json CLAUDE.md "$STATE_NAME"; do
        case "$f" in hook-path | policy-mode | homes) check_owner "$HOOK_DIR/$f" ;; *) check_owner "$DEST/$f" ;; esac
    done
    [ "$RECORDED" = "$HOOK_DIR" ] || problem "$STATE_FILE does not name $HOOK_DIR (reinstall)"
    POLICY="$(head -n1 "$HOOK_DIR/policy-mode" 2>/dev/null || echo balanced)"
    grep -q '"DISABLE_AUTOUPDATER"' "$DEST/managed-settings.json" 2>/dev/null && AUTOUPDATE=off
    grep -q '"allowManagedHooksOnly"' "$DEST/managed-settings.json" 2>/dev/null || HOOKS=user
    grep -q '"DBUS_SESSION_BUS_ADDRESS"' "$DEST/managed-settings.json" 2>/dev/null || DBUS=keep
    want="$(render_settings)" || problem "cannot render the managed policy"
    got="$(cat "$DEST/managed-settings.json" 2>/dev/null)"
    [ "$want" = "$got" ] || problem "$DEST/managed-settings.json differs from the rendered policy (reinstall)"
    cmp -s "$REPO_ROOT/config/session-rules.md" "$DEST/CLAUDE.md" || problem "$DEST/CLAUDE.md differs from config/session-rules.md"

    mapfile -t HOMES <"$HOOK_DIR/homes"
    [ "${#HOMES[@]}" -gt 0 ] || HOMES=("${HOME:-/nonexistent}")
    SMOKE_PROJECT="$(mktemp -d)"
    trap 'rm -rf "$SMOKE_PROJECT"' EXIT
    [ "$(smoke claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}')" = 0 ] ||
        problem "bash hook refuses a harmless command (tools missing from $(cat "$HOOK_DIR/hook-path")?)"
    [ "$(smoke claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_ed25519"}}')" = 2 ] ||
        problem "bash hook does not deny a private key read"
    [ "$(smoke claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$SMOKE_PROJECT/ok.txt\",\"content\":\"x\"}}")" = 0 ] ||
        problem "file hook refuses a write inside the project"
    [ "$(smoke claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"${HOMES[0]}/.bashrc\",\"content\":\"x\"}}")" = 2 ] ||
        problem "file hook does not deny a write to the home"

    if [ "$PROBLEMS" -gt 0 ]; then
        print_error "$PROBLEMS problem(s) in the guard installed in $HOOK_DIR"
        exit 1
    fi
    print_success "Guard in $HOOK_DIR is intact (policy: $POLICY, guard v$(grep -oE 'GUARD_VERSION=[0-9]+' "$HOOK_DIR/claude-guard-bash.sh" | cut -d= -f2))"
}

do_uninstall() {
    require_root
    if ! ours "$HOOK_DIR" && ! ours "$LEGACY_DIR"; then
        print_error "No guard installed by this script in $HOOK_DIR"
        exit 1
    fi
    # Only the files this installer wrote: a managed policy that no longer
    # wires the guard, or rules that are not ours, were put there by someone
    # else after the install and stay.
    if grep -q 'claude-guard-bash\.sh' "$DEST/managed-settings.json" 2>/dev/null; then
        rm -f "$DEST/managed-settings.json"
    elif [ -e "$DEST/managed-settings.json" ]; then
        print_warning "Kept $DEST/managed-settings.json: it does not wire the guard (not written by this installer)"
    fi
    # (an older copy of the rules still carries their heading)
    if cmp -s "$REPO_ROOT/config/session-rules.md" "$DEST/CLAUDE.md" ||
        [ "$(head -n1 "$DEST/CLAUDE.md" 2>/dev/null)" = "$(head -n1 "$REPO_ROOT/config/session-rules.md")" ]; then
        rm -f "$DEST/CLAUDE.md"
    elif [ -e "$DEST/CLAUDE.md" ]; then
        print_warning "Kept $DEST/CLAUDE.md: it is not the guard's session rules"
    fi
    rm -f "$STATE_FILE"
    if ours "$HOOK_DIR"; then rm -rf "$HOOK_DIR"; fi
    if ours "$LEGACY_DIR"; then rm -rf "$LEGACY_DIR"; fi
    local f
    for f in managed-settings.json CLAUDE.md; do
        if [ -f "$DEST/$f.bak" ]; then mv -f "$DEST/$f.bak" "$DEST/$f"; print_info "Restored $DEST/$f from its backup"; fi
    done
    rmdir "$DEST" 2>/dev/null || true
    print_success "Guard removed from $HOOK_DIR and $DEST"
}

ORIG_ARGS=("$@")
parse_args "$@"
case "$ACTION" in
install) do_install ;;
check) do_check ;;
uninstall) do_uninstall ;;
esac
