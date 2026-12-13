#!/bin/bash
set -e # Exit on first error

# install.sh - install claude-guard (native PreToolUse hooks + vendored
# policy data + managed policy) on a host or toolbox install of Claude Code
# (T-38).
#
# Everything goes to the managed scope, root-owned, so the session (which runs
# as the user) cannot rewrite its own guard:
#   /etc/claude-code/managed-settings.json   rendered from config/managed-settings.json
#                                            by lib/render-managed-settings.js
#   /etc/claude-code/CLAUDE.md               config/session-rules.md
#   /etc/claude-code/hooks-guard/            hooks, guard-eval.js, policies/,
#                                            hook-path, policy-mode, homes
#
# Usage: ./install.sh [install|check|uninstall] [options]
#   --policy MODE      strict | balanced (default) | none
#   --home DIR         extra home the file hook treats as the home (repeatable);
#                      default: $HOME and the user's passwd home (in a toolbox
#                      they differ and both are reachable)
#   --no-autoupdate    keep DISABLE_AUTOUPDATER=1 (default: native updates on)
#   --allow-user-hooks let user, project and plugin hooks run too (default:
#                      only the guard's managed hooks; see README.md)
#   --force            replace a managed-settings.json/CLAUDE.md not written
#                      by this installer (the previous copy is kept as .bak)
#   --dest DIR         install somewhere else than /etc/claude-code
#   --staging          DIR is a staging copy for inspection or tests: no root,
#                      no ownership checks (Claude Code never reads it)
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
TRUSTED_PATH="/usr/bin:/bin"

ACTION=install
POLICY=balanced
AUTOUPDATE=keep
HOOKS=managed
FORCE=false
STAGING=false
DEST=/etc/claude-code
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
        --force) FORCE=true ;;
        --dest)
            [ $# -ge 2 ] || { print_error "--dest needs a directory"; exit 1; }
            DEST="$2"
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
    case "$DEST" in
    /*) ;;
    *) print_error "--dest must be an absolute path: $DEST"; exit 1 ;;
    esac
    case "$DEST" in
    *[[:space:]\"\\]*) print_error "--dest must not contain spaces, quotes or backslashes"; exit 1 ;;
    esac
    DEST="${DEST%/}"
    HOOK_DIR="$DEST/hooks-guard"
}

# The user the guard protects: the one who invoked the privilege tool, else us.
target_user() {
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        printf '%s' "$SUDO_USER"
    else
        id -un
    fi
}

# Homes for ./homes: --home values, $HOME (unless it is root's) and the passwd
# home of the target user, canonical, deduplicated.
collect_homes() {
    local user passwd_home h real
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
        for existing in "${HOMES[@]}"; do [ "$existing" = "$real" ] && continue 2; done
        HOMES+=("$real")
        if [ "$h" != "$real" ]; then
            for existing in "${HOMES[@]}"; do [ "$existing" = "$h" ] && continue 2; done
            HOMES+=("${h%/}")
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
        print_error "$ACTION writes to $DEST and needs root."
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
    [ -f "$HOOK_DIR/$MARKER" ] && return 0
    if [ "$FORCE" != true ]; then
        print_error "$f exists and was not written by this installer; rerun with --force to replace it (kept as $f.bak)"
        exit 1
    fi
    cp -a "$f" "$f.bak"
    print_warning "Backed up $f to $f.bak"
}

render_settings() {
    node "$REPO_ROOT/lib/render-managed-settings.js" "$REPO_ROOT/config/managed-settings.json" "$HOOK_DIR" "$POLICY" "$AUTOUPDATE" "$HOOKS"
}

do_install() {
    require_root
    check_trusted_tools
    collect_homes
    local f rendered
    rendered="$(mktemp)"
    trap 'rm -f "$rendered"' EXIT
    render_settings >"$rendered"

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
    put_file "$rendered" "$DEST/managed-settings.json" 644
    put_file "$REPO_ROOT/config/session-rules.md" "$DEST/CLAUDE.md" 644

    print_success "Guard installed in $DEST (policy: $POLICY)"
    print_info "Homes protected: ${HOMES[*]}"
    [ "$HOOKS" = user ] && print_warning "User, project and plugin hooks are allowed: a hook planted in a project's .claude/settings.json runs unchecked in the next session"
    local hint="$0 check"
    [ "$STAGING" = true ] && hint="$hint --staging --dest $DEST"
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

# Run an installed hook on PAYLOAD; prints its exit code.
smoke() {
    local hook="$1" payload="$2" rc=0
    printf '%s' "$payload" | env -i HOME="${HOMES[0]}" CLAUDE_PROJECT_DIR="$SMOKE_PROJECT" \
        "$HOOK_DIR/$hook" >/dev/null 2>&1 || rc=$?
    printf '%s' "$rc"
}

do_check() {
    local f d want got
    [ -d "$HOOK_DIR" ] || { print_error "No guard installed in $DEST"; exit 1; }
    for d in "$DEST" "$HOOK_DIR" "$HOOK_DIR/policies"; do check_owner "$d"; done
    for f in "${HOOK_FILES[@]}"; do
        check_owner "$HOOK_DIR/$f"
        cmp -s "$REPO_ROOT/hooks/$f" "$HOOK_DIR/$f" || problem "$HOOK_DIR/$f differs from the repo copy (reinstall)"
    done
    for f in "${POLICY_FILES[@]}"; do
        check_owner "$HOOK_DIR/policies/$f"
        cmp -s "$REPO_ROOT/policies/$f" "$HOOK_DIR/policies/$f" || problem "$HOOK_DIR/policies/$f differs from the repo copy (reinstall)"
    done
    for f in hook-path policy-mode homes managed-settings.json CLAUDE.md; do
        case "$f" in hook-path | policy-mode | homes) check_owner "$HOOK_DIR/$f" ;; *) check_owner "$DEST/$f" ;; esac
    done
    POLICY="$(head -n1 "$HOOK_DIR/policy-mode" 2>/dev/null || echo balanced)"
    grep -q '"DISABLE_AUTOUPDATER"' "$DEST/managed-settings.json" 2>/dev/null && AUTOUPDATE=off
    grep -q '"allowManagedHooksOnly"' "$DEST/managed-settings.json" 2>/dev/null || HOOKS=user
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
        print_error "$PROBLEMS problem(s) in the guard installed in $DEST"
        exit 1
    fi
    print_success "Guard in $DEST is intact (policy: $POLICY, guard v$(grep -oE 'GUARD_VERSION=[0-9]+' "$HOOK_DIR/claude-guard-bash.sh" | cut -d= -f2))"
}

do_uninstall() {
    require_root
    [ -f "$HOOK_DIR/$MARKER" ] || { print_error "No guard installed by this script in $DEST"; exit 1; }
    rm -f "$DEST/managed-settings.json" "$DEST/CLAUDE.md"
    rm -rf "$HOOK_DIR"
    local f
    for f in managed-settings.json CLAUDE.md; do
        if [ -f "$DEST/$f.bak" ]; then mv -f "$DEST/$f.bak" "$DEST/$f"; print_info "Restored $DEST/$f from its backup"; fi
    done
    rmdir "$DEST" 2>/dev/null || true
    print_success "Guard removed from $DEST"
}

ORIG_ARGS=("$@")
parse_args "$@"
case "$ACTION" in
install) do_install ;;
check) do_check ;;
uninstall) do_uninstall ;;
esac
