#!/bin/bash
set -e # Exit on first error

# install.sh - install claude-guard (native PreToolUse hooks + vendored
# policy data + managed policy + the claude-guarded sandbox launcher) on a
# host or toolbox install of Claude Code (T-38, T-40).
#
# Everything is root-owned, so the session (which runs as the user) cannot
# rewrite its own guard. Run `install` as yourself: it renders and self-tests
# a stage under ~/.cache/claude-guard, then calls the privilege tool for the
# root step alone, install-system.sh, which copies a closed list of files and
# swaps the guard directory in (R-27):
#   /opt/claude-guard/                       hooks, guard-log.sh, guard-eval.js,
#                                            guard-audit.js, policies/,
#                                            hook-path, policy-mode, homes,
#                                            bin/claude-guarded,
#                                            bin/claude-guarded-e2e,
#                                            system.conf, config.example,
#                                            VERSION, the marker, manifests
#   /etc/claude-code/managed-settings.json   rendered from config/managed-settings.json
#                                            by lib/render-managed-settings.js,
#                                            wires the hooks in /opt/claude-guard
#   /etc/claude-code/CLAUDE.md               config/session-rules.md
# Claude Code reads the managed policy and rules only from /etc/claude-code.
#
# The user side of claude-guarded (`user`, run as yourself, no root):
#   ~/.local/bin/claude-guarded              link to the installed launcher
#   ~/.config/claude-guard/auto.conf         detected PATH tools and variables
#                                            (rewritten by every `user`)
#   ~/.config/claude-guard/config, env       yours (created once, kept)
# The hooks write their audit log (every refusal and question) to
# ~/.local/state/claude-guard/audit.jsonl of the homes recorded here; read it
# with `claude-guarded --audit`. Nothing here creates or removes it.
#
# Usage: ./install.sh [install|check|uninstall|user] [options]
#   --policy MODE      strict | balanced (default) | none
#   --home DIR         extra home the file hook treats as the home (repeatable);
#                      default: $HOME and the user's passwd home (in a toolbox
#                      they differ and both are reachable)
#   --no-autoupdate    set DISABLE_AUTOUPDATER=1 (default: native updates on)
#   --allow-user-hooks let user, project and plugin hooks run too (default:
#                      only the guard's managed hooks; see docs/INSTALL.md)
#   --allow-dbus       let session commands reach the D-Bus session bus
#                      (default: cut; in a toolbox it is the host's bus and
#                      Flatpak's HostCommand runs commands on the host)
#   --git-writable     claude-guarded: let the user config make .git writable
#                      (default: read-only in every sandboxed session)
#   --network-none     claude-guarded: no network in any sandboxed session
#   --git-hardening-optional
#                      let claude-guarded's setting.git_hardening=false turn the
#                      refusal of git clean -f, reset --hard and forced pushes
#                      into a confirmation (default: always refused)
#   --force            replace a managed-settings.json/CLAUDE.md that is not
#                      the guard's (kept as .bak; the guard's own, edited
#                      since, is replaced without it and kept as .edited);
#                      with `user`, move a claude-guarded that is not a link
#                      aside (.bak)
#   --prefix DIR       guard directory (default /opt/claude-guard)
#   --root DIR         prepend DIR to the guard and managed directories (a
#                      scratch tree; Claude Code never reads it)
#   --staging          no root and no ownership checks, for a --root tree used
#                      for inspection or tests
#   --dry-run          user: print what would be detected, write nothing
#   --remove           user: remove the link and auto.conf (config and env stay)
#   --print-auto-conf  print the auto.conf `user` would write, nothing else
#   -h, --help         this help
#
# Run every action as yourself, never through sudo: install and uninstall
# call the privilege tool (sudo, else doas) for install-system.sh alone.
# Run them from the toolbox you start Claude Code in: its $HOME is recorded
# as a home. `user` runs from the shell you start Claude Code from (its PATH
# and exported variables are detected).

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
# shellcheck source=lib/ui-lib.sh
source "$REPO_ROOT/lib/ui-lib.sh"

HOOK_FILES=(claude-guard-bash.sh claude-guard-file.sh guard-log.sh guard-eval.js guard-audit.js)
POLICY_FILES=(unsafe-tool-patterns.json prompt-injection-patterns.json allow-patterns.json VERSION LICENSE.opencode-policy)
MARKER=".installed-by-claude-guard"
# Hash lists of the install, read by claude-guarded before every launch.
MANIFEST=manifest.sha256
MANAGED_MANIFEST=managed.sha256
# In the managed dir: the guard dir of the current install (one absolute path).
STATE_NAME=".claude-guard"
TRUSTED_PATH="/usr/bin:/bin"

ACTION=install
POLICY=balanced
AUTOUPDATE=keep
HOOKS=managed
DBUS=off
GIT_FLOOR=true
GIT_HARDENING_FLOOR=true
NETWORK_NONE=false
DRY_RUN=false
REMOVE=false
PRINT_AUTO=false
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
        install | check | uninstall | user) ACTION="$1" ;;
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
        --git-writable) GIT_FLOOR=false ;;
        --git-hardening-optional) GIT_HARDENING_FLOOR=false ;;
        --network-none) NETWORK_NONE=true ;;
        --dry-run) DRY_RUN=true ;;
        --remove) REMOVE=true ;;
        --print-auto-conf) ACTION=user PRINT_AUTO=true ;;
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
    # check, uninstall and user find the install where it was put.
    if [ "$ACTION" != install ] && [ "$PREFIX_SET" = false ] && [ -n "$RECORDED" ]; then
        HOOK_DIR="$RECORDED"
    fi
}

# Is DIR a guard directory written by this installer?
ours() { [ -n "$1" ] && [ -f "$1/$MARKER" ] && [ ! -L "$1" ]; }

# The user the guard protects: us. Only a run as root (a root `--staging` run;
# `install` refuses root) asks who ran sudo, pkexec or doas (run as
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

# install and uninstall run as the user the guard protects; only
# install-system.sh runs as root (R-27).
require_user() {
    [ "$STAGING" = true ] && return 0
    if [ "$(id -u)" -eq 0 ]; then
        print_error "Run $ACTION as yourself, not as root: it calls the privilege tool for the root step alone (install-system.sh)"
        print_info "Run: $0 $ACTION ${ORIG_ARGS[*]}"
        exit 1
    fi
    if [ "${CLAUDE_GUARDED:-}" = 1 ]; then
        print_error "This is a claude-guarded session (no privilege tool works here): run $ACTION from a plain shell"
        exit 1
    fi
}

# Run install-system.sh with ARGS: directly for a staged tree, through the
# privilege tool otherwise.
root_step() {
    local script="$REPO_ROOT/install-system.sh" tool
    [ -n "$ROOT" ] && set -- "$@" --root "$ROOT"
    [ "$FORCE" = true ] && set -- "$@" --force
    if [ "$STAGING" = true ]; then
        bash "$script" "$@" --staging
        return
    fi
    for tool in sudo doas; do
        command -v "$tool" >/dev/null 2>&1 && break
        tool=""
    done
    if [ -z "$tool" ]; then
        print_error "No privilege tool (sudo or doas) found: as root, run $script $*"
        return 1
    fi
    print_info "Root step: $tool $script $*"
    "$tool" "$script" "$@"
}

render_settings() {
    node "$REPO_ROOT/lib/render-managed-settings.js" "$REPO_ROOT/config/managed-settings.json" "$HOOK_DIR" "$POLICY" "$AUTOUPDATE" "$HOOKS" "$DBUS"
}

# The floors of every claude-guarded session (T-40); the policy floor is
# ./policy-mode.
system_conf() {
    printf '# system.conf: floors for every claude-guarded session. The user config\n'
    printf '# and --policy may be stricter, never weaker. Written by install.sh.\n'
    [ "$GIT_FLOOR" = true ] && printf 'setting.git_readonly=true\n'
    # Read by the bash hook too: destructive git stays refused in every
    # session, sandboxed or not (T-41).
    [ "$GIT_HARDENING_FLOOR" = true ] && printf 'setting.git_hardening=true\n'
    [ "$NETWORK_NONE" = true ] && printf 'setting.network=none\n'
    return 0
}

# Do the manifests still describe the install? (check)
manifests_ok() {
    local expected actual
    [ -f "$HOOK_DIR/$MANIFEST" ] && [ -f "$HOOK_DIR/$MANAGED_MANIFEST" ] || return 1
    expected="$(cut -c67- "$HOOK_DIR/$MANIFEST" | LC_ALL=C sort)"
    actual="$(cd "$HOOK_DIR" && find . -type f ! -path "./$MANIFEST" ! -path "./$MANAGED_MANIFEST" -printf '%P\n' | LC_ALL=C sort)"
    [ "$expected" = "$actual" ] &&
        (cd "$HOOK_DIR" && sha256sum --quiet --strict -c "$MANIFEST" >/dev/null 2>&1) &&
        (cd "$DEST" && sha256sum --quiet --strict -c "$HOOK_DIR/$MANAGED_MANIFEST" >/dev/null 2>&1)
}

# Usage: version_line <guard dir>
# "claude-guard v0.1.0 (bash v25, file v20, policies 3)", from what DIR holds.
version_line() {
    local d="$1" rel bash_v file_v pol
    rel="$(head -n1 "$d/VERSION" 2>/dev/null)" || rel=""
    bash_v="$(grep -m1 -oE 'CLAUDE_GUARD_VERSION=[0-9]+' "$d/claude-guard-bash.sh" 2>/dev/null | cut -d= -f2)"
    file_v="$(grep -m1 -oE 'CLAUDE_GUARD_VERSION=[0-9]+' "$d/claude-guard-file.sh" 2>/dev/null | cut -d= -f2)"
    pol="$(head -n1 "$d/policies/VERSION" 2>/dev/null)" || pol=""
    printf 'claude-guard v%s (bash v%s, file v%s, policies %s)\n' "${rel:-?}" "${bash_v:-?}" "${file_v:-?}" "${pol:-?}"
}

# The stage install-system.sh copies (its closed list): STAGE/guard becomes
# the guard dir, STAGE/managed holds the two managed files. The manifests and
# the .claude-guard state are written by the root step itself.
build_stage() {
    local g="$STAGE/guard" m="$STAGE/managed" f
    mkdir -p "$g/policies" "$g/bin" "$m"
    for f in "${HOOK_FILES[@]}"; do
        install -m "$(case "$f" in *.sh) echo 755 ;; *) echo 644 ;; esac)" "$REPO_ROOT/hooks/$f" "$g/$f"
    done
    for f in "${POLICY_FILES[@]}"; do install -m 644 "$REPO_ROOT/policies/$f" "$g/policies/$f"; done
    install -m 755 "$REPO_ROOT/bin/claude-guarded" "$REPO_ROOT/bin/claude-guarded-e2e" "$g/bin/"
    install -m 644 "$REPO_ROOT/share/config.example" "$g/config.example"
    install -m 644 "$REPO_ROOT/VERSION" "$g/VERSION"
    system_conf >"$g/system.conf"
    printf '%s\n' "$TRUSTED_PATH" >"$g/hook-path"
    printf '%s\n' "$POLICY" >"$g/policy-mode"
    printf '%s\n' "${HOMES[@]}" >"$g/homes"
    printf '%s\n' "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)" >"$g/$MARKER"
    render_settings >"$m/managed-settings.json"
    install -m 644 "$REPO_ROOT/config/session-rules.md" "$m/CLAUDE.md"
    chmod 644 "$g/system.conf" "$g/hook-path" "$g/policy-mode" "$g/homes" "$g/$MARKER" "$m/managed-settings.json"
}

# The staged guard must parse and judge before root copies it: the four
# canary calls of `check`, on the staged hooks.
selftest_stage() {
    local g="$STAGE/guard" f
    for f in claude-guard-bash.sh claude-guard-file.sh guard-log.sh bin/claude-guarded bin/claude-guarded-e2e; do
        bash -n "$g/$f" || { print_error "Stage self-test: $f does not parse"; return 1; }
    done
    for f in guard-eval.js guard-audit.js; do
        node --check "$g/$f" || { print_error "Stage self-test: $f does not parse"; return 1; }
    done
    for f in "$g/policies/"*.json "$STAGE/managed/managed-settings.json"; do
        node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' "$f" ||
            { print_error "Stage self-test: ${f#"$STAGE"/} is not valid JSON"; return 1; }
    done
    SMOKE_PROJECT="$(mktemp -d)"
    PROBLEMS=0
    smoke_all "$g"
    [ "$PROBLEMS" -eq 0 ] || { print_error "Stage self-test failed: nothing was installed"; return 1; }
}

do_install() {
    require_user
    check_trusted_tools
    collect_homes
    case "${HOME:-}" in
    "" | /root) print_warning "No home of yours is recorded from \$HOME: the hooks keep no audit log for a toolbox home (R-13); pass --home" ;;
    esac
    # (globals: the EXIT trap runs after this function's locals are gone)
    mkdir -p "$HOME/.cache/claude-guard"
    STAGE="$(mktemp -d "$HOME/.cache/claude-guard/stage.XXXXXX")"
    SMOKE_PROJECT=""
    trap 'rm -rf "$STAGE" ${SMOKE_PROJECT:+"$SMOKE_PROJECT"}' EXIT
    build_stage
    selftest_stage || exit 1
    root_step install --stage "$STAGE" --prefix "$PREFIX" || {
        print_error "The root step failed: the guard was not changed"
        exit 1
    }

    print_success "Guard installed in $HOOK_DIR (policy: $POLICY; managed policy in $DEST)"
    print_info "Homes protected: ${HOMES[*]}"
    [ "$HOOKS" = user ] && print_warning "User, project and plugin hooks are allowed: a hook planted in a project's .claude/settings.json runs unchecked in the next session"
    local -a where=()
    [ "$PREFIX_SET" = true ] && where+=(--prefix "$PREFIX")
    [ -n "$ROOT" ] && where+=(--root "$ROOT")
    [ "$STAGING" = true ] && where+=(--staging)
    if [ "$STAGING" = false ]; then
        "$REPO_ROOT/install.sh" check "${where[@]}" || exit 1
    fi
    print_info "Restart running Claude Code sessions"
    print_info "Sandboxed sessions: run '$0 user${where[*]:+ ${where[*]}}' as yourself, then 'claude-guarded' in a project"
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

# Run hook DIR/HOOK on PAYLOAD; prints its exit code.
smoke() {
    local hook="$1/$2" payload="$3" rc=0
    # (The session id marks the call as a self-test: the audit log skips it.)
    printf '%s' "{\"session_id\":\"claude-guard-selftest\",${payload#\{}" | env -i HOME="${HOMES[0]}" CLAUDE_PROJECT_DIR="$SMOKE_PROJECT" \
        "$hook" >/dev/null 2>&1 || rc=$?
    printf '%s' "$rc"
}

# The canary calls, on the hooks in DIR (installed, or staged by install):
# one allowed and one refused call per hook.
smoke_all() {
    local d="$1"
    [ "$(smoke "$d" claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}')" = 0 ] ||
        problem "bash hook refuses a harmless command (tools missing from $(cat "$d/hook-path")?)"
    [ "$(smoke "$d" claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_ed25519"}}')" = 2 ] ||
        problem "bash hook does not deny a private key read"
    [ "$(smoke "$d" claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$SMOKE_PROJECT/ok.txt\",\"content\":\"x\"}}")" = 0 ] ||
        problem "file hook refuses a write inside the project"
    [ "$(smoke "$d" claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"${HOMES[0]}/.bashrc\",\"content\":\"x\"}}")" = 2 ] ||
        problem "file hook does not deny a write to the home"
    return 0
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
    for f in hook-path policy-mode homes system.conf config.example VERSION "$MARKER" bin bin/claude-guarded \
        "$MANIFEST" "$MANAGED_MANIFEST" managed-settings.json CLAUDE.md "$STATE_NAME"; do
        case "$f" in managed-settings.json | CLAUDE.md | "$STATE_NAME") check_owner "$DEST/$f" ;; *) check_owner "$HOOK_DIR/$f" ;; esac
    done
    for f in claude-guarded claude-guarded-e2e; do
        check_owner "$HOOK_DIR/bin/$f"
        cmp -s "$REPO_ROOT/bin/$f" "$HOOK_DIR/bin/$f" || problem "$HOOK_DIR/bin/$f differs from the repo copy (reinstall)"
    done
    cmp -s "$REPO_ROOT/share/config.example" "$HOOK_DIR/config.example" ||
        problem "$HOOK_DIR/config.example differs from share/config.example (reinstall)"
    cmp -s "$REPO_ROOT/VERSION" "$HOOK_DIR/VERSION" || problem "$HOOK_DIR/VERSION differs from the repo's VERSION (reinstall)"
    grep -Evq '^[[:space:]]*(#.*)?$|^setting\.(git_readonly=true|git_hardening=true|network=none)$' "$HOOK_DIR/system.conf" 2>/dev/null &&
        problem "$HOOK_DIR/system.conf holds unexpected settings (reinstall)"
    [ "$RECORDED" = "$HOOK_DIR" ] || problem "$STATE_FILE does not name $HOOK_DIR (reinstall)"
    POLICY="$(head -n1 "$HOOK_DIR/policy-mode" 2>/dev/null || echo balanced)"
    grep -q '"DISABLE_AUTOUPDATER"' "$DEST/managed-settings.json" 2>/dev/null && AUTOUPDATE=off
    grep -q '"allowManagedHooksOnly"' "$DEST/managed-settings.json" 2>/dev/null || HOOKS=user
    grep -q '"DBUS_SESSION_BUS_ADDRESS"' "$DEST/managed-settings.json" 2>/dev/null || DBUS=keep
    want="$(render_settings)" || problem "cannot render the managed policy"
    got="$(cat "$DEST/managed-settings.json" 2>/dev/null)"
    [ "$want" = "$got" ] || problem "$DEST/managed-settings.json differs from the rendered policy (reinstall)"
    cmp -s "$REPO_ROOT/config/session-rules.md" "$DEST/CLAUDE.md" || problem "$DEST/CLAUDE.md differs from config/session-rules.md"
    manifests_ok || problem "the manifests in $HOOK_DIR do not match the install: claude-guarded refuses to start (reinstall)"

    mapfile -t HOMES <"$HOOK_DIR/homes"
    [ "${#HOMES[@]}" -gt 0 ] || HOMES=("${HOME:-/nonexistent}")
    # (In $TMPDIR, shared with the host in a toolbox: the hooks refuse a
    # project in ~/.cache; mktemp makes it private. R-26, accepted.)
    SMOKE_PROJECT="$(mktemp -d)"
    trap 'rm -rf "$SMOKE_PROJECT"' EXIT
    smoke_all "$HOOK_DIR"

    if [ "$PROBLEMS" -gt 0 ]; then
        print_error "$PROBLEMS problem(s) in the guard installed in $HOOK_DIR"
        exit 1
    fi
    print_success "Guard in $HOOK_DIR is intact: $(version_line "$HOOK_DIR"), policy $POLICY"
}

# The root step removes only what claude-guard wrote (install-system.sh).
do_uninstall() {
    require_user
    if ! ours "$HOOK_DIR" && ! ours "$LEGACY_DIR"; then
        print_error "No guard installed by this script in $HOOK_DIR"
        exit 1
    fi
    local -a args=(uninstall)
    [ "$PREFIX_SET" = true ] && args+=(--prefix "$PREFIX")
    root_step "${args[@]}" || exit 1
    print_success "Guard removed from $HOOK_DIR and $DEST"
    print_info "'$0 user --remove' removes the claude-guarded link and auto.conf"
}

# --- user side of claude-guarded (no root, T-40) ---------------------------

USER_BIN_DIR="$HOME/.local/bin"
# Where the launcher reads it: always below $HOME, whatever XDG_CONFIG_HOME
# says (a project's .envrc could point that into the repository; R-9).
USER_CONFIG_DIR="$HOME/.config/claude-guard"

# protected_source, env_key_forbidden and the ~/.claude lists come from the
# installed launcher itself, so the detection never proposes a mount or a
# variable the launcher would refuse.
is_protected() (
    # shellcheck source=bin/claude-guarded
    source "$LAUNCHER_SRC"
    protected_source "$(canonical "$1")"
)
env_name_ok() (
    [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || exit 1
    # shellcheck source=bin/claude-guarded
    source "$LAUNCHER_SRC"
    ! env_key_forbidden "$1"
)
# ~/.claude entries the sandbox binds read-only (neither runtime state nor
# always read-only): candidates for agent.rw=.
readonly_claude_entries() (
    # shellcheck source=bin/claude-guarded
    source "$LAUNCHER_SRC"
    local path entry e skip
    for path in "$CLAUDE_REAL"/* "$CLAUDE_REAL"/.[!.]* "$CLAUDE_REAL"/..?*; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        entry="${path##*/}"
        case "$entry" in *.lock) continue ;; esac
        skip=false
        for e in "${AGENT_RW_DEFAULT[@]}" "${AGENT_RO_FORCED[@]}" "${AGENT_TMP[@]}"; do
            [ "$entry" = "$e" ] && skip=true
        done
        [ "$skip" = true ] || printf '%s\n' "$entry"
    done
    return 0
)
# A directory the launcher accepts as mount.tool.
tool_home_ok() (
    # shellcheck source=bin/claude-guarded
    source "$LAUNCHER_SRC"
    dir="$(canonical "$1")"
    ! protected_source "$dir" && ! persistence_fixed "$dir" dir
)
# A directory of ~/.config the launcher shows read-only (config.ro=NAME).
config_ro_ok() (
    # shellcheck source=bin/claude-guarded
    source "$LAUNCHER_SRC"
    [ ! -L "$HOME_REAL/.config/$1" ] && ! config_name_refused "$1" ro >/dev/null
)
# Usage: ask_tool <timeout> <program> <args...>: what the program prints
# (first line), run from the home so a project's configuration does not
# steer it; nothing when it is not installed or fails.
ask_tool() {
    local secs="$1"
    shift
    command -v "$1" >/dev/null 2>&1 || return 0
    (cd "$HOME_REAL" && timeout "$secs" "$@" 2>/dev/null </dev/null | head -n 1) || true
}
under_home() { [[ "$1" == "$HOME_REAL/"* ]]; }
# shellcheck disable=SC2088 # a literal ~ for the config file
tilde() { if under_home "$1"; then printf '~/%s' "${1#"$HOME_REAL"/}"; else printf '%s' "$1"; fi; }

# The directory to mount for a file a PATH link points to: the tool's own
# root (~/.local/share/uv, ~/.bun/install), never the whole home.
install_root() {
    local rel="${1#"$HOME_REAL"/}"
    local -a parts
    IFS=/ read -r -a parts <<<"$rel"
    if [ "${parts[0]}" = .local ] && [ "${#parts[@]}" -ge 4 ]; then
        printf '%s/.local/%s/%s' "$HOME_REAL" "${parts[1]}" "${parts[2]}"
    elif [ "${#parts[@]}" -ge 3 ]; then
        printf '%s/%s/%s' "$HOME_REAL" "${parts[0]}" "${parts[1]}"
    else
        printf '%s/%s' "$HOME_REAL" "${parts[0]}"
    fi
}

# auto.conf on stdout: settings derived from this shell and ~/.claude.json.
detect_auto_conf() {
    local d real link target root name joined entry kept=""
    local -a entries=() path_out=() ro=() names=() skipped=() ro_entries=() tools=() cfg_ro=()
    local -A seen_ro=() seen_path=() seen_name=()
    # The launcher's default mounts are not repeated.
    seen_ro["$HOME_REAL/.local/bin"]=1
    seen_ro["$HOME_REAL/.local/share/claude"]=1

    # Toolchain homes, as the tools name them: Cargo's, Go's and Bun's (one
    # that exists, or whose tool is installed and will make it), and pnpm's
    # store. Read-only in the sandbox, but with setting.tool_homes=cache (the
    # default) what the tool downloads into follows setting.cache. A
    # directory that looks like nothing a toolchain made (a GOPATH pointed at
    # ~/Documents) is left out. Go is asked (`go env GOPATH` also reads go's
    # own env file: GOPATH=~/.golang set with `go env -w`), the variables
    # otherwise.
    local spec tool gopath="${GOPATH:-}" gopath_asked=""
    if [ -z "$gopath" ]; then
        gopath="$(ask_tool 10 go env GOPATH)"
        gopath_asked="${gopath%%:*}"
    fi
    gopath="${gopath%%:*}"
    # rustup's toolchains (rust-analyzer and clippy are components there, and a
    # rust-toolchain.toml makes cargo download one) and uv's interpreters and
    # tools (`uv sync` fetches the Python a project pins; a project's .venv
    # links to it) are toolchain homes too.
    for spec in "cargo:${CARGO_HOME:-$HOME_REAL/.cargo}" "go:${gopath:-$HOME_REAL/go}" \
        "bun:${BUN_INSTALL:-$HOME_REAL/.bun}" "pnpm:${PNPM_HOME:-$HOME_REAL/.local/share/pnpm}/store" \
        "rustup:${RUSTUP_HOME:-$HOME_REAL/.rustup}" "uv:${XDG_DATA_HOME:-$HOME_REAL/.local/share}/uv"; do
        tool="${spec%%:*}"
        d="${spec#*:}"
        [[ "$d" == /* ]] || continue
        d="$(realpath -m "$d")"
        under_home "$d" || continue
        if [ -d "$d" ]; then
            [ -z "$(ls -A "$d")" ] || [ -d "$d/bin" ] || [ -d "$d/pkg" ] || [ -d "$d/registry" ] ||
                [ -d "$d/install" ] || [ -d "$d/toolchains" ] || [ -d "$d/python" ] || [ -d "$d/tools" ] ||
                [ "$tool" = pnpm ] || {
                skipped+=("$(tilde "$d") for $tool (does not look like its home)")
                continue
            }
        else
            [ "$tool" != pnpm ] && command -v "$tool" >/dev/null 2>&1 || continue
        fi
        if ! tool_home_ok "$d"; then
            skipped+=("$(tilde "$d") for $tool (protected location)")
            continue
        fi
        tools+=("$d")
    done
    in_tool_home() {
        local t
        for t in "${tools[@]}"; do
            [ "$1" = "$t" ] || [[ "$1" == "$t/"* ]] && return 0
        done
        return 1
    }

    # Version managers: their shims and the versions' own bin directories are
    # on PATH, but a shim is a script that looks into the manager's home and
    # a runtime needs its lib directory next to bin: the whole home is
    # mounted, read-only (a version is installed outside the session). Only a
    # directory the manager has really made (its marker directory exists).
    local marker
    for spec in "pyenv:${PYENV_ROOT:-$HOME_REAL/.pyenv}:versions" "nvm:${NVM_DIR:-$HOME_REAL/.nvm}:versions" \
        "volta:${VOLTA_HOME:-$HOME_REAL/.volta}:tools" \
        "mise:${MISE_DATA_DIR:-${XDG_DATA_HOME:-$HOME_REAL/.local/share}/mise}:installs" \
        "asdf:${ASDF_DATA_DIR:-$HOME_REAL/.asdf}:installs" "sdkman:${SDKMAN_DIR:-$HOME_REAL/.sdkman}:candidates"; do
        IFS=: read -r tool d marker <<<"$spec"
        [[ "$d" == /* ]] || continue
        d="$(realpath -m "$d")"
        under_home "$d" && [ -d "$d/$marker" ] || continue
        if is_protected "$d"; then
            skipped+=("$(tilde "$d") for $tool (protected location)")
            continue
        fi
        [ -z "${seen_ro[$d]:-}" ] && ro+=("$d") && seen_ro[$d]=1
    done
    # Packages a PATH program loads from elsewhere in the home: pnpm's global
    # packages (its bin/ holds shell shims into them, not links, so the PATH
    # scan below cannot follow them; PNPM_HOME is used even when its bin is
    # off PATH) and pip's --user site-packages (the scripts pip puts in
    # ~/.local/bin import from there). Read-only.
    local -a extra=()
    d="$(ask_tool 10 pnpm root -g)"
    while [[ "${d##*/}" == node_modules || "${d##*/}" =~ ^v[0-9]+$ ]]; do d="${d%/*}"; done
    [ -n "$d" ] && extra+=("$d")
    [ -n "${PNPM_HOME:-}" ] && [ -d "$PNPM_HOME/global" ] && extra+=("$PNPM_HOME/global")
    d="$(ask_tool 10 python3 -I -m site --user-site)"
    [ -n "$d" ] && extra+=("$d")
    for d in "${extra[@]}"; do
        [[ "$d" == /* ]] || continue
        d="$(realpath -m "$d")"
        under_home "$d" && [ -d "$d" ] || continue
        in_tool_home "$d" && continue
        if is_protected "$d"; then
            skipped+=("$(tilde "$d") (protected location)")
            continue
        fi
        [ -z "${seen_ro[$d]:-}" ] && ro+=("$d") && seen_ro[$d]=1
    done

    # pipenv keeps every project's virtualenv in one directory of the home:
    # read-write, so `pipenv install` works in the session.
    local -a rw=()
    d="$(realpath -m "${WORKON_HOME:-${XDG_DATA_HOME:-$HOME_REAL/.local/share}/virtualenvs}")"
    if under_home "$d" && [ -d "$d" ] && command -v pipenv >/dev/null 2>&1; then
        if tool_home_ok "$d"; then rw+=("$d"); else skipped+=("$(tilde "$d") for pipenv (protected location)"); fi
    fi

    # PATH: system directories stay (the root is there read-only), home
    # directories are mounted read-only, anything hidden in the sandbox is
    # dropped.
    IFS=: read -r -a entries <<<"$PATH"
    for d in "${entries[@]}"; do
        [ -n "$d" ] && [ -d "$d" ] || continue
        real="$(realpath -m "$d")"
        [ -n "${seen_path[$real]:-}" ] && continue
        seen_path[$real]=1
        if under_home "$real"; then
            # A tool installed in ~/.config (composer's global vendor/bin):
            # that directory of ~/.config, read-only, when the launcher shows it.
            if [[ "$real" == "$HOME_REAL/.config/"*/* ]]; then
                name="${real#"$HOME_REAL"/.config/}"
                name="${name%%/*}"
                if config_ro_ok "$name"; then
                    path_out+=("$(tilde "$real")")
                    [ -z "${seen_name["config:$name"]:-}" ] && cfg_ro+=("$name") && seen_name["config:$name"]=1
                else
                    skipped+=("$(tilde "$real") (~/.config/$name is never shown)")
                fi
                continue
            fi
            if is_protected "$real"; then
                skipped+=("$(tilde "$real") (protected location)")
                continue
            fi
            path_out+=("$(tilde "$real")")
            # A toolchain home brings its own bin/ (mount.tool below).
            in_tool_home "$real" && continue
            [ -z "${seen_ro[$real]:-}" ] && ro+=("$real") && seen_ro[$real]=1
            # Links out of the directory: mount the tool roots they need.
            for link in "$real"/*; do
                [ -L "$link" ] || continue
                target="$(realpath -m "$link")"
                [ -e "$target" ] && under_home "$target" || continue
                [[ "$target" == "$real"/* ]] && continue
                in_tool_home "$target" && continue
                root="$(install_root "$target")"
                [ -n "${seen_ro[$root]:-}" ] && continue
                seen_ro[$root]=1
                if is_protected "$root"; then
                    skipped+=("$(tilde "$root") for ${link##*/} (protected location)")
                    continue
                fi
                ro+=("$root")
            done
        elif [ -n "$HOST_HOME_REAL" ] && [[ "$real" == "$HOST_HOME_REAL/"* ]]; then
            skipped+=("$real (host home, hidden)")
        else
            case "$real" in
            /tmp | /tmp/* | /run | /run/* | /var/mnt/* | /var/log/journal/* | /var/lib/systemd/coredump/*)
                skipped+=("$real (hidden in the sandbox)")
                ;;
            *) path_out+=("$real") ;;
            esac
        fi
    done
    [[ " ${path_out[*]} " == *" /usr/bin "* ]] || path_out+=(/usr/bin)
    [[ " ${path_out[*]} " == *" /bin "* ]] || path_out+=(/bin)

    # A read-write mount may hold no PATH directory (the launcher refuses the
    # whole configuration then, on every start): one that does (an activated
    # virtualenv's bin) is shown read-only instead.
    local clash
    local -a rw_kept=()
    for d in "${rw[@]}"; do
        clash=""
        for entry in "${path_out[@]}"; do
            real="$(realpath -m "${entry/#\~/$HOME_REAL}")"
            if [ "$real" = "$d" ] || [[ "$real" == "$d"/* ]] || [[ "$d" == "$real"/* ]]; then
                clash=1
                break
            fi
        done
        if [ -n "$clash" ]; then
            skipped+=("$(tilde "$d") read-write (a PATH directory is inside it; mounted read-only)")
            [ -z "${seen_ro[$d]:-}" ] && ro+=("$d") && seen_ro[$d]=1
        else
            rw_kept+=("$d")
        fi
    done
    rw=("${rw_kept[@]}")

    # Variables: what ~/.claude.json interpolates (${VAR}, ${VAR:-default} in
    # MCP server definitions) and the exported API keys and Claude Code
    # settings.
    if [ -f "$HOME_REAL/.claude.json" ]; then
        while IFS= read -r name; do
            names+=("$name")
        done < <(grep -oE '\$\{[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}' "$HOME_REAL/.claude.json" |
            sed -E 's/^\$\{([A-Za-z_][A-Za-z0-9_]*).*/\1/' | LC_ALL=C sort -u)
    fi
    while IFS= read -r name; do
        names+=("$name")
    done < <(compgen -e | grep -E '_API_(KEY|TOKEN)$|^ANTHROPIC_|^CLAUDE_CODE_' | LC_ALL=C sort)

    mapfile -t ro_entries < <(readonly_claude_entries)

    printf '# Generated by install.sh user on %s; rewritten by every `install.sh user`.\n' "$(date -u +%Y-%m-%dT%H:%MZ)"
    printf '# Do not edit: override or extend it in config (setting.autodetect=false\n'
    printf '# there ignores this file).\n\n'
    printf '# PATH inside the sandbox (from the installing shell).\n'
    joined="$(printf '%s:' "${path_out[@]}")"
    printf 'setting.path=%s\n' "${joined%:}"
    printf '\n# Home directories on that PATH and the tool roots their links need.\n'
    # Sorted, a directory comes before what it contains: nested ones are
    # covered already.
    if [ "${#ro[@]}" -gt 0 ]; then
        while IFS= read -r -d '' d; do
            [ -n "$kept" ] && [[ "$d" == "$kept/"* ]] && continue
            kept="$d"
            printf 'mount.ro=%s\n' "$(tilde "$d")"
        done < <(printf '%s\0' "${ro[@]}" | LC_ALL=C sort -z -u)
    fi
    if [ "${#cfg_ro[@]}" -gt 0 ]; then
        printf '\n# Directories of ~/.config a PATH directory is in: read-only.\n'
        for name in "${cfg_ro[@]}"; do printf 'config.ro=%s\n' "$name"; done
    fi
    printf '\n# Toolchain homes: read-only; what the tool downloads into (crates, Go\n'
    printf '# modules, the pnpm store) follows setting.cache (setting.tool_homes in\n'
    printf '# config: cache, the default; ro; or rw, writable but for their program\n'
    printf '# directories). Install tools there yourself, outside the session.\n'
    for d in "${tools[@]}"; do printf 'mount.tool=%s\n' "$(tilde "$d")"; done
    # go's own env file (~/.config/go/env) is hidden in the sandbox (it can
    # hold a GOPROXY with a password): a GOPATH set there only reaches the
    # session through the environment.
    if [ -n "$gopath_asked" ] && [ "$gopath_asked" != "$HOME_REAL/go" ] &&
        [[ " ${tools[*]} " == *" $(realpath -m "$gopath_asked") "* ]]; then
        printf '# GOPATH is set in go'\''s own env file, hidden in the sandbox: add\n'
        printf '# GOPATH=%s to the env file (or export it) so go finds it there.\n' "$gopath_asked"
    fi
    if [ "${#rw[@]}" -gt 0 ]; then
        printf '\n# Virtualenvs kept in the home (pipenv): read-write.\n'
        for d in "${rw[@]}"; do printf 'mount.rw=%s\n' "$(tilde "$d")"; done
    fi
    printf '\n# Variables passed by name from the shell that starts claude-guarded\n'
    printf '# (~/.claude.json references, exported *_API_KEY/_TOKEN, ANTHROPIC_*,\n'
    printf '# CLAUDE_CODE_*). Values are read at each launch, never stored here.\n'
    for name in "${names[@]}"; do
        [ -n "${seen_name[$name]:-}" ] && continue
        seen_name[$name]=1
        if ! env_name_ok "$name"; then
            printf '# %s refused: it controls the sandbox or the runtime\n' "$name"
        elif [ -n "${!name+x}" ]; then
            printf 'env.pass=%s\n' "$name"
        else
            printf '# %s is not exported in the installing shell (set it, or add it to env)\n' "$name"
            printf 'env.pass=%s\n' "$name"
        fi
    done
    if [ "${#ro_entries[@]}" -gt 0 ]; then
        printf '\n# ~/.claude entries read-only in the session (agent.rw=NAME in config\n'
        printf '# makes one writable):\n'
        for entry in "${ro_entries[@]}"; do printf '#   %s\n' "$entry"; done
    fi
    if [ "${#skipped[@]}" -gt 0 ]; then
        printf '\n# Not mounted:\n'
        for d in "${skipped[@]}"; do printf '#   %s\n' "$d"; done
    fi
    return 0
}

# The lines of log $2 matching $1, indented, on stderr; its last five lines
# when none does, so a failure is never reported without its reason. (A
# `grep | sed || tail` never reaches tail: the pipeline's status is sed's.)
show_log_problems() {
    if grep -qE "$1" "$2"; then
        grep -E "$1" "$2" | sed 's/^/    /' >&2
    else
        tail -n 5 "$2" | sed 's/^/    /' >&2
    fi
}

# Run the user's launcher (the staged tree through the test seam).
run_launcher() {
    if [ "$STAGING" = true ]; then
        CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$ROOT" "$USER_BIN_DIR/claude-guarded" "$@"
    else
        "$USER_BIN_DIR/claude-guarded" "$@"
    fi
}

do_user() {
    if [ "$(id -u)" -eq 0 ]; then
        print_error "user writes ~/.config/claude-guard and ~/.local/bin/claude-guarded: run it as yourself, without root"
        exit 1
    fi
    local launcher="$HOOK_DIR/bin/claude-guarded" link="$USER_BIN_DIR/claude-guarded" tool tmp
    HOME_REAL="$(realpath -m "$HOME")"
    # The host home as the launcher finds it (a box whose passwd names its
    # own home has one too): its PATH directories are hidden in the sandbox.
    HOST_HOME_REAL=""
    if [ -f "$launcher" ]; then
        # shellcheck source=bin/claude-guarded
        HOST_HOME_REAL="$(source "$launcher" >/dev/null 2>&1 && printf '%s' "$HOST_HOME_REAL")" || HOST_HOME_REAL=""
    fi
    if [ -z "$HOST_HOME_REAL" ]; then
        HOST_HOME_REAL="$(getent passwd "$(id -un)" 2>/dev/null | cut -d: -f6)"
        [ -n "$HOST_HOME_REAL" ] && HOST_HOME_REAL="$(realpath -m "$HOST_HOME_REAL")"
    fi

    if [ "$REMOVE" = true ] && [ "$DRY_RUN" = true ]; then
        # --dry-run writes nothing, --remove included: say what would go.
        if [ -L "$link" ] && [[ "$(readlink "$link")" == */bin/claude-guarded ]]; then
            print_info "dry run: would remove $link"
        fi
        [ -e "$USER_CONFIG_DIR/auto.conf" ] && print_info "dry run: would remove $USER_CONFIG_DIR/auto.conf"
        print_info "dry run: nothing removed; $USER_CONFIG_DIR/config and env would stay"
        return 0
    fi
    if [ "$REMOVE" = true ]; then
        if [ -L "$link" ] && [[ "$(readlink "$link")" == */bin/claude-guarded ]]; then
            rm -f "$link"
            print_info "Removed $link"
        fi
        rm -f "$USER_CONFIG_DIR/auto.conf"
        print_success "claude-guarded user side removed; kept $USER_CONFIG_DIR/config and env"
        return 0
    fi

    if [ ! -x "$launcher" ]; then
        print_error "No claude-guarded in $HOOK_DIR: install the guard first ($0 install, as yourself)"
        exit 1
    fi
    LAUNCHER_SRC="$launcher"
    if [ "$PRINT_AUTO" = true ]; then
        # The detection alone, for autoinstall.sh --diff.
        detect_auto_conf
        return 0
    fi
    # Where the launcher looks for them: the system directories alone (a
    # staged tree is a test, run with the caller's PATH like the test seam).
    local look="$TRUSTED_PATH"
    [ "$STAGING" = true ] && look="$PATH"
    for tool in bwrap node sha256sum find getent; do
        PATH="$look" command -v "$tool" >/dev/null 2>&1 || { print_error "claude-guarded needs $tool in $look (the launcher looks nowhere else)"; exit 1; }
    done

    if [ "$DRY_RUN" = true ]; then
        print_info "auto.conf ($USER_CONFIG_DIR/auto.conf) would be:"
        detect_auto_conf | sed 's/^/    /'
        [ -f "$USER_CONFIG_DIR/config" ] || print_info "config would be created from $HOOK_DIR/config.example"
        print_info "link: $link -> $launcher"
        print_info "dry run: nothing written"
        return 0
    fi

    mkdir -p "$USER_CONFIG_DIR" "$USER_BIN_DIR"
    chmod 700 "$USER_CONFIG_DIR"
    tmp="$(mktemp "$USER_CONFIG_DIR/.auto.conf.XXXXXX")"
    detect_auto_conf >"$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$USER_CONFIG_DIR/auto.conf"
    print_info "Detected: $(grep -c '^mount.ro=' "$USER_CONFIG_DIR/auto.conf") read-only mounts, $(grep -c '^mount.tool=' "$USER_CONFIG_DIR/auto.conf") toolchain homes, $(grep -c '^env.pass=' "$USER_CONFIG_DIR/auto.conf") variables ($USER_CONFIG_DIR/auto.conf)"
    if [ ! -f "$USER_CONFIG_DIR/config" ]; then
        install -m 0600 "$HOOK_DIR/config.example" "$USER_CONFIG_DIR/config"
        print_info "Config written: $USER_CONFIG_DIR/config"
    fi
    if [ ! -f "$USER_CONFIG_DIR/env" ]; then
        (
            umask 077
            printf '# KEY=VALUE secrets for claude-guarded sessions (one per line; quotes optional, nothing expanded).\n' >"$USER_CONFIG_DIR/env"
        )
        print_info "Secrets file written: $USER_CONFIG_DIR/env (chmod 600)"
    fi

    if [ -L "$link" ] || [ ! -e "$link" ]; then
        ln -sfn "$launcher" "$link"
    elif [ "$FORCE" = true ]; then
        mv -f "$link" "$link.bak"
        ln -s "$launcher" "$link"
        print_warning "Moved the previous $link to $link.bak"
    else
        print_error "$link exists and is not a link; rerun with --force to replace it (kept as .bak)"
        exit 1
    fi
    print_info "Linked: $link -> $launcher"
    case ":$PATH:" in
    *":$USER_BIN_DIR:"* | *":$HOME_REAL/.local/bin:"*) ;;
    *) print_warning "$USER_BIN_DIR is not on PATH" ;;
    esac

    # Verify the chain from an empty project: the preflight, then (unless the
    # suite forbids sandboxes) Claude Code itself in the sandbox.
    # (Not in ~/.cache: the file hook refuses a project dir there.)
    local verify log version
    verify="$(mktemp -d "${TMPDIR:-/tmp}/claude-guarded-verify.XXXXXX")"
    log="$verify.log"
    if (cd "$verify" && run_launcher --check >"$log" 2>&1 </dev/null); then
        print_success "claude-guarded preflight passed"
        if [ "${CLAUDE_GUARD_TEST_NO_SANDBOX:-}" != 1 ]; then
            if version="$(cd "$verify" && run_launcher --version 2>"$log" </dev/null)"; then
                print_success "Verified: Claude Code ${version%% *} starts in the sandbox with the guard"
            else
                print_warning "claude-guarded could not start Claude Code:"
                show_log_problems 'ERROR|WARNING' "$log"
            fi
        fi
    else
        print_error "claude-guarded --check failed:"
        show_log_problems 'ERROR|WARNING|FAIL' "$log"
        rm -f "$log"
        rmdir "$verify" 2>/dev/null || true
        exit 1
    fi
    rm -f "$log"
    rmdir "$verify" 2>/dev/null || true
    print_info "Done. Put secrets in $USER_CONFIG_DIR/env; in a project: 'claude-guarded --check', then 'claude-guarded'"
}

ORIG_ARGS=("$@")
parse_args "$@"
case "$ACTION" in
install) do_install ;;
check) do_check ;;
uninstall) do_uninstall ;;
user) do_user ;;
esac
