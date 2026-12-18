#!/bin/bash
set -e # Exit on first error

# autoinstall.sh - install or update claude-guard in one go, with questions:
# the prerequisites, the options (the current install's choices are the
# defaults on an update), a confirmation before a floor of the current install
# is lowered, then
#
#   1. ./install.sh install [OPTIONS]   (as you; it asks for root for the
#                                        root step, install-system.sh)
#   2. ./install.sh user
#   3. claude-guarded --check
#
# Run it as yourself (not as root) from the toolbox and the shell you start
# Claude Code from, outside any Claude Code session.
#
# Usage: ./autoinstall.sh [OPTIONS]
#        ./autoinstall.sh --diff
#
# Options (passed to `install.sh install`; asked about when not given):
#   --policy MODE      strict | balanced (default) | none. strict is for
#                      repositories you do not trust: it also refuses uploads
#                      of local data and asks about every other command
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
#   --force            replace a managed-settings.json/CLAUDE.md not written
#                      by claude-guard (the previous copy is kept as .bak)
#   --prefix DIR       guard directory (default /opt/claude-guard)
#
# Options of autoinstall.sh itself:
#   -y, --yes          no questions: the options given, else the current
#                      install's choices, else the defaults
#   --accept-weaker    lower a floor of the current install (policy mode,
#                      .git, git hardening, network, hooks, D-Bus) without the
#                      confirmation; needed with --yes
#   --dry-run          check, ask and print the plan; change nothing
#   --diff             read-only report: your config against the defaults,
#                      auto.conf against what this shell detects, and the
#                      current install
#   -h, --help         this help
#
# Examples:
#   ./autoinstall.sh                                  # asks, then installs
#   ./autoinstall.sh --yes --policy strict --no-autoupdate
#   ./autoinstall.sh --diff
#
# Not accepted here: --root and --staging (a scratch tree Claude Code never
# reads), --remove and --print-auto-conf (they belong to `install.sh user`),
# and the actions check, uninstall and user: run ./install.sh for those.

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
# shellcheck source=lib/ui-lib.sh
source "$REPO_ROOT/lib/ui-lib.sh"

MANAGED_DIR=/etc/claude-code
# Test seam (like the launcher's): read the current install from a staged
# tree. It changes where the current choices are read, nothing else.
if [ "${CLAUDE_GUARD_TEST:-}" = 1 ] && [ -n "${CLAUDE_GUARD_TEST_ROOT:-}" ]; then
    MANAGED_DIR="${CLAUDE_GUARD_TEST_ROOT%/}$MANAGED_DIR"
fi

# The header comment as help: section titles and each option (with its
# argument) emphasized, the rest as written.
usage() {
    local line
    while IFS= read -r line; do
        if [[ "$line" =~ ^(\ \ )((-[a-z],\ )?--[a-z-]+(\ [A-Z]+)?)(.*)$ ]]; then
            printf '%s' "${BASH_REMATCH[1]}"
            ui_emph 1 "${BASH_REMATCH[2]}"
            printf '%s\n' "${BASH_REMATCH[5]}"
        elif [[ "$line" =~ ^(Usage|Options|Examples|Not\ accepted\ here)([^:]*:)(.*)$ ]]; then
            ui_emph 1 "${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
            printf '%s\n' "${BASH_REMATCH[3]}"
        else
            printf '%s\n' "$line"
        fi
    done < <(awk 'NR > 3 && /^#/ { sub(/^# ?/, ""); print; next } NR > 3 { exit }' "${BASH_SOURCE[0]}")
}

# --- options -------------------------------------------------------------------

POLICY="" NO_AUTOUPDATE="" USER_HOOKS="" DBUS="" GIT_WRITABLE="" NETWORK_NONE="" HARDENING_OPTIONAL=""
FORCE=false PREFIX="" YES=false ACCEPT_WEAKER=false DRY_RUN=false DIFF=false
EXTRA_HOMES=()

parse_options() {
    while [ $# -gt 0 ]; do
        case "$1" in
        -h | --help)
            usage
            exit 0
            ;;
        --policy | --home | --prefix)
            if [ $# -lt 2 ]; then
                print_error "$1 needs a value (see ./autoinstall.sh --help)"
                exit 2
            fi
            case "$1" in
            --policy) POLICY="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" ;;
            --home) EXTRA_HOMES+=("$2") ;;
            --prefix) PREFIX="$2" ;;
            esac
            shift
            ;;
        --no-autoupdate) NO_AUTOUPDATE=true ;;
        --allow-user-hooks) USER_HOOKS=true ;;
        --allow-dbus) DBUS=true ;;
        --git-writable) GIT_WRITABLE=true ;;
        --network-none) NETWORK_NONE=true ;;
        --git-hardening-optional) HARDENING_OPTIONAL=true ;;
        --force) FORCE=true ;;
        -y | --yes) YES=true ;;
        --accept-weaker) ACCEPT_WEAKER=true ;;
        --dry-run) DRY_RUN=true ;;
        --diff) DIFF=true ;;
        --root | --staging | --remove | --print-auto-conf | install | check | uninstall | user)
            print_error "'$1' is not for autoinstall.sh: run ./install.sh for it (see ./autoinstall.sh --help)"
            exit 2
            ;;
        *)
            print_error "Unknown option: $1 (see ./autoinstall.sh --help)"
            exit 2
            ;;
        esac
        shift
    done
    [ "$POLICY" = off ] && POLICY=none
    case "$POLICY" in
    "" | strict | balanced | none) ;;
    *)
        print_error "Unknown policy mode: $POLICY (strict, balanced or none)"
        exit 2
        ;;
    esac
}

# --- the current install ---------------------------------------------------------

# CUR_* from the installed guard (empty when there is none): the defaults of
# an update, and what a floor change is measured against.
CUR_DIR="" CUR_POLICY="" CUR_GIT_WRITABLE="" CUR_HARDENING_OPTIONAL="" CUR_NETWORK_NONE=""
CUR_USER_HOOKS="" CUR_DBUS="" CUR_NO_AUTOUPDATE=""
# The homes it records (./homes: each toolbox an install ran from, --home):
# an update keeps them, so a session started from another toolbox still finds
# its home recorded. install.sh adds this run's $HOME and the passwd home.
CUR_HOMES=()
read_current() {
    local dir="" settings="$MANAGED_DIR/managed-settings.json"
    [ -f "$MANAGED_DIR/.claude-guard" ] && [ ! -L "$MANAGED_DIR/.claude-guard" ] || return 0
    IFS= read -r dir <"$MANAGED_DIR/.claude-guard" || true
    [[ "$dir" == /* ]] && [ -f "$dir/policy-mode" ] && [ -f "$dir/system.conf" ] && [ -f "$settings" ] || return 0
    CUR_DIR="$dir"
    CUR_POLICY="$(head -n1 "$dir/policy-mode")"
    # (each: true when the install has it; a floor is the absence of the line)
    CUR_GIT_WRITABLE=true CUR_HARDENING_OPTIONAL=true CUR_NETWORK_NONE=false
    CUR_USER_HOOKS=true CUR_DBUS=true CUR_NO_AUTOUPDATE=false
    grep -qx 'setting.git_readonly=true' "$dir/system.conf" && CUR_GIT_WRITABLE=false
    grep -qx 'setting.git_hardening=true' "$dir/system.conf" && CUR_HARDENING_OPTIONAL=false
    grep -qx 'setting.network=none' "$dir/system.conf" && CUR_NETWORK_NONE=true
    grep -q '"allowManagedHooksOnly"' "$settings" && CUR_USER_HOOKS=false
    grep -q '"DBUS_SESSION_BUS_ADDRESS"' "$settings" && CUR_DBUS=false
    grep -q '"DISABLE_AUTOUPDATER"' "$settings" && CUR_NO_AUTOUPDATE=true
    local h
    if [ -f "$dir/homes" ] && [ ! -L "$dir/homes" ]; then
        while IFS= read -r h || [ -n "$h" ]; do
            case "$h" in /?*) CUR_HOMES+=("$h") ;; esac
        done <"$dir/homes"
    fi
    return 0
}

# --- prerequisites ---------------------------------------------------------------

PREREQ_ERRORS=0
need() {
    print_error "$1"
    PREREQ_ERRORS=$((PREREQ_ERRORS + 1))
}
check_prereqs() {
    local tool major
    if [ "${BASH_VERSINFO[0]}" -lt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -lt 4 ]; }; then
        need "bash 4.4 or later is needed (this is $BASH_VERSION)"
    fi
    # The hooks run tools from /usr/bin:/bin only (T-04).
    for tool in bash node timeout sed grep tr realpath cat dirname sha256sum find getent; do
        PATH=/usr/bin:/bin command -v "$tool" >/dev/null 2>&1 ||
            need "$tool is missing from /usr/bin:/bin (install it with the system package manager, not nvm or ~/.local/bin)"
    done
    if PATH=/usr/bin:/bin command -v node >/dev/null 2>&1; then
        major="$(PATH=/usr/bin:/bin node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
        [ "$major" -ge 22 ] 2>/dev/null || need "Node.js 22 or later is needed in /usr/bin (found $major)"
    fi
    PATH=/usr/bin:/bin command -v bwrap >/dev/null 2>&1 || need "bubblewrap (bwrap) is missing from /usr/bin:/bin: claude-guarded needs it there (dnf install bubblewrap)"
    command -v setpriv >/dev/null 2>&1 || need "setpriv (util-linux) is missing: the root step reads the stage with it"
    command -v sudo >/dev/null 2>&1 || command -v doas >/dev/null 2>&1 || need "no privilege tool (sudo or doas) for the root step"
    local probe
    probe="$(mktemp -d)"
    mkdir "$probe/a" "$probe/b"
    mv --exchange -T "$probe/a" "$probe/b" 2>/dev/null ||
        print_warning "mv --exchange is not available (coreutils < 9.5): the guard dir is replaced by two renames, and the hooks fail closed for that instant"
    rm -rf "$probe"
    if [ ! -x "$HOME/.local/bin/claude" ] && ! command -v claude >/dev/null 2>&1; then
        print_warning "Claude Code is not found: install it with the native installer (claude.ai/install.sh) before starting claude-guarded"
    fi
    [ "$PREREQ_ERRORS" -eq 0 ] || {
        print_error "$PREREQ_ERRORS prerequisite(s) missing: nothing was installed"
        exit 1
    }
}

# --- questions -------------------------------------------------------------------

INTERACTIVE=false
# ask_yn <question> <default true|false>: prints true or false.
ask_yn() {
    local answer hint="[y/N]"
    [ "$2" = true ] && hint="[Y/n]"
    if [ "$INTERACTIVE" = false ]; then
        printf '%s' "$2"
        return 0
    fi
    while :; do
        read -r -p "  $1 $hint " answer </dev/tty >&2 || answer=""
        case "$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')" in
        "") printf '%s' "$2"; return 0 ;;
        y | yes) printf true; return 0 ;;
        n | no) printf false; return 0 ;;
        esac
    done
}
ask_policy() {
    local answer
    if [ "$INTERACTIVE" = false ]; then
        printf '%s' "$1"
        return 0
    fi
    while :; do
        read -r -p "  Policy mode: strict (untrusted repositories), balanced or none [$1] " answer </dev/tty >&2 || answer=""
        answer="$(printf '%s' "${answer:-$1}" | tr '[:upper:]' '[:lower:]')"
        [ "$answer" = off ] && answer=none
        case "$answer" in strict | balanced | none) printf '%s' "$answer"; return 0 ;; esac
    done
}
# Each option not given on the command line: the current install's choice,
# else the default, asked about when interactive.
choose_options() {
    local def
    [ -n "$POLICY" ] || POLICY="$(ask_policy "${CUR_POLICY:-balanced}")"
    local advanced=false keep="their defaults"
    [ -n "$CUR_DIR" ] && keep="the current install's choices"
    if [ "$INTERACTIVE" = true ]; then
        print_info "The other options keep $keep unless you review them."
        advanced="$(ask_yn "Review the other options (updates, hooks, D-Bus, .git, network)?" false)"
    fi
    local INTERACTIVE_SAVE="$INTERACTIVE"
    [ "$advanced" = true ] || INTERACTIVE=false
    def="${CUR_NO_AUTOUPDATE:-false}"
    [ -n "$NO_AUTOUPDATE" ] || NO_AUTOUPDATE="$(ask_yn "Keep Claude Code's native auto-updates off?" "$def")"
    def="${CUR_USER_HOOKS:-false}"
    [ -n "$USER_HOOKS" ] || USER_HOOKS="$(ask_yn "Let user, project and plugin hooks run (a planted hook runs unchecked)?" "$def")"
    def="${CUR_DBUS:-false}"
    [ -n "$DBUS" ] || DBUS="$(ask_yn "Let session commands reach the D-Bus session bus (the host's, in a toolbox)?" "$def")"
    def="${CUR_GIT_WRITABLE:-false}"
    [ -n "$GIT_WRITABLE" ] || GIT_WRITABLE="$(ask_yn "Let the user config make .git writable in sandboxed sessions?" "$def")"
    def="${CUR_HARDENING_OPTIONAL:-false}"
    [ -n "$HARDENING_OPTIONAL" ] || HARDENING_OPTIONAL="$(ask_yn "Let setting.git_hardening=false turn destructive git into a question?" "$def")"
    def="${CUR_NETWORK_NONE:-false}"
    [ -n "$NETWORK_NONE" ] || NETWORK_NONE="$(ask_yn "Take the network away from every sandboxed session?" "$def")"
    INTERACTIVE="$INTERACTIVE_SAVE"
    return 0
}

# Floors of the current install the chosen options lower, one per line.
weaker_floors() {
    [ -n "$CUR_DIR" ] || return 0
    local -A rank=([none]=0 [balanced]=1 [strict]=2)
    [ "${rank[$POLICY]}" -lt "${rank[$CUR_POLICY]:-1}" ] && echo "policy mode $CUR_POLICY -> $POLICY"
    [ "$CUR_GIT_WRITABLE" = false ] && [ "$GIT_WRITABLE" = true ] && echo ".git may become writable (--git-writable)"
    [ "$CUR_HARDENING_OPTIONAL" = false ] && [ "$HARDENING_OPTIONAL" = true ] && echo "destructive git may become a question (--git-hardening-optional)"
    [ "$CUR_NETWORK_NONE" = true ] && [ "$NETWORK_NONE" = false ] && echo "sandboxed sessions get the network back (no --network-none)"
    [ "$CUR_USER_HOOKS" = false ] && [ "$USER_HOOKS" = true ] && echo "user, project and plugin hooks run (--allow-user-hooks)"
    [ "$CUR_DBUS" = false ] && [ "$DBUS" = true ] && echo "the D-Bus session bus is reachable (--allow-dbus)"
    return 0
}

confirm_floors() {
    local -a lowered=()
    mapfile -t lowered < <(weaker_floors)
    [ "${#lowered[@]}" -gt 0 ] || return 0
    print_warning "These options lower a floor of the current install ($CUR_DIR):"
    printf '    %s\n' "${lowered[@]}" >&2
    [ "$ACCEPT_WEAKER" = true ] && return 0
    if [ "$INTERACTIVE" = false ]; then
        print_error "Not lowering a floor without a confirmation (--yes, or no terminal to ask on): rerun with --accept-weaker, or in a terminal without --yes"
        exit 1
    fi
    local answer
    read -r -p "  Type 'lower' to go on: " answer </dev/tty >&2 || answer=""
    [ "$answer" = lower ] || {
        print_info "Nothing changed"
        exit 1
    }
}

install_args() {
    INSTALL_ARGS=(--policy "$POLICY")
    local h
    # An update keeps the current install's homes and its guard dir (an
    # install made with --prefix stays where it is), unless --prefix says
    # otherwise.
    for h in "${CUR_HOMES[@]}" "${EXTRA_HOMES[@]}"; do INSTALL_ARGS+=(--home "$h"); done
    local cur_prefix="$CUR_DIR"
    [ "$MANAGED_DIR" = /etc/claude-code ] || cur_prefix="${CUR_DIR#"${CLAUDE_GUARD_TEST_ROOT%/}"}"
    [ -z "$PREFIX" ] && [ -n "$CUR_DIR" ] && [ "$cur_prefix" != /opt/claude-guard ] && PREFIX="$cur_prefix"
    [ "$NO_AUTOUPDATE" = true ] && INSTALL_ARGS+=(--no-autoupdate)
    [ "$USER_HOOKS" = true ] && INSTALL_ARGS+=(--allow-user-hooks)
    [ "$DBUS" = true ] && INSTALL_ARGS+=(--allow-dbus)
    [ "$GIT_WRITABLE" = true ] && INSTALL_ARGS+=(--git-writable)
    [ "$NETWORK_NONE" = true ] && INSTALL_ARGS+=(--network-none)
    [ "$HARDENING_OPTIONAL" = true ] && INSTALL_ARGS+=(--git-hardening-optional)
    [ "$FORCE" = true ] && INSTALL_ARGS+=(--force)
    [ -n "$PREFIX" ] && INSTALL_ARGS+=(--prefix "$PREFIX")
    return 0
}

# --- --diff ----------------------------------------------------------------------

# The launcher whose defaults count: the installed one, else the repository's.
diff_launcher() {
    if [ -n "$CUR_DIR" ] && [ -f "$CUR_DIR/bin/claude-guarded" ]; then
        printf '%s' "$CUR_DIR/bin/claude-guarded"
    else
        printf '%s' "$REPO_ROOT/bin/claude-guarded"
    fi
}

do_diff() {
    local launcher config="$HOME/.config/claude-guard/config" auto="$HOME/.config/claude-guard/auto.conf"
    local line key value def lineno=0 same=0
    local -A defaults=() lists=()
    launcher="$(diff_launcher)"
    # An installed launcher older than setting_defaults: the repository's.
    grep -q '^setting_defaults()' "$launcher" || launcher="$REPO_ROOT/bin/claude-guarded"
    while IFS='=' read -r key value; do
        [ -n "$key" ] && defaults[$key]="$value"
    done < <(bash -c 'source "$1" && setting_defaults' _ "$launcher" 2>/dev/null)
    while IFS= read -r key; do
        [ -n "$key" ] && lists[$key]=1
    done < <(bash -c 'source "$1" && printf "%s\n" "${CONFIG_LIST_KEYS[@]}"' _ "$launcher" 2>/dev/null)
    if [ "${#defaults[@]}" -eq 0 ]; then
        print_error "$launcher does not list its defaults"
        exit 1
    fi

    ui_emph 1 "Install"
    printf '\n'
    if [ -n "$CUR_DIR" ]; then
        printf '  %s: policy %s; .git %s; git hardening %s; network %s; hooks %s; D-Bus %s; auto-updates %s\n' "$CUR_DIR" "$CUR_POLICY" \
            "$([ "$CUR_GIT_WRITABLE" = true ] && echo 'may be writable' || echo read-only)" \
            "$([ "$CUR_HARDENING_OPTIONAL" = true ] && echo optional || echo always)" \
            "$([ "$CUR_NETWORK_NONE" = true ] && echo none || echo 'per config')" \
            "$([ "$CUR_USER_HOOKS" = true ] && echo 'all' || echo 'managed only')" \
            "$([ "$CUR_DBUS" = true ] && echo reachable || echo cut)" \
            "$([ "$CUR_NO_AUTOUPDATE" = true ] && echo off || echo on)"
    else
        printf '  no guard installed\n'
    fi

    ui_emph 1 "Config"
    printf ' (%s, against the defaults of %s)\n' "$config" "$launcher"
    if [ -f "$config" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            lineno=$((lineno + 1))
            line="${line%$'\r'}"
            key="${line%%=*}"
            key="${key#"${key%%[![:space:]]*}"}"
            key="${key%"${key##*[![:space:]]}"}"
            case "$key" in "" | "#"*) continue ;; esac
            value=""
            [[ "$line" == *=* ]] && value="${line#*=}"
            value="${value#"${value%%[![:space:]]*}"}"
            value="${value%"${value##*[![:space:]]}"}"
            if [ -n "${lists[$key]:-}" ]; then
                printf '  %d: %s=%s (adds to the list)\n' "$lineno" "$key" "$value"
            elif [ -n "${defaults[$key]+x}" ]; then
                def="${defaults[$key]}"
                if [ "$value" = "$def" ]; then
                    same=$((same + 1))
                    printf '  %d: %s=%s is the default (the line can go)\n' "$lineno" "$key" "$value"
                else
                    case "$def" in
                    @installed) def="the installed mode${CUR_POLICY:+, $CUR_POLICY}" ;;
                    @policy) def="session under strict, persist otherwise" ;;
                    esac
                    printf '  %d: %s=%s (default: %s)\n' "$lineno" "$key" "$value" "$def"
                fi
            else
                printf '  %d: %s is not a key claude-guarded knows: it refuses the config\n' "$lineno" "$key"
            fi
        done <"$config"
        [ "$lineno" -gt 0 ] || printf '  empty\n'
    else
        printf '  none (./install.sh user creates it)\n'
    fi

    ui_emph 1 "auto.conf"
    printf ' (%s, against what this shell detects)\n' "$auto"
    local fresh
    local -a seam=()
    [ "$MANAGED_DIR" = /etc/claude-code ] || seam=(--root "${CLAUDE_GUARD_TEST_ROOT%/}" --staging)
    if ! fresh="$("$REPO_ROOT/install.sh" --print-auto-conf "${seam[@]}" 2>/dev/null)"; then
        printf '  cannot detect (no guard installed?)\n'
    elif [ ! -f "$auto" ]; then
        printf '  none: ./install.sh user writes it\n'
    else
        local drift
        drift="$(diff <(grep -v '^# Generated' "$auto") <(grep -v '^# Generated' <<<"$fresh") | grep '^[<>]' |
            sed -e 's/^</  only in auto.conf:/' -e 's/^>/  detected now:     /' || true)"
        if [ -z "$drift" ]; then
            printf '  current\n'
        else
            printf '%s\n' "$drift"
            printf '  ./install.sh user rewrites it\n'
        fi
    fi
    return 0
}

# --- main ------------------------------------------------------------------------

parse_options "$@"
read_current
if [ "$DIFF" = true ]; then
    do_diff
    exit 0
fi

if [ "$(id -u)" -eq 0 ]; then
    print_error "Run autoinstall.sh as yourself, not as root: it calls the privilege tool for the one step that needs it"
    exit 1
fi
if [ "${CLAUDE_GUARDED:-}" = 1 ]; then
    print_error "This is a claude-guarded session: install from a plain shell outside the sandbox"
    exit 1
fi
[ -t 0 ] && [ "$YES" = false ] && INTERACTIVE=true

print_info "Checking the prerequisites"
check_prereqs
if [ -n "$CUR_DIR" ]; then
    print_info "Updating the guard in $CUR_DIR (policy $CUR_POLICY)"
else
    print_info "No guard installed yet"
fi
choose_options
confirm_floors
install_args

print_info "Plan:"
printf '    ./install.sh install %s\n    ./install.sh user\n    claude-guarded --check\n' "${INSTALL_ARGS[*]}"
if [ "$DRY_RUN" = true ]; then
    print_info "dry run: nothing changed"
    exit 0
fi
if [ "$INTERACTIVE" = true ] && [ "$(ask_yn "Go on?" true)" = false ]; then
    print_info "Nothing changed"
    exit 1
fi

cd "$REPO_ROOT"
print_info "1/3 Installing the guard: install.sh install ${INSTALL_ARGS[*]}"
./install.sh install "${INSTALL_ARGS[@]}"

print_info "2/3 Setting up claude-guarded for $(id -un): install.sh user"
./install.sh user

# The link install.sh user just made; ~/.local/bin may not be on PATH yet.
LAUNCHER="$(command -v claude-guarded || true)"
[ -n "$LAUNCHER" ] || LAUNCHER="$HOME/.local/bin/claude-guarded"
if [ ! -x "$LAUNCHER" ]; then
    print_error "claude-guarded not found (expected $HOME/.local/bin/claude-guarded)"
    exit 1
fi

print_info "3/3 Checking the install: claude-guarded --check"
"$LAUNCHER" --check

print_success "claude-guard is installed and checked"
