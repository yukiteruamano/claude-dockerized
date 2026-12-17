#!/bin/bash
set -e # Exit on first error

# autoinstall.sh - install or update claude-guard in one go: the root-owned
# guard, the user side of claude-guarded, then the launcher's own check.
#
#   1. sudo --preserve-env=HOME ./install.sh install [OPTIONS]
#   2. ./install.sh user
#   3. claude-guarded --check
#
# Run it as yourself (not as root) from the shell you start Claude Code from,
# outside any Claude Code session: step 1 asks for the privilege tool's
# password where one is set, steps 2 and 3 must run as the user.
#
# Usage: ./autoinstall.sh [OPTIONS]
#
# Options (passed to `install.sh install`, step 1):
#   --policy MODE      strict | balanced (default) | none. strict is for
#                      repositories you do not trust: it also refuses uploads
#                      of local data and asks about every other command
#   --home DIR         extra home the file hook treats as the home (repeatable);
#                      default: $HOME and the user's passwd home (in a toolbox
#                      they differ and both are reachable)
#   --no-autoupdate    keep DISABLE_AUTOUPDATER=1 (default: native updates on)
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
#                      by this installer (the previous copy is kept as .bak)
#   --prefix DIR       guard directory (default /opt/claude-guard)
#   -h, --help         this help
#
# Examples:
#   ./autoinstall.sh                                  # balanced, the defaults
#   ./autoinstall.sh --policy strict --no-autoupdate
#   ./autoinstall.sh --home /var/home/me --allow-dbus
#
# Not accepted here: --root and --staging (a scratch tree Claude Code never
# reads), --dry-run and --remove (they belong to `install.sh user`), and the
# actions check, uninstall and user: run ./install.sh for those.

REPO_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
# shellcheck source=lib/ui-lib.sh
source "$REPO_ROOT/lib/ui-lib.sh"

# The header comment as help: section titles and each option (with its
# argument) emphasized, the rest as written.
usage() {
    local line
    while IFS= read -r line; do
        if [[ "$line" =~ ^(\ \ )((-h,\ )?--[a-z-]+(\ [A-Z]+)?)(.*)$ ]]; then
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

# Only what `install.sh install` takes: an action word or a `user` option
# here would turn step 1 into something else (e.g. an uninstall).
check_options() {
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
            shift
            ;;
        --no-autoupdate | --allow-user-hooks | --allow-dbus | --git-writable | --network-none | \
            --git-hardening-optional | --force) ;;
        --root | --staging | --dry-run | --remove | install | check | uninstall | user)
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
}
check_options "$@"

if [ "$(id -u)" -eq 0 ]; then
    print_error "Run autoinstall.sh as yourself, not as root: it calls the privilege tool for the one step that needs it"
    exit 1
fi
if [ "${CLAUDE_GUARDED:-}" = 1 ]; then
    print_error "This is a claude-guarded session: install from a plain shell outside the sandbox"
    exit 1
fi

cd "$REPO_ROOT"

print_info "1/3 Installing the guard (root): install.sh install $*"
sudo --preserve-env=HOME ./install.sh install "$@"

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
