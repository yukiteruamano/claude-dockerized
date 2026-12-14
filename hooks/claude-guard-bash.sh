#!/bin/bash -p
# claude-guard-bash.sh - Claude Code PreToolUse hook (matcher: Bash).
#
# Native security enforcement for Claude Code (claude-guard). install.sh
# copies this file root-owned to /opt/claude-guard/, and the managed policy
# (/etc/claude-code/managed-settings.json) wires it from there; `install.sh
# check` verifies the installed copy byte for byte against the repo. Edit the
# repo copy (hooks/) and reinstall.
#
# Protocol: Claude Code passes tool input as JSON via stdin. Exit 2 + stderr
# blocks the action (feedback to Claude); exit 0 means no objection and the
# normal permissions flow applies. Any other exit is a non-blocking error for
# Claude Code (the tool still runs), so every failure path here exits 2.
#
# The shebang is `bash -p`: privileged mode never sources $BASH_ENV/$ENV, which
# a project's settings `env` could otherwise point at a script that exits 0
# before this file runs. The managed policy also pins those variables empty.
#
# CLAUDE_GUARD_VERSION=16
#
# Policy modes (./policy-mode, written root-owned by install.sh next to this
# hook; CLAUDE_GUARD_POLICY is only a fallback because project
# settings can inject env vars; default "balanced"; unknown values → strict):
#   strict   — every vendored policy pattern is enforced as-is.
#   balanced — cloud-tenant rules, admin_bypass rules and patterns that fire on
#              ordinary local development are dropped (recommended).
#   none     — vendored patterns disabled entirely ("off" accepted as alias);
#              the built-in backstops below and settings.json permissions remain.
#
# Remote handling is allowed by default in ALL modes: git over SSH, remote MCP
# (http/sse), registries and APIs are legitimate flows. Only destruction,
# exfiltration, secrets and Docker escapes are blocked — never the fact of
# operating against a remote.

set -u
# Fail closed on any exit that is neither an allow (0) nor a deny (2): a
# `set -u` error or a crash exits 1, which Claude Code treats as a
# non-blocking hook error and runs the tool anyway.
trap 'case $? in 0 | 2) ;; *) exit 2 ;; esac' EXIT

HOOK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLICIES_DIR="$HOOK_DIR/policies"

# Trusted tool path (T-04): never the inherited PATH, whose first entry is the
# session-writable ~/.local/bin. ./hook-path (read-only mount; tests stage their
# own) may pin it; the default holds the system's root-owned binaries.
TRUSTED_PATH="/usr/bin:/bin"
if [ -r "$HOOK_DIR/hook-path" ]; then
    IFS= read -r TRUSTED_PATH <"$HOOK_DIR/hook-path" || true
fi
export PATH="$TRUSTED_PATH"
# Nothing injected through settings `env` may reach the tools this hook spawns.
unset BASH_ENV ENV NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT

deny_reason() {
    printf 'Blocked by claude-guard security policy: %s\n' "$1" >&2
    exit 2
}

# Policy mode: ./policy-mode wins over the env fallback; unknown → strict.
POLICY_MODE="${CLAUDE_GUARD_POLICY:-balanced}"
if [ -r "$HOOK_DIR/policy-mode" ]; then
    IFS= read -r POLICY_MODE <"$HOOK_DIR/policy-mode" || true
fi
POLICY_MODE="$(printf '%s' "$POLICY_MODE" | tr '[:upper:]' '[:lower:]')"
case "$POLICY_MODE" in
strict | balanced | none) ;;
off) POLICY_MODE="none" ;;
*) POLICY_MODE="strict" ;;
esac
# A stricter mode for this session (claude-guarded: --policy or
# setting.security_policy). CLAUDE_GUARD_SESSION_POLICY only ever tightens the
# mode above, so a value injected through project settings cannot relax it;
# an unknown value → strict.
SESSION_POLICY="$(printf '%s' "${CLAUDE_GUARD_SESSION_POLICY:-}" | tr '[:upper:]' '[:lower:]')"
case "$SESSION_POLICY" in
"" | none | off) ;;
strict) POLICY_MODE="strict" ;;
balanced) [ "$POLICY_MODE" != none ] || POLICY_MODE="balanced" ;;
*) POLICY_MODE="strict" ;;
esac

INPUT="$(cat)"
[ -n "$INPUT" ] || deny_reason "empty hook payload"

# Extract .tool_input.command with jq, python3 or node. A payload that does
# not parse is refused (exit 3 from the parser); a missing command prints "".
extract_command() {
    if command -v jq >/dev/null 2>&1; then
        jq -er 'if type == "object" then (.tool_input.command // "") else error("not an object") end' 2>/dev/null <<<"$INPUT" || return 3
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json,sys
try:
    d=json.load(sys.stdin)
    assert isinstance(d,dict)
except Exception:
    sys.exit(3)
ti=d.get("tool_input") or {}
print(ti.get("command","") if isinstance(ti,dict) else "")' 2>/dev/null <<<"$INPUT" || return 3
        return 0
    fi
    if command -v node >/dev/null 2>&1; then
        node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{let d;try{d=JSON.parse(s)}catch{process.exit(3)}if(!d||typeof d!=="object")process.exit(3);console.log(d.tool_input?.command??"")})' 2>/dev/null <<<"$INPUT" || return 3
        return 0
    fi
    # No parser at all: match the raw payload (over-blocks, never under-blocks).
    printf '%s' "$INPUT"
}
CMD="$(extract_command)" || deny_reason "unparseable hook payload"
[ -z "$CMD" ] && exit 0
# A huge command could keep the regex engines busy past the hook timeout, and
# Claude Code runs the tool when a hook times out (T-11). Real commands are far
# below this; file content belongs in the Write tool.
MAX_COMMAND_CHARS=65536
[ "${#CMD}" -le "$MAX_COMMAND_CHARS" ] ||
    deny_reason "command longer than 64 KiB (${#CMD} characters); split it or write large content with the Write tool"

# Normalize shell word-separator obfuscation back to spaces before matching
# (port of guard normalizeShell): ${IFS...}, $IFS, $IFS$9, $'\t', $'\n'.
# shellcheck disable=SC2016 # the $'…' shapes are intentional sed literals, not expansions
NORM="$(printf '%s' "$CMD" | sed -e 's/\${IFS[^}]*}/ /gI' -e 's/\$IFS\(\$[0-9@*]\)\{0,1\}/ /gI' -e "s/\\$'\\\\t'/ /g" -e "s/\\$'\\\\n'/ /g")"

deny() {
    printf 'Blocked by claude-guard security policy: %s\n' "$CMD" >&2
    exit 2
}

deny_policy() {
    printf 'Blocked by workspace policy (policy/%s): %s\n' "$1" "$2" >&2
    exit 2
}

# Remote-operation safeguard (balanced/none): the vendored set must never block
# a plain remote flow (git over SSH, a registry download, an MCP endpoint). The
# override trusts the shape of one plain command, so anything chained,
# expanded, redirected, escaped, uploading or reconfiguring is judged by the
# vendored rules like in strict.
REMOTE_OPTS='([[:space:]]+-[^[:space:]]+)*'
REMOTE_REGISTRY="^curl${REMOTE_OPTS}[[:space:]]+https://(registry\\.npmjs\\.org|pypi\\.org|files\\.pythonhosted\\.org)(/[^[:space:]]*)?${REMOTE_OPTS}\$"
REMOTE_MCP="^(curl|wget)${REMOTE_OPTS}[[:space:]]+https://[^/[:space:]@]+(/[^[:space:]]*)?/mcp([/?#][^[:space:]]*)?${REMOTE_OPTS}\$"
remote_flow_ok() {
    local word lc
    local -a words=()
    case "$CMD" in
    *\;* | *\&* | *\|* | *\`* | *\$* | *\<* | *\>* | *\(* | *\)* | *\\* | *$'\n'* | *$'\r'*) return 1 ;;
    esac
    # Uploads: -d/-F/-T/-K alone or inside a short-option cluster (-sT/x).
    read -r -a words <<<"$CMD"
    for word in "${words[@]}"; do
        case "$word" in
        --data* | --form* | --upload-file* | --post* | --json* | --body* | --config* | --method*) return 1 ;;
        --*) ;;
        -*[dFTK]*) return 1 ;;
        esac
    done
    case "$CMD" in
    "git clone git@"* | "git ls-remote git@"* | "git fetch git@"* | "git pull git@"* | "git push git@"*)
        lc="$(printf '%s' "$CMD" | tr '[:upper:]' '[:lower:]')"
        case "$lc" in *sshcommand* | *ext::* | *fd::*) return 1 ;; esac
        # Options that run a program or rewrite the config: -c/--config,
        # --upload-pack/-u (not push's -u), --receive-pack/--exec, --template.
        read -r -a words <<<"$lc"
        for word in "${words[@]}"; do
            case "$word" in
            -c* | --config* | --upload-pack* | --receive-pack* | --exec* | --template*) return 1 ;;
            -u*) case "$lc" in "git push "*) ;; *) return 1 ;; esac ;;
            esac
        done
        return 0
        ;;
    esac
    [[ "$CMD" =~ $REMOTE_REGISTRY ]] && return 0
    [[ "$CMD" =~ $REMOTE_MCP ]] && return 0
    return 1
}

# --- Vendored policy patterns (exact JS RegExp semantics via node) ---
# An allow match (templates, public keys) only removes the matched tokens; the
# vendored deny rules still judge the rest and the built-in backstops below
# always run (T-08). The engine runs under a hard deadline below the hook
# timeout: a pathological input is refused, never waved through (T-11).
POLICY_ENGINE_SECONDS=15
# ./engine-seconds (read-only mount like ./hook-path; tests stage a short one)
# may only shorten the deadline.
if [ -r "$HOOK_DIR/engine-seconds" ]; then
    IFS= read -r _secs <"$HOOK_DIR/engine-seconds" || true
    case "${_secs:-}" in
    [1-9] | 1[0-5]) POLICY_ENGINE_SECONDS="$_secs" ;;
    esac
fi
if [ "$POLICY_MODE" != "none" ]; then
    command -v node >/dev/null 2>&1 || deny_reason "policy engine unavailable (node not found on the trusted path)"
    command -v timeout >/dev/null 2>&1 || deny_reason "policy engine deadline unavailable (timeout not found on the trusted path)"
    export CGB_CMD="$CMD"
    export CGB_POLICY_MODE="$POLICY_MODE"
    export CGB_POLICIES_DIR="$POLICIES_DIR"
    _rc=0
    VENDORED_RESULT="$(timeout -s KILL "$POLICY_ENGINE_SECONDS" node "$HOOK_DIR/guard-eval.js" 2>/dev/null)" || _rc=$?
    case "$_rc" in
    0) ;;
    124 | 137) VENDORED_RESULT="error|policy engine timed out (command too complex to evaluate)" ;;
    *) VENDORED_RESULT="error|policy engine crashed" ;;
    esac
    case "$VENDORED_RESULT" in
    allow | pass) ;;
    deny\|*)
        _rid="${VENDORED_RESULT#deny|}"
        _rid="${_rid%%|*}"
        _reason="${VENDORED_RESULT#deny|*|}"
        if [ "$POLICY_MODE" = "strict" ] || ! remote_flow_ok; then
            deny_policy "$_rid" "$_reason"
        fi
        ;;
    error\|*) deny_reason "${VENDORED_RESULT#error|}" ;;
    *) deny_reason "unexpected policy engine output" ;;
    esac
fi

# --- Built-in backstops (mode-independent) ---
# Quotes and backslashes do not end a word in the shell: `.e""nv`,
# `id_ed"25519"` and `.e\nv` run as `.env` and `id_ed25519`, so the backstops
# also see the form without them (T-26).
UNQUOTED="$(printf '%s' "$NORM" | tr -d '"'"'"'\\')"
T="$CMD
$NORM
$UNQUOTED"
match() { printf '%s' "$T" | grep -Eq "$1"; }

# sudo anywhere (including prose/commit messages/grep patterns by design)
match '(^|[^[:alnum:]_])sudo([^[:alnum:]_]|$)' && deny
# rm -rf / variants, /* globs and /.. traversals
match 'rm[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*-[a-zA-Z]*[rf][a-zA-Z]*[[:space:]]+/' && deny
match 'rm[[:space:]]+.*[[:space:]]+/[[:space:]]*$' && deny
match 'rm[[:space:]]+[^|;&]*[[:space:]]/\*([[:space:];|&]|$)' && deny
match 'rm[[:space:]]+[^|;&]*/\.\.(/|$)' && deny
# recursive rm of the home or the working tree itself (~, $HOME, ., ..)
match 'rm[[:space:]]+[^|;&]*-[a-zA-Z]*[rR][a-zA-Z]*[[:space:]]+([^|;&]*[[:space:]])?["'"'"']?(~|\$HOME|\$\{HOME\}|\.\.?)["'"'"']?/?["'"'"']?([[:space:];|&]|$)' && deny
# ... and of everything in the home (rm -rf ~/*), or a find that deletes from
# the home or the root (find ~ -delete, find / -exec rm)
HOMEWORD='["'"'"']?(~|\$HOME|\$\{HOME\}|/home/[^/[:space:];|&]+)["'"'"']?/?\*?["'"'"']?([[:space:];|&]|$)'
match "rm[[:space:]]+[^|;&]*-[a-zA-Z]*[rR][a-zA-Z]*[[:space:]]+([^|;&]*[[:space:]])?${HOMEWORD}" && deny
match '(^|[^[:alnum:]_])find[[:space:]]+([^|;&]*[[:space:]])?["'"'"']?(~|\$HOME|\$\{HOME\}|/home/[^/[:space:];|&]+|/)["'"'"']?/?["'"'"']?[[:space:]][^|&]*(-delete|-exec(dir)?[[:space:]]+([^[:space:]]*/)?(rm|shred|unlink))([^[:alnum:]_]|$)' && deny
match '(^|[^[:alnum:]_])mkfs(\.[[:alnum:]_]+)?([^[:alnum:]_]|$)' && deny
match '(^|[^[:alnum:]_])dd([^[:alnum:]_]|$)[^|;&]*of=/(dev/)?[a-z]' && deny
match '(^|[^[:alnum:]_])(shutdown|reboot|halt|poweroff)([^[:alnum:]_]|$)' && deny
match 'chmod[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*0?777[[:space:]]+/' && deny
match 'chmod[[:space:]]+[^|;&]*[[:space:]]/\*([[:space:];|&]|$)' && deny
match 'chmod[[:space:]]+[^|;&]*/\.\.(/|$)' && deny
match 'chown[[:space:]]+[^|;&]*[[:space:]]/([[:space:];|&*]|$)' && deny
match 'chown[[:space:]]+[^|;&]*/\.\.(/|$)' && deny
match '>[[:space:]]*/dev/(sd|nvme|hd)' && deny
# proc environ + cloud metadata (literal + decimal/hex/octal forms)
match '/proc/[^[:space:]]*/environ' && deny
match '169\.254\.169\.254' && deny
match '(^|[^[:alnum:]])2852039166([^[:alnum:]]|$)' && deny
match '0x[aA]9[fF][eE][aA]9[fF][eE]' && deny
match '0x[aA]9[[:space:]]*\.[[:space:]]*0x[fF][eE][[:space:]]*\.[[:space:]]*0x[aA]9[[:space:]]*\.[[:space:]]*0x[fF][eE]' && deny
match '0251\.0376\.0251\.0376' && deny
match '::ffff:(a9fe:a9fe|169\.254\.169\.254)' && deny
# 169.254.43518 (a.b.16-bit), 169.16689662 (a.24-bit), AWS IPv6 IMDS
match '169\.254\.43518|(^|[^[:alnum:].])169\.16689662([^[:alnum:]]|$)|[fF][dD]00:[eE][cC]2::254' && deny
# docker escapes (opt-in socket): the host root as a volume (-v /:/x, -v=/:/x,
# --volume=/:/x, --mount source=/), privileged mode, extra capabilities, host
# namespaces and disabled confinement
DOCKER='(^|[^[:alnum:]_])(docker|podman)([^[:alnum:]_]|$)[^|;&]*'
match "${DOCKER}"'(^|[[:space:]])(-v|--volume)[=[:space:]]*["'"'"']?/[/.]*:' && deny
match "${DOCKER}--privileged" && deny
match "${DOCKER}"'--mount[^|;&]*(source|src)[[:space:]]*=[[:space:]]*/[/.]*([[:space:],"'"'"']|$)' && deny
match "${DOCKER}"'--cap-add([=[:space:]]|$)' && deny
match "${DOCKER}"'--(pid|userns|ipc|uts|cgroupns)[=[:space:]]+["'"'"']?host' && deny
match "${DOCKER}"'--security-opt[=[:space:]]+["'"'"']?[^[:space:]]*(unconfined|label[=:]disable)' && deny
# Host and toolbox installs (T-38): leaving the toolbox for the host session,
# other privilege tools, persistence through the user's service manager or
# cron, and the desktop secret stores.
match '(^|[^[:alnum:]_.-])(flatpak-spawn|host-spawn|distrobox-host-exec|nsenter)([^[:alnum:]_-]|$)' && deny
# The same escapes over D-Bus: the host session bus (pinned to a dead socket
# by the managed policy unless --allow-dbus) carries Flatpak's HostCommand,
# the host's systemd and the secret services; re-pointing a client at the real
# socket, or the rootless podman API socket, reaches the host again.
match 'org\.freedesktop\.(Flatpak|portal\.Flatpak|systemd1|secrets)([^[:alnum:]_-]|$)|(^|[^[:alnum:]_])HostCommand|org\.kde\.kwalletd|org\.gnome\.keyring' && deny
match '(^|[^[:alnum:]_])DBUS_SESSION_BUS_ADDRESS[[:space:]]*=|(^|[^[:alnum:]_])(CONTAINER_HOST|DOCKER_HOST)[[:space:]]*=' && deny
match '/run/(host/run/)?user/[0-9]+/(bus|podman/podman\.sock|systemd/private)([^[:alnum:]_.-]|$)|XDG_RUNTIME_DIR\}?/(bus|podman|systemd)([^[:alnum:]_.-]|$)' && deny
match '(^|[^[:alnum:]_.-])podman-remote([^[:alnum:]_-]|$)' && deny
match '(^|[^[:alnum:]_])(docker|podman)[[:space:]]+([^|;&]*[[:space:]])?(-H|--(remote|url|connection|host))([=[:space:]]|$)' && deny
match '(^|[;&|(`{!]|\$\()[[:space:]]*(pkexec|doas|run0|su)([[:space:]]|$)' && deny
match '(^|[^[:alnum:]_.-])systemd-run([^[:alnum:]_-]|$)' && deny
match '(^|[^[:alnum:]_.-])systemctl[[:space:]][^|;&]*--user[^|;&]*[[:space:]](enable|reenable|start|restart|reload|link|edit|preset|unmask|daemon-reload|import-environment|set-environment|revert)([^[:alnum:]_-]|$)' && deny
match '(^|[^[:alnum:]_.-])systemctl([[:space:]][^|;&]*)?[[:space:]](enable|reenable|start|restart|reload|link|edit|preset|unmask|daemon-reload|import-environment|set-environment|revert)[^|;&]*--user([^[:alnum:]_-]|$)' && deny
if match '(^|[^[:alnum:]_.-])crontab([^[:alnum:]_-]|$)'; then
    # Listing stays allowed; installing (crontab FILE, crontab -, -e, -r) not.
    match '(^|[^[:alnum:]_.-])crontab[[:space:]]+-l([[:space:];&|)]|$)' || deny
fi
match '(^|[;&|(`{!]|\$\()[[:space:]]*(at|batch)[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*(now|noon|midnight|teatime|tomorrow|[0-9]{1,2}(:[0-9]{2})?([ap]m)?)([^[:alnum:]_]|$)' && deny
match '(^|[^[:alnum:]_.-])secret-tool[[:space:]]+(lookup|search|store|clear)([^[:alnum:]_-]|$)' && deny
match '(^|[^[:alnum:]_.-])(kwallet-query|kwalletcli|gnome-keyring-daemon)([^[:alnum:]_-]|$)' && deny
match '(^|[;&|(`{!]|\$\()[[:space:]]*pass[[:space:]]+(show|-c|--clip|ls|find|grep|git|otp|insert|edit|generate)([^[:alnum:]_-]|$)' && deny
match '\.local/share/keyrings([/[:space:]"'"'"';|&]|$)|\.password-store([/[:space:]"'"'"';|&]|$)|\.mozilla/firefox|\.(librewolf|waterfox|thunderbird)([/[:space:]"'"'"';|&]|$)|(^|/)\.?config/(google-chrome[^/[:space:]]*|chromium|BraveSoftware|microsoft-edge[^/[:space:]]*|vivaldi|opera)([/[:space:]"'"'"';|&]|$)' && deny
# secret path references (any program)
match '(^|[/[:space:]"'"'"'=:(])auth\.json([[:space:]"'"'"'/):;,]|$)' && deny
match '(^|[/"'"'"'=:(.-])credentials([[:space:]"'"'"'/.=:;,]|$)|(^|[/[:space:]"'"'"'=:(.-])credentials[/.=:]' && deny
# other credential stores (T-10): netrc, git/pypi creds, docker/gh/kube/gcloud
match '(^|[/[:space:]"'"'"'=:(])\.(netrc|git-credentials|pypirc|pgpass)([[:space:]"'"'"'/):;,]|$)' && deny
match '\.docker/config\.json|(^|[/[:space:]"'"'"'=:(])gh/hosts\.yml|\.kube/config([^[:alnum:]_.-]|$)|\.aws/(credentials|config)([^[:alnum:]_.-]|$)|\.config/gcloud([/[:space:]"'"'"'):;,]|$)' && deny
match '(^|[/[:space:]"'"'"'=:(])\.npmrc([[:space:]"'"'"'/):;,]|$)' && deny
match '(^|[/[:space:]"'"'"'=:(])\.mcp-auth([/[:space:]"'"'"'=:,;]|$)' && deny
match '(^|[/[:space:]"'"'"'=:(])\.gitconfig([[:space:]"'"'"'/):;,]|$)' && deny
match '(^|[/[:space:]"'"'"'=:(])id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)([[:space:]"'"'"'/):;,:\-]|$)' && deny
# leak verb + secret token (.pem/.key/key-like/bare *key)
LEAK='cat|tac|less|more|head|tail|grep|egrep|fgrep|rg|sed|awk|cut|strings|xxd|od|hexdump|base64|base32|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|curl|wget|nc|ncat|socat|telnet|python[0-9.]*|node|deno|bun|perl|ruby|php|sort|nl|rev|tr|split|comm|join|paste|pr|fmt|expand|unexpand|fold|csplit|diff|cmp|xargs|dd'
READV='cat|tac|less|more|head|tail|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|base64|base32|xxd|od|hexdump|strings|dd|python[0-9.]*|node|deno|bun|perl|ruby|php'
# The verbs as whole words: "comm" inside "commit", "od" inside "node_modules"
# or "tr" inside "strace" are not the verb.
LEAKW="(^|[^[:alnum:]_.-])($LEAK)([[:space:]]|\$)"
READW="(^|[^[:alnum:]_.-])($READV)([[:space:]]|\$)"
# Public-key tokens (*.pub, public-keys.d/…, authorized_keys) are stripped per
# token instead of exempting the whole command (T-08): `cp server.key x.pub`
# still denies on server.key.
P="$(printf '%s' "$T" | sed -E 's#[^[:space:]"'"'"'|;&<>]*(\.pub|public-keys\.d[^[:space:]"'"'"'|;&<>]*|authorized_keys)([[:space:]"'"'"'|;&<>]|$)#\2#g')"
pmatch() { printf '%s' "$P" | grep -Eq "$1"; }
pmatchi() { printf '%s' "$P" | grep -Eiq "$1"; }
pmatchi "${LEAKW}[^|;&]*\.pem([^[:alnum:]_.]|$)" && deny
pmatchi "${LEAKW}[^|;&]*\.key([^[:alnum:]_.]|$)" && deny
pmatchi "${LEAKW}[^|;&]*\.(p12|pfx|jks)([^[:alnum:]_.]|$)" && deny
pmatch "${LEAKW}[^|;&]*(\.envrc|\.(bash|zsh)_history|\.claude\.json)([^[:alnum:]_.]|$)" && deny
# Whole credential directories (T-10, T-38): a glob, a recursive copy or a
# grep -r over ~/.ssh (its public files aside), ~/.gnupg or flatpak app data
# (browser profiles, app keyrings) reads every key in them; so does copying
# a Claude Code config dir (.credentials.json) wholesale.
match "${READW}"'([^|;&]*[[:space:]])?credentials([[:space:]"'"'"';,]|$)' && deny
PS="$(printf '%s' "$P" | sed -E 's#[^[:space:]"'"'"'|;&<>]*\.ssh/(known_hosts2?|config|allowed_signers)([[:space:]"'"'"'|;&<>]|$)#\2#g')"
printf '%s' "$PS" | grep -Eq "${LEAKW}[^|;&]*(\.ssh|\.gnupg|\.var/app)([/[:space:]\"'|;&*]|\$)" && deny
pmatch '(^|[^[:alnum:]_.-])(cp|tar|rsync|zip|scp)([[:space:]][^|;&]*)?[[:space:]][^[:space:]"'"'"'|;&]*/\.claude/?([[:space:]"'"'"'|;&]|$)' && deny
# Bare code identifiers such as profile_overlay_key_ok are dropped for this
# rule only (grepping a function name is not a key read); a path, an
# extension, or a name that ends in _key/-key still matches, and the READV
# rule below still covers reading such a file.
PI="$(printf '%s' "$P" | sed -E 's#(^|[[:space:]])[A-Za-z][A-Za-z0-9]*(_[A-Za-z0-9]+)*_key_[A-Za-z0-9_]*[A-Za-z0-9]([[:space:]]|$)#\1\3#g')"
printf '%s' "$PI" | grep -Eq "${LEAKW}[^|;&]*(_key|-key|_priv)([^[:alnum:]]|$)" && deny
pmatch "${READW}[^|;&]*[[:alnum:]._-]*key([^[:alnum:]]|$)" && deny
pmatch '(^|[;&|][[:space:]]*)(source|\.)[[:space:]]+[^[:space:]"'"'"'|;&<>]*\.(pem|key)([^[:alnum:]_.]|$)' && deny
pmatch '<[[:space:]]*[^[:space:]"'"'"'|;&]*\.(pem|key)([^[:alnum:]_.]|$)' && deny
# Shell globs that spell a secret name (T-26): `.en?`, `id_e*`, `.cred*`,
# `server.p?m`. Each globbed word is matched, as a shell pattern, against the
# secret names and extensions; a word needs two literal characters, so `*`
# and `*.*` stay allowed. Extglob is on inside [[ ]], so long words and words
# with parentheses (split off below) are skipped to keep matching cheap.
GLOB_SECRET_NAMES=(.env .envrc id_rsa id_dsa id_ecdsa id_ed25519 id_ecdsa_sk id_ed25519_sk
    .credentials.json credentials auth.json .netrc .git-credentials .npmrc .pgpass .pypirc .ssh)
GLOB_SECRET_EXTS=(pem key p12 pfx jks)
glob_spells_secret() {
    local word base ext literal name
    local -a words=()
    IFS=$' \t' read -r -a words <<<"$(printf '%s' "$UNQUOTED" | tr ';|&<>()`\n\r' '          ')"
    for word in "${words[@]}"; do
        case "$word" in *[][?*]*) ;; *) continue ;; esac
        [ "${#word}" -le 128 ] || continue
        # A process environment through a glob: /proc/self/env*, /proc/*/enviro?
        for name in /proc/self/environ /proc/1/environ /proc/thread-self/environ /proc/self/task/1/environ; do
            # shellcheck disable=SC2053 # the word is matched as a glob on purpose
            [[ "$name" == $word ]] && return 0
        done
        base="${word##*/}"
        literal="${base//[][?*]/}"
        [ "${#literal}" -ge 2 ] || continue
        for name in "${GLOB_SECRET_NAMES[@]}"; do
            # shellcheck disable=SC2053 # the word is matched as a glob on purpose
            [[ "$name" == $base ]] && return 0
        done
        case "$base" in *.*) ext="${base##*.}" ;; *) continue ;; esac
        literal="${ext//[][?*]/}"
        case "$ext" in *[][?*]*) ;; *) continue ;; esac
        [ "${#literal}" -ge 2 ] || continue
        for name in "${GLOB_SECRET_EXTS[@]}"; do
            # shellcheck disable=SC2053 # the extension is matched as a glob on purpose
            [[ "$name" == $ext ]] && return 0
        done
    done
    return 1
}
if printf '%s' "$UNQUOTED" | grep -Eq "(^|[^[:alnum:]_])($LEAK)([^[:alnum:]_]|$)" && glob_spells_secret; then
    deny
fi
# Globbed directory names of the GnuPG home (T-10, T-26): `~/.gn*/p*/*`,
# `cd ~/.g?upg`, `find ~ -path '*keys-v1*'`. Every path component of a globbed
# word is matched, with or without a read verb (cd, find and symlinks reach the
# files too), with the same two-literal-character floor as above.
GLOB_SECRET_DIRS=(.gnupg private-keys-v1.d)
glob_spells_secret_dir() {
    local word part literal name
    local -a words=() parts=()
    IFS=$' \t' read -r -a words <<<"$(printf '%s' "$UNQUOTED" | tr ';|&<>()`\n\r' '          ')"
    for word in "${words[@]}"; do
        case "$word" in *[][?*]*) ;; *) continue ;; esac
        [ "${#word}" -le 128 ] || continue
        IFS=/ read -r -a parts <<<"$word"
        for part in "${parts[@]}"; do
            case "$part" in *[][?*]*) ;; *) continue ;; esac
            literal="${part//[][?*]/}"
            [ "${#literal}" -ge 2 ] || continue
            for name in "${GLOB_SECRET_DIRS[@]}"; do
                # shellcheck disable=SC2053 # the component is matched as a glob on purpose
                [[ "$name" == $part ]] && return 0
            done
        done
    done
    return 1
}
glob_spells_secret_dir && deny
# find handing key files to a reader (T-10, T-26): `find ~ -name '*.key'
# -exec cat {} +`, `… -print0 | xargs -0 tar c`. The read verb follows the
# name here, so the verb-then-name rules above never see it.
FINDSEC='(\.(pem|key|p12|pfx|jks)|private-keys|id_(rsa|dsa|ecdsa|ed25519|eddsa))([^[:alnum:]_.]|$)'
FINDRD="([^[:space:]]*/)?(${LEAK}|sh|bash|zsh|dash)([[:space:]]|\$)"
pmatchi "(^|[^[:alnum:]_.-])find[[:space:]][^|;&]*${FINDSEC}[^;&]*(-(exec|execdir|ok|okdir)[[:space:]]+${FINDRD}|\|[[:space:]]*xargs([[:space:]]+-[^[:space:]]+)*[[:space:]]+${FINDRD})" && deny
# Writes into files the host executes or that relax the policy (T-01, T-03, T-04):
# git hooks/config, project and user Claude settings, ~/.local/bin, skills. The
# Edit deny rules do not cover Bash, so redirects and write verbs are matched here.
WRITEV='(>>?|(^|[^[:alnum:]_.-])(tee|cp|mv|ln|install|truncate|touch|chmod|chown|rm|dd|rsync|sed[[:space:]]+-[a-zA-Z]*i[^|;&]*)[[:space:]])'
PROTECTED='(\.git/hooks([/[:space:]'"'"';|&]|$)|\.git/config([^[:alnum:]_.-]|$)|\.claude/settings(\.local)?\.json|\.local/bin([/[:space:]'"'"']|$)|\.claude/skills([/[:space:]'"'"']|$)'
# ... and, on a host or toolbox install (T-38), the
# files the user's next login or shell runs (shell startup files, autostart,
# systemd user units, environment.d, SSH authorized_keys/rc), the Claude Code
# binaries, the guard itself (/opt/claude-guard, /etc/claude-code), and the
# rootless container storage, whose layers
# hold the toolbox's /etc (a session could rewrite its managed policy there).
PROTECTED="$PROTECTED"'|(^|[/[:space:]"'"'"'=])\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|xprofile|xinitrc|xsessionrc)([^[:alnum:]_.-]|$)|\.config/(autostart|systemd|environment\.d|fish|bash)([/[:space:]'"'"']|$)|\.ssh/(authorized_keys|rc|config)([^[:alnum:]_.-]|$)|\.local/share/(claude|containers|applications|systemd)([/[:space:]'"'"']|$)|/etc/claude-code([/[:space:]'"'"']|$)|/opt/claude-guard([/[:space:]'"'"']|$)'
# ... the drop-in dirs a shell startup file sources (~/.bashrc.d, Fedora's
# default), KDE's login scripts, the XDG global git config, the editor's init,
# PAM's environment, and the bin dirs ahead of /usr/bin on PATH (~/bin,
# ~/.cargo/bin, ~/.bun/bin, ~/.golang/bin, ~/go/bin).
PROTECTED="$PROTECTED"'|\.(bashrc|zshrc|bash_profile|profile|zshenv)\.d([/[:space:]'"'"']|$)|\.config/plasma-workspace/(env|shutdown)([/[:space:]'"'"']|$)|\.config/git/(config|attributes)([^[:alnum:]_.-]|$)|\.config/(nvim|vim)([/[:space:]'"'"']|$)|\.pam_environment([^[:alnum:]_.-]|$)|\.(cargo|bun|golang)/bin([/[:space:]'"'"']|$)|(^|[[:space:]"'"'"'=])(~|\$HOME|\$\{HOME\}|/(var/)?home/[^[:space:]"'"'"'/]+(/toolboxes/[^[:space:]"'"'"'/]+)?)/(go/)?bin([/[:space:]'"'"']|$))'
match "${WRITEV}[^|;&]*${PROTECTED}" && deny
# Downloads written straight into them (curl -o/-O/--output, wget -O/-P).
match "(^|[^[:alnum:]_.-])(curl|wget)([[:space:]][^|;&]*)?[[:space:]](-[a-zA-Z]*[oOP]|--output(-document|-dir)?|--directory-prefix)[^|;&]*${PROTECTED}" && deny
# Interpreters writing them: open(…, 'w'/'a'/'x'/'+'), write_text, fs.writeFile*.
if match "$PROTECTED"; then
    match '(write_text|write_bytes|writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|copyFileSync|copyfile|copy2|renameSync|symlinkSync|os\.(rename|replace|symlink)|shutil\.(copy|move))[[:space:]]*\(' && deny
    match 'open[[:space:]]*\([^)]*,[[:space:]]*(mode[[:space:]]*=[[:space:]]*)?["'"'"'][rbt]*[wax+]' && deny
fi
# git settings that run a program or load other config (core.hooksPath,
# core.pager, core.sshCommand, core.fsmonitor, core.editor, *.helper,
# include.path, `!` aliases) persist in .git/config or ~/.gitconfig (T-01).
GITKEYS='(core\.(hookspath|pager|sshcommand|fsmonitor|editor|askpass|gitproxy)|[^[:space:]=]*\.(helper|textconv|command|process|clean|smudge)|include(if\.[^[:space:]=]*)?\.path|sequence\.editor|diff\.external)'
if printf '%s' "$T" | grep -Eiq "(^|[^[:alnum:]_.-])git[[:space:]][^|;&]*config[[:space:]][^|;&]*${GITKEYS}[\"']?([[:space:]]+|=)[^[:space:]]"; then deny; fi
if printf '%s' "$T" | grep -Eiq "(^|[^[:alnum:]_.-])git[[:space:]][^|;&]*config[[:space:]][^|;&]*alias\.[^[:space:]=]+[\"']?([[:space:]]+|=)[\"']?!"; then deny; fi
# ... and the same programs passed for one command: git -c core.sshCommand=…,
# --upload-pack/--receive-pack, ext:: transports (they also defeat the
# remote-flow override above).
if printf '%s' "$T" | grep -Eiq "(^|[^[:alnum:]_.-])git[[:space:]][^|;&]*(-c[[:space:]]*|--config(-env)?[=[:space:]]+)[\"']?(${GITKEYS}|alias\.[^[:space:]=]+=[\"']?!)"; then deny; fi
if printf '%s' "$T" | grep -Eq "(^|[^[:alnum:]_.-])git[[:space:]][^|;&]*(--upload-pack|--receive-pack|[[:space:]]ext::)"; then deny; fi
# openssl reading a private key (generation stays allowed)
match '(^|[^[:alnum:]_])openssl[[:space:]]+(rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)[^|;&]*(-inkey|-in|-text)([^[:alnum:]_]|$)' && deny
# ssh-keygen -y -f (case-sensitive; -Y sign stays allowed)
if printf '%s' "$T" | grep -qE 'ssh-keygen[^|;&]*-y[^|;&]*-f'; then deny; fi
# git plumbing over key material
KEYTOK='\.pem|\.key|_key|-key|_priv|id_(rsa|dsa|ecdsa|ed25519|eddsa)'
match "(^|[^[:alnum:]_])git[[:space:]]+(show|cat-file)[^|;&]*:[^[:space:];|&]*($KEYTOK)" && deny
match "(^|[^[:alnum:]_])git[[:space:]]+grep[^|;&]*($KEYTOK)" && deny
match "(^|[^[:alnum:]_])git[[:space:]]+archive[^|;&]*($KEYTOK)" && deny
match "(^|[^[:alnum:]_])git[[:space:]]+log[^|;&]*(-p|--patch)[^|;&]*($KEYTOK)" && deny
if printf '%s' "$T" | grep -qE "(^|[^[:alnum:]_])git[[:space:]]+diff[^|;&]*($KEYTOK)"; then
    case "$T" in *--stat*) ;; *) deny ;; esac
fi
# renamed extractor binaries (token-gated on key-like target)
match "(^|[;|&[:space:]])(ssh-keygen|[^[:space:];|&]+/[[:alnum:]._-]+)[^|;&]*-y[^|;&]*-f[^|;&]*($KEYTOK)" && deny
match "(^|[;|&[:space:]])(openssl|[^[:space:];|&]+/[[:alnum:]._-]+)[[:space:]]+(rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)[^|;&]*(-inkey|-in|-text)[^|;&]*($KEYTOK)" && deny
# GPG private material / secret export
match 'private-keys-v1\.d' && deny
# The GnuPG home itself, in any command (T-10, T-38): gpg finds it without
# being told, and every other way to read it names it (`cd` into it and a
# relative read, `find -exec`, a symlink, `--homedir`/`GNUPGHOME` aimed at the
# host's copy under /run/host). Public-key tokens (public-keys.d) are already
# stripped from $P.
pmatch '(^|[^[:alnum:]_])\.gnupg([^[:alnum:]_-]|$)' && deny
# Secret export in any spelling: gpg and gpgsm accept any unambiguous prefix
# of a long option (`--export-secret-key`, `--export-secret-sub`) and gpgsm
# has its own (`--export-secret-key-p12/-p8/-raw`); the program may also come
# from a variable, so the option alone is enough.
match '(^|[^[:alnum:]_-])--export-secret' && deny
# bare environment dumps
match '(^|[;|&(`\n])[[:space:]]*(env|printenv|set|export|declare|typeset)[[:space:]]*([;|&\n]|$)' && deny
match '(^|[^[:alnum:]_])export[[:space:]]+-p([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])declare[[:space:]]+-p([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])typeset[[:space:]]+-p([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])compgen[[:space:]]+-e([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])compgen[[:space:]]+-v([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])declare[[:space:]]+-x([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])typeset[[:space:]]+-x([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])printenv[[:space:]]+[^|;&]*(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH|API[_-]?KEY)([^[:alnum:]]|$)' && deny
# env/printenv in command position (also /usr/bin/env, $(env), `command env`)
# with only options or assignments and no command to run: `env -0`, `env > f`.
# `env FOO=1 make` runs make and stays allowed. A deny list of dump spellings
# can never be complete; it only removes the obvious ones (see YELLOW.md).
ENVARG='[^[:space:];&|()`<>]'
CMDPOS='(^|[;&|(`{!]|\$\()[[:space:]]*((command|exec|builtin|nohup|time|nice|setsid|stdbuf|xargs)[[:space:]]+(-[^[:space:]]*[[:space:]]+)*)*'
match "${CMDPOS}(${ENVARG}*/)?(env|printenv)([[:space:]]+(-[uC][[:space:]]+${ENVARG}+|--(unset|chdir)[[:space:]]+${ENVARG}+|-${ENVARG}*|[A-Za-z_][A-Za-z0-9_]*=${ENVARG}*))*[[:space:]]*([;&|)\`<>]|[0-9]+>|\$)" && deny
# ps with the BSD `e` flag prints every process's environment (ps eww, ps auxe)
# (first argument in BSD syntax, or a lone e/eww anywhere: ps -p 1 e)
match '(^|[^[:alnum:]_.-])ps[[:space:]]+[acfhjlmrsuvwxST]*e[acefhjlmrsuvwxST]*([[:space:];&|)]|$)' && deny
match '(^|[^[:alnum:]_.-])ps[[:space:]][^|;&]*[[:space:]]e+w*([[:space:];&|)]|$)' && deny
# whole-environment objects: dict(os.environ), for k in os.environ, awk ENVIRON
match '(dict|str|repr|list|sorted|vars|dumps?|pformat|pprint|print)[[:space:]]*\([[:space:]]*(\*\*)?(os[[:space:]]*\.[[:space:]]*)?environ([[:space:]]*\.[[:space:]]*(copy|items|keys|values)[[:space:]]*\([[:space:]]*\))?[[:space:]]*[),]' && deny
match '(^|[^[:alnum:]_])for[[:space:]][^:]*[[:space:]]in[[:space:]]+(os[[:space:]]*\.[[:space:]]*)?environ([^[:alnum:]_[]|$)' && deny
match '(^|[^[:alnum:]_])ENVIRON([^[:alnum:]_[]|$)' && deny
# interpreter bulk env dumps (scoped member access stays allowed)
match 'console[[:space:]]*\.[[:space:]]*(log|dir|debug|info)[[:space:]]*\([[:space:]]*process[[:space:]]*\.[[:space:]]*env[[:space:]]*\)' && deny
match 'print[[:space:]]*\([[:space:]]*os[[:space:]]*\.[[:space:]]*environ([[:space:]]*\.[[:space:]]*(copy|items|keys|values)[[:space:]]*\([[:space:]]*\))?[[:space:]]*\)' && deny
match 'pprint[[:space:]]*\([[:space:]]*os[[:space:]]*\.[[:space:]]*environ[[:space:]]*\)' && deny
# puts/p ENV: bare dumps denied, scoped access (ENV["X"], ENV.fetch(..)) allowed
if printf '%s' "$T" | grep -Eq '(^|[^[:alnum:]_])(puts|p)[[:space:]]+ENV'; then
    if printf '%s' "$T" | grep -Eq '(puts|p)[[:space:]]+ENV([[:space:]]*\[|[[:space:]]*\.[[:space:]]*(fetch|key\?|slice|dig|values_at)[[:space:]]*\()'; then
        :
    else
        deny
    fi
fi
match '(^|[^[:alnum:]_])(print|say|warn|printf)[^;&]*%ENV' && deny
# shellcheck disable=SC2016 # $_ENV/$_SERVER are intentional grep literals, not expansions
match '(print_r|var_dump|var_export)[[:space:]]*\([[:space:]]*(getenv\([[:space:]]*\)|\$_ENV([^[]|$)|\$_SERVER([^[]|$))' && deny
match 'console[[:space:]]*\.[[:space:]]*(log|dir)[[:space:]]*\([[:space:]]*Deno[[:space:]]*\.[[:space:]]*env[[:space:]]*\.[[:space:]]*toObject' && deny
# node -p process.env (bare dump denied; process.env.X / process.env["X"] allowed)
if printf '%s' "$T" | grep -qE '(^|[^[:alnum:]_])node[^|;&]*-(p|print)([^[:alnum:]]|$)'; then
    if printf '%s' "$T" | grep -qE 'process[[:space:]]*\.[[:space:]]*env[[:space:]]*(\.[[:space:]]*[A-Za-z_$][A-Za-z0-9_$]*|\[)'; then
        :
    elif printf '%s' "$T" | grep -qE '(^|[^[:alnum:]_])node[^|;&]*-(p|print)([^[:alnum:]]|$)[^|;&]*process[[:space:]]*\.[[:space:]]*env([^[:alnum:]_]|$)'; then
        deny
    fi
fi
# forwarded agents are signing oracles: forbid host-agent control
match '(^|[^[:alnum:]_])ssh-add[^|;&]*-[DdxXe]([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])gpgconf[^|;&]*--(kill|reload)([^[:alnum:]]|$)' && deny
# ... and the same agents stopped by name (pkill, killall, kill $(pgrep …)).
GPG_DAEMONS='(gpg-agent|scdaemon|keyboxd)'
match "(^|[^[:alnum:]_.-])(pkill|killall)([[:space:]][^|;&]*)?${GPG_DAEMONS}" && deny
match "(^|[^[:alnum:]_.-])kill([[:space:]][^;&]*)?(pgrep|pidof)[^;&]*${GPG_DAEMONS}" && deny
# The gpg-agent's Assuan protocol (T-10, T-38): EXPORT_KEY and KEYWRAP_KEY
# hand out the secret keys, GET_PASSPHRASE returns a passphrase, KILLAGENT and
# RELOADAGENT are gpgconf --kill/--reload; in a toolbox the agent socket in
# /run/user/<uid>/gnupg can be the host's. gpg-connect-agent reads commands
# from its arguments, stdin or a file, so only one plain invocation with
# harmless commands stays allowed.
if match '(^|[^[:alnum:]_.-])gpg-connect-agent([^[:alnum:]_-]|$)'; then
    GCA_OK='^([^[:space:]]*/)?gpg-connect-agent([[:space:]]+(--no-autostart|-q|--quiet))*([[:space:]]+(updatestartuptty|getinfo[[:space:]]+(version|pid|socket_name|ssh_socket_name)))+[[:space:]]+/bye[[:space:]]*$'
    _gca="$(printf '%s' "$UNQUOTED" | tr '[:upper:]' '[:lower:]')"
    [[ "$_gca" =~ $GCA_OK ]] || deny
fi
# ... and the same protocol spoken straight to the socket by another client.
if match '(^|[^[:alnum:]_])S\.(gpg-agent(\.extra|\.browser)?|scdaemon|keyboxd)([^.[:alnum:]_-]|$)|(^|[^[:alnum:]_-])agent-(extra-|browser-)?socket([^[:alnum:]_-]|$)'; then
    match '(^|[^[:alnum:]_.-])(socat|nc|ncat|netcat|curl|python[0-9.]*|perl|ruby|node|deno|bun|php)([[:space:]]|$)' && deny
fi
# .env references (any program). Templates (*.env.example) are stripped first
# so `cat .env.example && cat .env` still denies on the real one; process.env
# member access in code has no path boundary and stays allowed.
_STRIPPED="$(printf '%s' "$T" | sed 's/\.env\.example//g')"
if printf '%s' "$_STRIPPED" | grep -qE '(^|[^[:alnum:]_.])\.env([^[:alnum:]_]|$)'; then deny; fi

# --- Destructive git and git push (git hardening, T-41) ---
# `git clean -f` deletes untracked and ignored files (.env, build output) that
# git cannot restore, `git reset --hard` discards uncommitted work, and a
# forced, mirroring, pruning or deleting push rewrites the remote: refused
# while git hardening is on. It is on unless ./system.conf (root-owned,
# install.sh) lacks setting.git_hardening=true (an install made with
# --git-hardening-optional) and CLAUDE_GUARD_GIT_HARDENING=0 (claude-guarded's
# setting.git_hardening=false); then they ask instead. A plain git push asks
# in every spelling: the managed `Bash(git push *)` rule is prefix-based, so
# `git -C . push`, `command git push` or `/usr/bin/git push` slip past it.
#
# Unlike the text backstops above, this judges git in command position only,
# from a quote-aware tokenization: a commit message, a heredoc body, `echo` or
# a grep pattern that names these commands is prose. Wrappers (env, timeout,
# xargs, nice, ...), VAR= prefixes, git's global options, `sh -c '...'`, eval,
# `find -exec`, $(...) (also inside double quotes) and heredocs fed to a shell
# are followed. A git command name computed at run time is not.
GIT_HARDENING=true
if [ -f "$HOOK_DIR/system.conf" ] &&
    ! grep -Eq '^[[:space:]]*setting\.git_hardening[[:space:]]*=[[:space:]]*true[[:space:]]*$' "$HOOK_DIR/system.conf"; then
    [ "${CLAUDE_GUARD_GIT_HARDENING:-}" = 0 ] && GIT_HARDENING=false
fi
# Shell tokens: quoted strings (spanning lines), escapes, operators, blanks,
# plain word pieces, and any other single character (so the tokens cover the
# input exactly and their lengths give byte offsets).
GIT_TOKEN_RE="'[^']*'|\"([^\"\\\\]|\\\\.)*\"|\\\\.|[;&|()\`{}<>]|[[:space:]]+|[^'\"\\\\;&|()\`{}<>[:space:]]+|."
GIT_SHELL_RE='^(bash|sh|zsh|dash|ksh|mksh|fish|busybox)$'
GIT_PUSH_REWRITE_RE='^(--force(-with-lease(=.*)?|-if-includes)?|--mirror|--delete|--prune|-[A-Za-z]*[fd][A-Za-z]*)$'
GIT_FOUND_DENY=""
GIT_FOUND_ASK=""

# Usage: git_verdict <words after git>
git_verdict() {
    local -a w=("$@")
    local n=${#w[@]} i=0 sub a force=false dry=false
    while [ "$i" -lt "$n" ] && [[ "${w[i]}" == -* ]]; do
        case "${w[i]}" in
        -C | -c | --git-dir | --work-tree | --namespace | --config-env | --super-prefix)
            [ "${w[i]}" = -c ] && [[ "${w[i + 1]:-}" == alias.* ]] &&
                GIT_FOUND_ASK="git -c alias.* defines an alias that can run any git command"
            i=$((i + 2))
            ;;
        *) i=$((i + 1)) ;;
        esac
    done
    sub="${w[i]:-}"
    local -a rest=("${w[@]:i+1}")
    case "$sub" in
    clean)
        for a in "${rest[@]}"; do
            [[ "$a" == --force || "$a" =~ ^-[A-Za-z]*f ]] && force=true
            [[ "$a" == --dry-run || "$a" =~ ^-[A-Za-z]*n ]] && dry=true
        done
        if [ "$force" = true ] && [ "$dry" = false ]; then
            GIT_FOUND_DENY="git clean -f deletes untracked and ignored files that git cannot restore"
        fi
        ;;
    reset)
        for a in "${rest[@]}"; do
            [ "$a" = --hard ] && GIT_FOUND_DENY="git reset --hard discards uncommitted changes"
        done
        ;;
    push)
        for a in "${rest[@]}"; do
            [[ "$a" == --dry-run || "$a" =~ ^-[A-Za-z]*n[A-Za-z]*$ ]] && return 0
        done
        for a in "${rest[@]}"; do
            if [[ "$a" =~ $GIT_PUSH_REWRITE_RE || "$a" == [+:]* ]]; then
                GIT_FOUND_DENY="a forced, mirroring, pruning or deleting git push rewrites the remote"
                return 0
            fi
        done
        GIT_FOUND_ASK="git push needs your confirmation"
        ;;
    esac
    return 0
}

# Usage: git_judge <depth> <words...>: one simple command.
git_judge() {
    local depth="$1"
    shift
    local -a w=("$@")
    local n=${#w[@]} i=0 base kind opt
    while [ "$i" -lt "$n" ]; do
        base="${w[i]##*/}"
        if [ "$base" = git ]; then
            git_verdict "${w[@]:i+1}"
            return 0
        fi
        if [[ "${w[i]}" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
            i=$((i + 1))
            continue
        fi
        if [[ "$base" =~ $GIT_SHELL_RE ]]; then
            # sh -c 'SCRIPT': the script is a command line of its own.
            for ((i = i + 1; i < n; i++)); do
                [[ "${w[i]}" == -* ]] || return 0
                if [[ "${w[i]}" =~ ^-[A-Za-z]*c[A-Za-z]*$ ]]; then
                    [ $((i + 1)) -lt "$n" ] && git_scan $((depth + 1)) "${w[i + 1]}"
                    return 0
                fi
            done
            return 0
        fi
        case "$base" in
        eval)
            git_scan $((depth + 1)) "${w[*]:i+1}"
            return 0
            ;;
        find)
            for ((i = i + 1; i < n; i++)); do
                case "${w[i]}" in
                -exec | -execdir | -ok | -okdir)
                    git_judge "$depth" "${w[@]:i+1}"
                    return 0
                    ;;
                esac
            done
            return 0
            ;;
        env | command | exec | nohup | time | builtin | setsid | chronic | xargs | nice | ionice | stdbuf | timeout | watch | unbuffer)
            kind="$base"
            i=$((i + 1))
            while [ "$i" -lt "$n" ] && [[ "${w[i]}" == -?* ]]; do
                opt="${w[i]}"
                i=$((i + 1))
                if [ "$kind" = env ] && [ "$opt" = -S ]; then
                    [ "$i" -lt "$n" ] && git_scan $((depth + 1)) "${w[*]:i}"
                    return 0
                fi
                [[ "$opt" == *=* ]] && continue
                case "$kind:$opt" in
                env:-u | env:-C | env:--unset | env:--chdir | timeout:-s | timeout:-k | timeout:--signal | \
                    timeout:--kill-after | nice:-n | nice:--adjustment | ionice:-c | ionice:-n | ionice:-p | \
                    xargs:-I | xargs:-n | xargs:-P | xargs:-L | xargs:-d | xargs:-a | xargs:-E | xargs:-s | \
                    xargs:--max-args | xargs:--max-procs | xargs:--delimiter | xargs:--arg-file | stdbuf:-i | \
                    stdbuf:-o | stdbuf:-e | watch:-n | watch:--interval | time:-f | time:-o | time:--format | time:--output)
                    i=$((i + 1))
                    ;;
                esac
            done
            [ "$kind" = timeout ] && [ "$i" -lt "$n" ] && i=$((i + 1)) # the duration
            continue
            ;;
        *) return 0 ;;
        esac
    done
    return 0
}

# Word and segment assembly for git_scan (dynamic scope: they work on its
# locals).
_git_flush_word() {
    if [ "$have" = true ]; then
        if [ "$skip_word" = true ]; then
            skip_word=false
        elif [ "$heredoc_next" = true ]; then
            heredoc_next=false
            pending+=("$word")
        else
            words+=("$word")
            [[ "${word##*/}" =~ $GIT_SHELL_RE || "$word" == eval || "$word" == source || "$word" == . ]] &&
                line_shell=true
        fi
    fi
    word=""
    have=false
    in_param=false
}
_git_flush_segment() {
    _git_flush_word
    [ "${#words[@]}" -eq 0 ] || git_judge "$depth" "${words[@]}"
    words=()
}

# Usage: git_after_heredoc <text> <delimiter> <strip-tabs>: prints the text
# after the delimiter line; fails when there is none (the body runs to the end).
git_after_heredoc() {
    local re ln
    re="$(printf '%s' "$2" | sed 's/[][\.*^$+?(){}|/]/\\&/g')"
    [ "$3" = true ] && re=$'\t*'"$re"
    ln="$(printf '%s\n' "$1" | grep -naxE -m1 -- "$re")" || return 1
    printf '%s\n' "$1" | sed -n "$((${ln%%:*} + 1)),\$p"
}

# Usage: git_scan <depth> <command line>: judges every simple command in it.
git_scan() {
    local depth="$1" s="$2"
    if [ "$depth" -gt 4 ]; then
        GIT_FOUND_ASK="${GIT_FOUND_ASK:-nested shell commands too deep to judge}"
        return 0
    fi
    local LC_ALL=C
    local tok prev word have in_param skip_word heredoc_next line_shell lt_run consumed restart pre off d
    local -a words pending
    while [ -n "$s" ]; do
        prev="" word="" have=false in_param=false skip_word=false heredoc_next=false line_shell=false
        lt_run=0 consumed=0 restart=""
        words=() pending=()
        while IFS= read -r -d '' tok; do
            consumed=$((consumed + ${#tok}))
            if [ "$tok" = "<" ]; then
                lt_run=$((lt_run + 1))
                _git_flush_word
                prev="$tok"
                continue
            fi
            if [ "$lt_run" -gt 0 ]; then
                # << is a heredoc (its delimiter is the next word), < and <<<
                # redirect from the next word.
                if [ "$lt_run" -eq 2 ]; then heredoc_next=true; else skip_word=true; fi
                lt_run=0
            fi
            case "$tok" in
            [[:space:]]*)
                if [[ "$tok" == *$'\n'* ]]; then
                    _git_flush_segment
                    if [ "${#pending[@]}" -gt 0 ] && [ "$line_shell" = false ]; then
                        # Heredoc bodies of non-shell commands are data: go on
                        # after the last delimiter line.
                        pre="${tok%%$'\n'*}"
                        off=$((consumed - ${#tok} + ${#pre} + 1))
                        restart="${s:off}"
                        for d in "${pending[@]}"; do
                            if [[ "$d" == -* ]]; then
                                restart="$(git_after_heredoc "$restart" "${d#-}" true)" || restart=""
                            else
                                restart="$(git_after_heredoc "$restart" "$d" false)" || restart=""
                            fi
                            [ -n "$restart" ] || break
                        done
                        [ -n "$restart" ] || restart=" "
                        break
                    fi
                    pending=()
                    line_shell=false
                else
                    _git_flush_word
                fi
                ;;
            "'"*"'")
                word+="${tok:1:${#tok}-2}"
                have=true
                ;;
            '"'*'"')
                tok="${tok:1:${#tok}-2}"
                case "$tok" in *'$('* | *'`'*) git_scan $((depth + 1)) "$tok" ;; esac
                tok="${tok//\\\"/\"}"
                word+="${tok//\\\\/\\}"
                have=true
                ;;
            \\?)
                if [ "$tok" != $'\\\n' ]; then
                    word+="${tok:1}"
                    have=true
                fi
                ;;
            '{')
                if [ "$have" = true ]; then
                    word+="{"
                    in_param=true
                else
                    _git_flush_segment
                fi
                ;;
            '}')
                if [ "$in_param" = true ]; then
                    word+="}"
                    in_param=false
                else
                    _git_flush_segment
                fi
                ;;
            '>')
                _git_flush_word
                skip_word=true
                ;;
            '&')
                # >& and <& duplicate a descriptor; anything else ends a command.
                if [ "$prev" = ">" ] || [ "$prev" = "<" ]; then
                    skip_word=true
                else
                    _git_flush_segment
                fi
                ;;
            ';' | '|' | '(' | ')' | '`') _git_flush_segment ;;
            *)
                word+="$tok"
                have=true
                ;;
            esac
            prev="$tok"
        done < <(printf '%s' "$s" | grep -oaEz "$GIT_TOKEN_RE")
        [ -n "$restart" ] || _git_flush_segment
        s="${restart# }"
        [ -z "$restart" ] && break
    done
    return 0
}

if match '(^|[^[:alnum:]_.-])git([^[:alnum:]_-]|$)'; then
    git_scan 0 "$NORM"
fi
if [ -n "$GIT_FOUND_DENY" ]; then
    if [ "$GIT_HARDENING" = true ]; then
        deny_reason "$GIT_FOUND_DENY (git hardening). Ask the user to run it themselves if it is really wanted."
    fi
    GIT_FOUND_ASK="$GIT_FOUND_DENY"
fi
if [ -n "$GIT_FOUND_ASK" ]; then
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"claude-guard: %s"}}\n' "$GIT_FOUND_ASK"
fi

exit 0
