# shellcheck shell=bash
# guard-log.sh - verdict helpers shared by the claude-guard hooks: the audit
# log and the "ask" answer. Sourced by claude-guard-bash.sh and
# claude-guard-file.sh (never executed); install.sh copies it root-owned next
# to them. A hook that cannot source it refuses the call (exit 2).
#
# The caller sets: HOOK_DIR, GUARD_HOOK (bash|file), GUARD_VERSION, INPUT (the
# hook payload), POLICY_MODE and AUDIT_INPUT (what is judged: the command, or
# the tool and the paths it names; never file content).
#
# One JSON line per refusal and per question lands in the audit log, so the
# rules can be tuned from what they really refuse (`claude-guarded --audit`,
# `node guard-audit.js`):
#   {"ts","hook","v","mode","verdict":"deny|ask","rule","reason","tool",
#    "session","perm","agent","project","input","truncated"}
# `rule` is the hook's own rule (the line that fired, `L931`, or a name) or a
# vendored one (`policy/<id>`); with `hook` and `v` it names one place in the
# source.
#
# The log is the user's own file, for tuning and not for forensics: the
# session runs as the same user (the bash hook refuses commands that write
# it, the sandbox binds only its directory). ./audit-log (root-owned,
# optional; tests stage one) names the file; anything there that is not an
# absolute path turns the log off. By default it is
# ~/.local/state/claude-guard/audit.jsonl, and only when $HOME is one of the
# homes install.sh recorded in ./homes: settings `env` can move $HOME, and the
# log never goes to a place a session picks. The directory and the file must
# be this user's and no symlink. Logging never changes a verdict: when the
# log cannot be written, nothing is.

AUDIT_MAX_BYTES=5242880 # then the log is rotated once (audit.jsonl.1)
AUDIT_INPUT_MAX=2000
AUDIT_FILE=""
AUDIT_INPUT=""
JSON_OUT=""
AUDIT_SEP=$'\x1f'

audit_path() {
    local f="" h dir
    AUDIT_FILE=""
    if [ -r "$HOOK_DIR/audit-log" ]; then
        IFS= read -r f <"$HOOK_DIR/audit-log" || true
        case "$f" in /?*) ;; *) return 0 ;; esac
    else
        case "${HOME:-}" in /?*) h="${HOME%/}" ;; *) return 0 ;; esac
        [ -r "$HOOK_DIR/homes" ] && grep -qxF -- "$h" "$HOOK_DIR/homes" 2>/dev/null || return 0
        f="$h/.local/state/claude-guard/audit.jsonl"
    fi
    dir="${f%/*}"
    # (Its parents with the default mode, the log's own directory private;
    # another hook may be making it at the same moment.)
    [ -d "$dir" ] || { mkdir -p -- "${dir%/*}" && mkdir -m 700 -- "$dir"; } 2>/dev/null || [ -d "$dir" ] || return 0
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ -O "$dir" ] || return 0
    if [ -e "$f" ] || [ -L "$f" ]; then
        [ -f "$f" ] && [ ! -L "$f" ] && [ -O "$f" ] || return 0
    fi
    AUDIT_FILE="$f"
}

# JSON string body into JSON_OUT: a newline becomes \n, other control
# characters are dropped.
json_esc() {
    local s="$1" nl=$'\n' tab=$'\t'
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$nl/\\n}"
    s="${s//$tab/ }"
    JSON_OUT="${s//[[:cntrl:]]/}"
}

# Values that look like credentials never reach the log: Authorization values,
# `-u user:password`, the value after an option or a NAME with a secret-like
# name (`--token x`, `TOKEN=x`, `password: "x y"`, `X-Api-Key: x`), the
# password of a login (`login -p x`), well-known token prefixes, the
# credentials of a URL (`://user:pass@`, `://token@`) and signed query
# strings. Schemes go first: `Authorization: Bearer x` must lose `x`, not the
# word `Bearer`. Too much is redacted rather than too little (the argument
# after `--password-stdin` goes as well).
AUDIT_SECRET_NAME='(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|APIKEY|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?)'
audit_redact() {
    local q="[\"']"
    printf '%s' "$1" | sed -E \
        -e 's/((Bearer|Basic)[[:space:]]+)[A-Za-z0-9._~+\/=-]{4,}/\1***/Ig' \
        -e "s/((^|[[:space:]])(-u|--user|--proxy-user)([[:space:]]+|=)${q}?[^[:space:]:\"']+:)[^[:space:]\"']+/\\1***/g" \
        -e "s/((^|[[:space:]])--?[A-Za-z0-9-]*${AUDIT_SECRET_NAME}[A-Za-z0-9-]*[[:space:]]+)(\"[^\"]*\"|'[^']*'|[^-<>|&;[:space:]\"'][^[:space:]\"']*)/\\1***/Ig" \
        -e "s/([[:space:]]login[[:space:]][^|;&]*[[:space:]]-p[[:space:]]+)(\"[^\"]*\"|'[^']*'|[^-[:space:]\"'][^[:space:]\"']*)/\\1***/g" \
        -e "s/([A-Za-z0-9_-]*${AUDIT_SECRET_NAME}[A-Za-z0-9_-]*${q}?[[:space:]]*[=:][[:space:]]*)(\"[^\"]*\"|'[^']*'|[^[:space:]\"'&;|)]+)/\\1***/Ig" \
        -e 's/(gh[pousr]_|github_pat_|glpat-|sk-|xox[abprs]-|AKIA)[A-Za-z0-9_-]{8,}/\1***/g' \
        -e 's#(://[^/:@[:space:]]+:)[^@/[:space:]]+@#\1***@#g' \
        -e 's#(://)[^/:@[:space:]]{16,}@#\1***@#g' \
        -e "s/([?&](sig|signature|key|code|token|access_token|X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)=)[^&[:space:]\"']+/\\1***/Ig" 2>/dev/null
}

# What the payload says about the call (session, permission mode, subagent,
# tool), for the log only.
audit_meta() {
    local out=""
    AUDIT_SESSION="" AUDIT_PERM="" AUDIT_AGENT="" AUDIT_TOOL=""
    [ -n "${INPUT:-}" ] || return 0
    if command -v jq >/dev/null 2>&1; then
        out="$(jq -r '[.session_id, .permission_mode, .agent_type, .tool_name] | map(if type == "string" then .[0:120] else "" end) | join("\u001f")' 2>/dev/null <<<"$INPUT")" || out=""
    elif command -v python3 >/dev/null 2>&1; then
        out="$(python3 -I -c 'import json,sys
d=json.load(sys.stdin)
print(chr(31).join((d.get(k) if isinstance(d.get(k),str) else "")[:120] for k in ("session_id","permission_mode","agent_type","tool_name")))' 2>/dev/null <<<"$INPUT")" || out=""
    elif command -v node >/dev/null 2>&1; then
        out="$(node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const d=JSON.parse(s);console.log(["session_id","permission_mode","agent_type","tool_name"].map(k=>typeof d[k]==="string"?d[k].slice(0,120):"").join(String.fromCharCode(31)))})' 2>/dev/null <<<"$INPUT")" || out=""
    fi
    IFS="$AUDIT_SEP" read -r AUDIT_SESSION AUDIT_PERM AUDIT_AGENT AUDIT_TOOL <<<"$out" || true
}

# Usage: audit_log <deny|ask> <rule> <reason>
audit_log() {
    local ts input truncated=false size line k
    audit_path
    [ -n "$AUDIT_FILE" ] || return 0
    audit_meta
    # The launcher's and the installer's own canary calls are no session's.
    [ "$AUDIT_SESSION" = claude-guard-selftest ] && return 0
    printf -v ts '%(%Y-%m-%dT%H:%M:%S%z)T' -1
    input="$(audit_redact "${AUDIT_INPUT:0:65536}")"
    if [ "${#input}" -gt "$AUDIT_INPUT_MAX" ]; then
        input="${input:0:AUDIT_INPUT_MAX}"
        truncated=true
    fi
    line="{\"ts\":\"$ts\",\"hook\":\"$GUARD_HOOK\",\"v\":$GUARD_VERSION,\"mode\":\"${POLICY_MODE:-}\",\"verdict\":\"$1\""
    for k in "rule:$2" "reason:$3" "tool:$AUDIT_TOOL" "session:$AUDIT_SESSION" "perm:$AUDIT_PERM" "agent:$AUDIT_AGENT" \
        "project:${CLAUDE_PROJECT_DIR:-}" "input:$input"; do
        json_esc "${k#*:}"
        line="$line,\"${k%%:*}\":\"$JSON_OUT\""
    done
    line="$line,\"truncated\":$truncated}"
    size="$(stat -c %s -- "$AUDIT_FILE" 2>/dev/null || echo 0)"
    case "$size" in '' | *[!0-9]*) size=0 ;; esac
    [ "$size" -lt "$AUDIT_MAX_BYTES" ] || mv -f -- "$AUDIT_FILE" "$AUDIT_FILE.1" 2>/dev/null || true
    (umask 077 && printf '%s\n' "$line" >>"$AUDIT_FILE") 2>/dev/null || true
    return 0
}

# The user decides: Claude Code shows the permission dialog whatever allow
# rule or permission mode would have let the call through.
# Usage: ask <rule> <reason>: an empty rule is not logged (the blanket question
# of the strict policy would only be noise in the log).
ask() {
    [ -z "$1" ] || audit_log ask "$1" "$2"
    json_esc "$2"
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"claude-guard: %s"}}\n' "${JSON_OUT//\\n/ }"
}
