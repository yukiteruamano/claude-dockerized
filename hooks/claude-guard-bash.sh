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
# CLAUDE_GUARD_VERSION=19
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
# Then drop the expansions that are empty in the agent's shell, so they cannot
# split a name (Pi's stripEmptyExpansions): `$()`, empty backticks, `$@`/`$*`
# and `$1`…`$9`/`${N}` (Claude Code runs the command with no positional
# parameters; `${1:-x}` is x, `${1:+x}` nothing) and the `$` of a `$""`
# locale string. `.e$()nv` and `.e$1nv` run as `.env`. Never after a
# backslash: `\$1;` is the text `$1` and an operator, not an escaped `;`.
# shellcheck disable=SC2016 # the $'…' shapes are intentional sed literals, not expansions
NORM="$(printf '%s' "$CMD" | sed -e 's/\${IFS[^}]*}/ /gI' -e 's/\$IFS\(\$[0-9@*]\)\{0,1\}/ /gI' -e "s/\\$'\\\\t'/ /g" -e "s/\\$'\\\\n'/ /g" |
    sed -E -e ':a' \
        -e 's/(^|[^\\])\$\([[:space:]]*\)/\1/g' \
        -e 's/(^|[^\\])`[[:space:]]*`/\1/g' \
        -e 's/(^|[^\\])\$\{([@*]|[1-9][0-9]*):?-([^{}$`]*)\}/\1\3/g' \
        -e 's/(^|[^\\])\$\{([@*]|[1-9][0-9]*):?\+[^{}]*\}/\1/g' \
        -e 's/(^|[^\\])\$(\{([@*]|[1-9][0-9]*)\}|[@*1-9])/\1/g' \
        -e 's/(^|[^\\])\$""/\1""/g' \
        -e 'ta')"

deny() {
    printf 'Blocked by claude-guard security policy: %s\n' "$CMD" >&2
    exit 2
}

deny_policy() {
    printf 'Blocked by workspace policy (policy/%s): %s\n' "$1" "$2" >&2
    exit 2
}

# --- Shell analysis (quote-aware; T-08, T-26, T-41) ---
# The command line as the shell splits it: simple commands ("segments") and
# their words, with quotes and escapes resolved, heredoc bodies of non-shell
# commands left out, and the command lines a command runs itself followed
# (`sh -c '...'`, eval, `env -S`, watch, ssh, `find -exec`, $(...) and
# backticks, also inside double quotes, heredocs fed to a shell). Many
# backstops below judge the program a segment runs and the files it names
# there instead of words anywhere in the text: `grep -rn shutdown src/`,
# `cat src/credentials.ts` and a commit message only name a word. Where text
# is parsed again as code (python -c, node -e, awk, a variable as the command)
# the plain text is judged too (SH_CODE).
#
# One linear pass: grep -oz splits the tokens (quoted strings may span lines;
# the last alternative takes any other single character, so the tokens cover
# the input exactly and their lengths are byte offsets); bash only loops over
# the tokens, never over characters.
# A `$'...'` (ANSI-C) string is one token, read with its escapes (`\'` does
# not end it), also inside a word (`id_rs$'\U61'`): a plain run never takes a
# `$` that a quote follows.
SH_TOKEN_RE="'[^']*'|\"([^\"\\\\]|\\\\.)*\"|\\\\.|[;&|()\`{}<>]|[[:space:]]+|([^'\"\\\\;&|()\`{}<>[:space:]\$]|\\\$[^'\"\\\\;&|()\`{}<>[:space:]\$])+|."
SH_TOKEN_RE='\$'\''([^'\''\\]|\\.)*'\''|'"$SH_TOKEN_RE"
SH_ANSI_C_RE='^\$'\''([^'\''\\]|\\.)*'\''$'
SH_SHELL_RE='^(r?bash|sh|zsh|dash|ksh|ksh93|mksh|ash|csh|tcsh|fish|nu|pwsh|xonsh|busybox)$'
SH_CODE_RE='^(python[0-9.]*|perl|ruby|irb|node|nodejs|deno|bunx?|php|lua|luajit|[gmn]?awk|Rscript|R|sqlite3|psql|mysql|osascript)$'
# Comments and here-documents make sh_scan read part of the text again; a
# command needing more than this many re-reads is refused (T-11).
SH_RESTART_MAX=1024
SH_RESTARTS=0
US=$'\x1f'
SEGS=()       # one simple command per entry: each word followed by $US
SEG_PIPED=()  # 1: its output feeds the next command (`a | b`, not `a || b`)
SEG_NESTED=() # 1: inside $(...), (...), {...}, backticks or a command line another command runs
LITERAL=""    # the command line with quoted phrases masked and non-shell heredoc bodies dropped
LIT_PARTS=()  # its pieces, joined once (string appends in a loop are quadratic)
SH_CODE=false # text is parsed again as code somewhere (interpreter code, a variable as the command)
W=()
CI=-1

# Usage: sh_load <segment index>: its words into W (no subshell). One `read`
# splits the entry: string surgery in a loop would be quadratic on long ones.
sh_load() {
    W=()
    IFS="$US" read -r -d '' -a W <<<"${SEGS[$1]}" || true
    [ "${#W[@]}" -gt 0 ] && [ "${W[-1]}" = $'\n' ] && unset 'W[-1]'
    return 0
}

# Index of the command word of W (past assignments, redirections, shell
# keywords, and wrappers with their options) into CI; -1 when there is none.
cmd_index() {
    local n=${#W[@]} i=0 base kind opt
    CI=-1
    while [ "$i" -lt "$n" ]; do
        case "${W[i]}" in
        ">" | ">>" | "<" | "<<<")
            i=$((i + 2))
            continue
            ;;
        esac
        if [[ "${W[i]}" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
            i=$((i + 1))
            continue
        fi
        base="${W[i]##*/}"
        case "$base" in
        if | then | else | elif | do | while | until | '!' | coproc)
            i=$((i + 1))
            continue
            ;;
        command | env | exec | nohup | time | builtin | setsid | chronic | xargs | parallel | nice | ionice | stdbuf | timeout | watch | unbuffer)
            kind="$base"
            i=$((i + 1))
            while [ "$i" -lt "$n" ] && [[ "${W[i]}" == -?* ]]; do
                opt="${W[i]}"
                # `command -v name` asks whether a program exists; `env -S` is
                # followed as a command line of its own (sh_follow).
                if { [ "$kind" = command ] && [[ "$opt" == -[vV] ]]; } || { [ "$kind" = env ] && [[ "$opt" == -S* || "$opt" == --split-string* ]]; }; then
                    CI=$((i - 1))
                    [ "$kind" = env ] && CI=-1
                    return 0
                fi
                i=$((i + 1))
                [[ "$opt" == *=* ]] && continue
                case "$kind:$opt" in
                env:-u | env:-C | env:--unset | env:--chdir | exec:-a | timeout:-s | timeout:-k | \
                    timeout:--signal | timeout:--kill-after | nice:-n | nice:--adjustment | ionice:-c | \
                    ionice:-n | ionice:-p | xargs:-I | xargs:-n | xargs:-P | xargs:-L | xargs:-d | xargs:-a | \
                    xargs:-E | xargs:-s | xargs:--max-args | xargs:--max-procs | xargs:--delimiter | \
                    xargs:--arg-file | parallel:-j | parallel:--jobs | stdbuf:-i | stdbuf:-o | stdbuf:-e | \
                    watch:-n | watch:--interval | time:-f | time:-o | time:--format | time:--output)
                    i=$((i + 1))
                    ;;
                esac
            done
            [ "$kind" = timeout ] && [ "$i" -lt "$n" ] && i=$((i + 1)) # the duration
            continue
            ;;
        esac
        CI="$i"
        return 0
    done
    return 0
}

# Usage: sh_record <piped> <nested> <words...>
sh_record() {
    local piped="$1" nested="$2" IFS="$US"
    shift 2
    SEGS+=("$*$US")
    SEG_PIPED+=("$piped")
    SEG_NESTED+=("$nested")
}

# Command lines a recorded segment runs itself, scanned as nested segments.
# Usage: sh_follow <depth> <words...>
sh_follow() {
    local depth="$1"
    shift
    W=("$@")
    cmd_index
    local ci="$CI" n=$# i base
    local -a w=("$@")
    if [ "$ci" -lt 0 ]; then
        # `env -S 'cmd'`: the rest of the words is a command line.
        for ((i = 0; i < n; i++)); do
            if [[ "${w[i]}" == -S* || "${w[i]}" == --split-string* ]]; then
                sh_scan $((depth + 1)) "${w[*]:i+1}" 1
                return 0
            fi
        done
        return 0
    fi
    # `watch 'cmd'` runs its argument through a shell (cmd_index stepped past it).
    for ((i = 0; i < ci; i++)); do
        if [ "${w[i]##*/}" = watch ]; then
            sh_scan $((depth + 1)) "${w[*]:ci}" 1
            return 0
        fi
    done
    base="${w[ci]##*/}"
    case "${w[ci]}" in '$'*) SH_CODE=true ;; esac
    [[ "$base" =~ $SH_CODE_RE ]] && SH_CODE=true
    # A here-string read by a shell or sourced (`bash <<< 'cmd'`, `. /dev/stdin
    # <<< 'cmd'`) is a command line.
    if [[ "$base" =~ $SH_SHELL_RE ]] || [ "$base" = source ] || [ "${w[ci]}" = . ]; then
        for ((i = ci + 1; i + 1 < n; i++)); do
            [ "${w[i]}" = "<<<" ] && sh_scan $((depth + 1)) "${w[i + 1]}" 1
        done
    fi
    if [[ "$base" =~ $SH_SHELL_RE ]]; then
        for ((i = ci + 1; i < n; i++)); do
            [[ "${w[i]}" == -* ]] || return 0
            if [[ "${w[i]}" =~ ^-[A-Za-z]*c[A-Za-z]*$ ]]; then
                [ $((i + 1)) -lt "$n" ] && sh_scan $((depth + 1)) "${w[i + 1]}" 1
                return 0
            fi
        done
        return 0
    fi
    case "$base" in
    eval | watch) sh_scan $((depth + 1)) "${w[*]:ci+1}" 1 ;;
    trap)
        # `trap 'cmd' EXIT` runs its first argument as a command line later.
        i=$((ci + 1))
        [ "${w[i]:-}" = -- ] && i=$((i + 1))
        case "${w[i]:-}" in "" | -*) ;; *) sh_scan $((depth + 1)) "${w[i]}" 1 ;; esac
        ;;
    ssh)
        # ssh [options] host command...: the command runs on the remote shell.
        for ((i = ci + 1; i < n; i++)); do
            case "${w[i]}" in
            -[bcDEeFIiJLlmOoPpQRSWw]) i=$((i + 1)) ;;
            -*) ;;
            *) break ;;
            esac
        done
        [ $((i + 1)) -lt "$n" ] && sh_scan $((depth + 1)) "${w[*]:i+1}" 1
        ;;
    find)
        # The inner loop advances the outer index on purpose: each -exec run
        # ends at its `;` or `+`, and the search goes on after it.
        # shellcheck disable=SC2165,SC2167
        for ((i = ci + 1; i < n; i++)); do
            case "${w[i]}" in
            -exec | -execdir | -ok | -okdir)
                local -a run=()
                for ((i = i + 1; i < n; i++)); do
                    [ "${w[i]}" = ";" ] || [ "${w[i]}" = "+" ] && break
                    run+=("${w[i]}")
                done
                if [ "${#run[@]}" -gt 0 ]; then
                    sh_record 0 1 "${run[@]}"
                    sh_follow "$depth" "${run[@]}"
                fi
                ;;
            esac
        done
        ;;
    esac
    return 0
}

# The command substitutions inside a double-quoted string (they run: `echo
# "$(git push -f)"`), scanned as nested segments; the rest of the string is
# text. Usage: sh_quoted_subst <depth> <string>
sh_quoted_subst() {
    local depth="$1" rest="$2" i n c lvl a b
    while :; do
        case "$rest" in
        *'$('* | *'`'*) ;;
        *) return 0 ;;
        esac
        a="${rest%%'$('*}"
        b="${rest%%'`'*}"
        if [ "${#a}" -le "${#b}" ]; then
            # $( ... ) up to its matching parenthesis (bounded scan).
            rest="${rest:${#a}+2}"
            lvl=1
            n=${#rest}
            [ "$n" -le 1024 ] || n=1024
            for ((i = 0; i < n; i++)); do
                c="${rest:i:1}"
                [ "$c" = "(" ] && lvl=$((lvl + 1))
                if [ "$c" = ")" ]; then
                    lvl=$((lvl - 1))
                    [ "$lvl" -eq 0 ] && break
                fi
            done
            sh_scan $((depth + 1)) "${rest:0:i}" 1
            rest="${rest:i+1}"
        else
            rest="${rest:${#b}+1}"
            sh_scan $((depth + 1)) "${rest%%'`'*}" 1
            case "$rest" in *'`'*) rest="${rest#*'`'}" ;; *) rest="" ;; esac
        fi
    done
}

# Usage: sh_heredoc_split <text> <delimiter> <strip-tabs>: HD_BODY = the text
# up to the delimiter line, HD_REST = the text after it; fails when there is
# none (the body runs to the end, HD_REST is empty).
sh_heredoc_split() {
    local re ln
    HD_BODY="$1" HD_REST=""
    re="$(printf '%s' "$2" | sed 's/[][\.*^$+?(){}|/]/\\&/g')"
    [ "$3" = true ] && re=$'\t*'"$re"
    ln="$(printf '%s\n' "$1" | grep -naxE -m1 -- "$re")" || return 1
    ln="${ln%%:*}"
    HD_BODY="$(printf '%s\n' "$1" | sed -n "1,$((ln - 1))p")"
    HD_REST="$(printf '%s\n' "$1" | sed -n "$((ln + 1)),\$p")"
}

# Word and segment assembly for sh_scan (dynamic scope: they work on its
# locals).
_sh_flush_word() {
    if [ "$have" = true ]; then
        if [ "$skip_word" = true ]; then
            skip_word=false
        elif [ "$heredoc_next" = true ]; then
            # The delimiter as bash reads it: the whole word, quotes removed
            # (`'EOF'X` is EOFX). Quoted in any part, the body is text; else
            # its $(...) and backticks run.
            heredoc_next=false
            pending+=("$word")
            pending_q+=("$word_quoted")
        else
            _sh_push "$word"
            case "${word##*/}" in bash | rbash | sh | zsh | dash | ksh | ksh93 | mksh | ash | csh | tcsh | fish | nu | pwsh | xonsh | busybox | eval | source | .) line_shell=true ;; esac
        fi
    fi
    word=""
    have=false
    in_param=false
    word_quoted=false
}
# The current command's words: `words` outside substitutions, `cur` inside
# one (the outer command's words stay untouched in `words`, so opening and
# closing a substitution costs nothing in a long command; a substitution
# inside another saves the enclosing one's words on `cur_stack`).
_sh_push() { if [ "${#mk[@]}" -eq 0 ]; then words+=("$1"); else cur+=("$1"); fi; }
_sh_set_last() { if [ "${#mk[@]}" -eq 0 ]; then words[-1]="$1"; else cur[-1]="$1"; fi; }
_sh_pop_last() {
    if [ "${#mk[@]}" -eq 0 ]; then
        [ "${#words[@]}" -gt 0 ] && unset 'words[-1]'
    else
        [ "${#cur[@]}" -gt 0 ] && unset 'cur[-1]'
    fi
    return 0
}
# Usage: _sh_flush_segment [piped]
_sh_flush_segment() {
    _sh_flush_word
    local w follow=false nest=0
    local -a seg
    if [ "${#mk[@]}" -eq 0 ]; then
        seg=("${words[@]}")
        words=()
    else
        seg=("${cur[@]}")
        cur=()
    fi
    if [ "${#seg[@]}" -gt 0 ]; then
        [ "$nested_in" = 1 ] || [ "${#mk[@]}" -gt 0 ] || [ "$group" -gt 0 ] && nest=1
        sh_record "${1:-0}" "$nest" "${seg[@]}"
        # Only a command that can run another command line is followed.
        for w in "${seg[@]}"; do
            case "${w##*/}" in
            bash | rbash | sh | zsh | dash | ksh | ksh93 | mksh | ash | csh | tcsh | fish | nu | pwsh | xonsh | busybox | \
                eval | watch | trap | source | . | ssh | find | env | -S* | --split-string* | \
                python* | perl | ruby | irb | node | nodejs | deno | bun | bunx | php | lua | luajit | awk | gawk | mawk | nawk | \
                Rscript | R | sqlite3 | psql | mysql | osascript | '$'*)
                follow=true
                break
                ;;
            esac
        done
        [ "$follow" = true ] && sh_follow "$depth" "${seg[@]}"
    fi
    return 0
}

# The start of a $(...), `...` or <(...): its own command; the outer one
# resumes after it.
_sh_open_subst() {
    local IFS="$US"
    [ "${#mk[@]}" -gt 0 ] && cur_stack+=("${cur[*]}$US")
    cur=()
    mk+=("$1")
    stk_word+=("$word")
    word=""
    have=false
}
# The end of one: its words are a command of their own, the outer command
# resumes with a placeholder word (`$PWD` for `$(pwd)` and the repository
# root, so paths built on them can still be judged).
_sh_close_subst() {
    local inner ph='$()'
    _sh_flush_word
    inner="${cur[*]}"
    [ "$inner" = pwd ] || [ "$inner" = "git rev-parse --show-toplevel" ] && ph='$PWD'
    _sh_flush_segment
    unset 'mk[-1]'
    if [ "${#mk[@]}" -gt 0 ]; then
        cur=()
        IFS="$US" read -r -d '' -a cur <<<"${cur_stack[-1]}" || true
        [ "${#cur[@]}" -gt 0 ] && [ "${cur[-1]}" = $'\n' ] && unset 'cur[-1]'
        unset 'cur_stack[-1]'
    fi
    word="${stk_word[-1]}$ph"
    unset 'stk_word[-1]'
    have=true
}

# Usage: sh_scan <depth> <command line> [nested]: appends its segments.
sh_scan() {
    local depth="$1" s="$2" nested_in="${3:-0}"
    if [ "$depth" -gt 4 ]; then
        SH_CODE=true # deeper than followed: judge the plain text too
        return 0
    fi
    local LC_ALL=C
    local tok prev word have in_param skip_word heredoc_next line_shell lt_run consumed restart pre off d k amp group
    local word_quoted in_comment keep_state=false ansi hd_body
    local -a words pending pending_q mk stk_word cur cur_stack
    while [ -n "$s" ]; do
        if [ "$keep_state" = true ]; then
            # Read again from a newline the tokens ran past (a comment's quote):
            # the command, its words and pending here-documents carry on.
            keep_state=false consumed=0 restart=""
        else
            prev="" word="" have=false in_param=false skip_word=false heredoc_next=false line_shell=false
            lt_run=0 consumed=0 restart="" amp=false group=0 word_quoted=false in_comment=false
            words=() pending=() pending_q=() mk=() stk_word=() cur=() cur_stack=()
        fi
        while IFS= read -r -d '' tok; do
            consumed=$((consumed + ${#tok}))
            if [ "$in_comment" = true ]; then
                # A comment runs nothing and ends at its newline; a backtick
                # still closes the substitution it is in (bash cuts `...` first).
                case "$tok" in
                *$'\n'*)
                    in_comment=false
                    if [[ "$tok" != [[:space:]]* ]]; then
                        # A quote or escape in the comment paired past its end
                        # (`true # it's`): the lines after it are read again.
                        SH_RESTARTS=$((SH_RESTARTS + 1))
                        [ "$SH_RESTARTS" -le "$SH_RESTART_MAX" ] ||
                            deny_reason "too many comments or here-documents to evaluate"
                        pre="${tok%%$'\n'*}"
                        restart="${s:consumed-${#tok}+${#pre}}"
                        keep_state=true
                        break
                    fi
                    ;;
                '`') [ "${#mk[@]}" -gt 0 ] && [ "${mk[-1]}" = '`' ] && in_comment=false || continue ;;
                *) continue ;;
                esac
            fi
            # `&` ends a command unless it starts `&>` (stdout and stderr).
            if [ "$amp" = true ]; then
                amp=false
                [ "$tok" = ">" ] || _sh_flush_segment
            fi
            # An unquoted `#` at the start of a word starts a comment; it is
            # left out of the words and of the literal form.
            if [ "$have" = false ] && [ "$lt_run" -eq 0 ] && [[ "$tok" == "#"* ]]; then
                in_comment=true
                continue
            fi
            if [ "$depth" -eq 0 ]; then
                case "$tok" in
                "'"*"'" | '"'*'"' | "\$'"*"'") LIT_PARTS+=("_") ;;
                *) LIT_PARTS+=("$tok") ;;
                esac
            fi
            if [ "$tok" = "<" ]; then
                lt_run=$((lt_run + 1))
                _sh_flush_word
                prev="$tok"
                continue
            fi
            if [ "$lt_run" -gt 0 ]; then
                # << is a heredoc (its delimiter is the next word); < reads
                # the next word, <<< passes it as input; <( is a substitution.
                case "$lt_run" in
                2) heredoc_next=true ;;
                1) [ "$tok" = "(" ] || _sh_push "<" ;;
                *) _sh_push "<<<" ;;
                esac
                lt_run=0
            fi
            case "$tok" in
            [[:space:]]*)
                if [[ "$tok" == *$'\n'* ]]; then
                    _sh_flush_segment
                    if [ "${#pending[@]}" -gt 0 ] && [ "$line_shell" = false ] && [ "${#mk[@]}" -eq 0 ]; then
                        # Heredoc bodies of non-shell commands are data: go on
                        # after the last delimiter line. An unquoted
                        # delimiter's body still runs its $(...) and
                        # backticks, as a double-quoted string would.
                        SH_RESTARTS=$((SH_RESTARTS + 1))
                        [ "$SH_RESTARTS" -le "$SH_RESTART_MAX" ] ||
                            deny_reason "too many comments or here-documents to evaluate"
                        pre="${tok%%$'\n'*}"
                        off=$((consumed - ${#tok} + ${#pre} + 1))
                        restart="${s:off}"
                        for k in "${!pending[@]}"; do
                            d="${pending[k]}"
                            if [[ "$d" == -* ]]; then
                                sh_heredoc_split "$restart" "${d#-}" true || HD_REST=""
                            else
                                sh_heredoc_split "$restart" "$d" false || HD_REST=""
                            fi
                            # (copied first: the nested scan splits its own)
                            hd_body="$HD_BODY"
                            restart="$HD_REST"
                            if [ "${pending_q[k]}" = false ]; then
                                case "$hd_body" in *'$('* | *'`'*) sh_quoted_subst "$depth" "$hd_body" ;; esac
                            fi
                            [ -n "$restart" ] || break
                        done
                        [ "$depth" -eq 0 ] && LIT_PARTS+=($'\n')
                        [ -n "$restart" ] || restart=" "
                        break
                    fi
                    pending=()
                    pending_q=()
                    line_shell=false
                else
                    _sh_flush_word
                fi
                ;;
            "'"*"'")
                word+="${tok:1:${#tok}-2}"
                have=true
                word_quoted=true
                ;;
            "\$'"*"'")
                # ANSI-C quoting, decoded the way bash does it ($'\x2eenv',
                # $'\U2e', $'\cX'). eval is safe here: SH_ANSI_C_RE holds the
                # token to one $'...' string, with no unescaped quote inside
                # and nothing after it, and such a string expands nothing.
                ansi="${tok:2:${#tok}-3}"
                if [[ "$tok" =~ $SH_ANSI_C_RE ]]; then
                    eval "ansi=$tok" 2>/dev/null || ansi="${tok:2:${#tok}-3}"
                fi
                word+="$ansi"
                have=true
                word_quoted=true
                ;;
            '"'*'"')
                tok="${tok:1:${#tok}-2}"
                case "$tok" in *'$('* | *'`'*) sh_quoted_subst "$depth" "$tok" ;; esac
                tok="${tok//\\\"/\"}"
                word+="${tok//\\\\/\\}"
                have=true
                word_quoted=true
                ;;
            \\?)
                if [ "$tok" != $'\\\n' ]; then
                    word+="${tok:1}"
                    have=true
                    word_quoted=true
                fi
                ;;
            '(' | '`')
                if [ "$tok" = '`' ] && [ "${#mk[@]}" -gt 0 ] && [ "${mk[-1]}" = '`' ]; then
                    # closing backtick
                    _sh_close_subst
                elif [ "$tok" = '`' ] || [[ "$word" == *'$' ]] || [ "$prev" = "<" ] || [ "$prev" = ">" ]; then
                    # $(...), `...`, <(...): its own command; the outer one
                    # resumes after it.
                    [ "$tok" = '`' ] || word="${word%\$}"
                    [ "$prev" = ">" ] && _sh_pop_last
                    _sh_open_subst "$tok"
                else
                    _sh_flush_segment
                    group=$((group + 1))
                fi
                ;;
            ')')
                if [ "${#mk[@]}" -gt 0 ] && [ "${mk[-1]}" != '`' ]; then
                    _sh_close_subst
                else
                    _sh_flush_segment
                    [ "$group" -gt 0 ] && group=$((group - 1))
                fi
                ;;
            '{')
                if [ "$have" = true ]; then
                    word+="{"
                    in_param=true
                else
                    _sh_flush_segment
                    group=$((group + 1))
                fi
                ;;
            '}')
                if [ "$in_param" = true ]; then
                    word+="}"
                    in_param=false
                else
                    _sh_flush_segment
                    [ "$group" -gt 0 ] && group=$((group - 1))
                fi
                ;;
            '>')
                [[ "$word" =~ ^[0-9]+$ ]] && word="" have=false # a descriptor number
                _sh_flush_word
                if [ "$prev" = ">" ]; then
                    _sh_set_last ">>"
                else
                    _sh_push ">"
                fi
                ;;
            '&')
                if [ "$prev" = ">" ] || [ "$prev" = "<" ]; then
                    # >& and <& duplicate a descriptor: no file is named.
                    _sh_pop_last
                    skip_word=true
                else
                    amp=true
                fi
                ;;
            '|')
                if [ "$prev" = ">" ]; then
                    : # >| truncates like >
                elif [ "$prev" = "|" ]; then
                    # `||`: the previous command's output feeds nothing.
                    [ "${#SEG_PIPED[@]}" -gt 0 ] && SEG_PIPED[-1]=0
                else
                    _sh_flush_segment 1
                fi
                ;;
            ';') _sh_flush_segment ;;
            *)
                word+="$tok"
                have=true
                ;;
            esac
            prev="$tok"
        done < <(printf '%s' "$s" | grep -oaEz "$SH_TOKEN_RE")
        if [ -z "$restart" ]; then
            # Unclosed substitutions: their words still count, the outer ones too.
            while [ "${#mk[@]}" -gt 0 ]; do
                _sh_close_subst
            done
            _sh_flush_segment
        fi
        s="${restart# }"
        [ -z "$restart" ] && break
    done
    return 0
}

# Usage: ws_has <word>: true when W holds the word.
ws_has() {
    local w
    for w in "${W[@]}"; do [ "$w" = "$1" ] && return 0; done
    return 1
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

sh_scan 0 "$NORM"
join_literal() {
    local IFS=
    LITERAL="${LIT_PARTS[*]}"
}
join_literal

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
    export CGB_LITERAL="$LITERAL"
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
# Path words as the kernel reads them (Pi's normalizePathWords): `//` is `/`,
# `/./` and a trailing `/.` vanish, `x/..` goes back up, and the home
# spellings the rules do not list become `~`/`$HOME` (`~user`, `${HOME:-x}`,
# `${HOME%/}`). `cp -r ~/.claude/. x`, `cat ~//.claude.json` and
# `> .claude/x/../settings.json` then read like the plain forms; the text
# rules see this form too.
PATH_DELIM="[[:space:]'\"|;&)<>\`]"
PATH_PART="[^/[:space:]'\"|;&<>()\`]"
normalize_path_words() {
    # shellcheck disable=SC2016 # $HOME is a literal replacement
    printf '%s' "$1" | sed -E \
        -e 's/\$\{HOME[^}]*\}/$HOME/g' \
        -e "s#(^|[[:space:]'\"=(])~[a-z_][[:alnum:]_.-]*(/|$PATH_DELIM|\$)#\\1~\\2#g" \
        -e 's#/{2,}#/#g' \
        -e ':a' \
        -e "s#/\\.(/|$PATH_DELIM|\$)#/\\1#g" \
        -e "s#/([^./[:space:]'\"|;&<>()\`]$PATH_PART*|\\.[^./[:space:]'\"|;&<>()\`]$PATH_PART*|\\.\\.$PATH_PART+)/\\.\\.(/|$PATH_DELIM|\$)#/\\2#g" \
        -e 's#/{2,}#/#g' \
        -e 'ta'
}
NT="$(normalize_path_words "$UNQUOTED")"
[ "$NT" = "$UNQUOTED" ] || T="$T
$NT"
match() { printf '%s' "$T" | grep -Eq "$1"; }

# Programs refused where they run (any mode): privilege tools, disk and power
# tools, leaving the toolbox for the host, the host's journal and core dumps
# (a toolbox shares them), transient units. Judged by command position
# (sh_scan): `grep -rn shutdown src/`, `cat src/shutdown.ts`, `which sudo`,
# `--grep=nsenter` and a commit message name a word. Where text is parsed
# again as code (SH_CODE: `python -c "os.system('reboot')"`), the name as a
# word of its own counts anywhere. Strict keeps the vendored word rules too.
PROG_NAMES='sudo|doas|pkexec|run0|su|mkfs(\.[[:alnum:]_]+)?|shutdown|reboot|halt|poweroff|systemd-run|nsenter|flatpak-spawn|host-spawn|distrobox-host-exec|journalctl|coredumpctl|podman-remote'
# The command names are matched in judge_segments (one pass over the
# segments); this is the form for text parsed again as code.
program_named_in_code() {
    printf '%s' "$T" | grep -Eq "(^|[^[:alnum:]_./-])($PROG_NAMES)([^[:alnum:]_.(-]|\$)"
}
# A fork bomb: a function that pipes itself into itself in the background
# (`:(){ :|:& };:`). Nothing bounds it (no process limit, also in the
# sandbox). Read by hand: one regex with a back-reference is cubic.
fork_bomb() {
    local def name body
    while IFS= read -r def; do
        name="${def%%(*}"
        name="${name//[[:space:]]/}"
        body="${def#*\{}"
        body="${body//[[:space:]]/}"
        [[ "$body" == *"$name|$name"* && "$body" == *"&"* ]] && return 0
    done < <(printf '%s' "$NORM" | grep -oE '[:[:alnum:]_]{1,64}[[:space:]]{0,8}\([[:space:]]{0,8}\)[[:space:]]{0,8}\{[^}]{0,256}')
    return 1
}
# Usage: dd_segment: the dd in W writes a device node (a disk, a partition,
# a mapper or loop device); image files and the sinks are ordinary.
dd_segment() {
    local w
    for w in "${W[@]:CI+1}"; do
        case "$w" in
        of=/dev/null | of=/dev/zero | of=/dev/full | of=/dev/stdout | of=/dev/stderr | of=/dev/tty | of=/dev/fd/* | of=/dev/shm/*) ;;
        of=/dev/*) return 0 ;;
        esac
    done
    return 1
}

fork_bomb && deny
# rm of / and /* globs and /.. traversals (`/` as the last operand of one rm:
# `rm -rf build && du -sh /` has none). Deleting the home, the project or
# what lies outside it is a destructive action (asked about, below).
match 'rm[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*-[a-zA-Z]*[rf][a-zA-Z]*[[:space:]]+/+([[:space:];|&)]|$)' && deny
match 'rm[[:space:]]+[^|;&[:cntrl:]]*[[:space:]]/+[[:space:]]*([;|&)]|$)' && deny
match 'rm[[:space:]]+[^|;&]*[[:space:]]/\*([[:space:];|&]|$)' && deny
match 'rm[[:space:]]+[^|;&]*/\.\.(/|$)' && deny
match 'chmod[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*0?777[[:space:]]+/+([[:space:];|&)]|$)' && deny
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
# Host and toolbox installs (T-38): leaving the toolbox for the host session
# (flatpak-spawn & co. are program rules above), persistence through the
# user's service manager or cron, and the desktop secret stores.
# The same escapes over D-Bus: the host session bus (pinned to a dead socket
# by the managed policy unless --allow-dbus) carries Flatpak's HostCommand,
# the host's systemd and the secret services; re-pointing a client at the real
# socket, or the rootless podman API socket, reaches the host again.
match 'org\.freedesktop\.(Flatpak|portal\.Flatpak|systemd1|secrets)([^[:alnum:]_-]|$)|(^|[^[:alnum:]_])HostCommand|org\.kde\.kwalletd|org\.gnome\.keyring' && deny
match '(^|[^[:alnum:]_])DBUS_SESSION_BUS_ADDRESS[[:space:]]*=|(^|[^[:alnum:]_])(CONTAINER_HOST|DOCKER_HOST)[[:space:]]*=' && deny
match '/run/(host/run/)?user/[0-9]+/(bus|podman/podman\.sock|systemd/private)([^[:alnum:]_.-]|$)|XDG_RUNTIME_DIR\}?/(bus|podman|systemd)([^[:alnum:]_.-]|$)' && deny
match '(^|[^[:alnum:]_])(docker|podman)[[:space:]]+([^|;&]*[[:space:]])?(-H|--(remote|url|connection|host))([=[:space:]]|$)' && deny
match '(^|[;&|(`{!]|\$\()[[:space:]]*(pkexec|doas|run0|su)([[:space:]]|$)' && deny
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
# secret path references (any program): naming the path is the danger
match '(^|[/[:space:]"'"'"'=:(])auth\.json([[:space:]"'"'"'/):;,]|$)' && deny
# Claude Code's own login (also ~/.claude.json, below with a reader)
match '(^|[/[:space:]"'"'"'=:(])\.credentials\.json([[:space:]"'"'"'/):;,]|$)' && deny
# other credential stores (T-10): netrc, git/pypi creds, docker/gh/kube/gcloud
match '(^|[/[:space:]"'"'"'=:(])\.(netrc|git-credentials|pypirc|pgpass)([[:space:]"'"'"'/):;,]|$)' && deny
match '\.docker/config\.json|(^|[/[:space:]"'"'"'=:(])gh/hosts\.yml|\.kube/config([^[:alnum:]_.-]|$)|\.aws/(credentials|config)([^[:alnum:]_.-]|$)|\.config/gcloud([/[:space:]"'"'"'):;,]|$)' && deny
# The home's .npmrc (registry tokens), reached through ~, $HOME, an absolute
# path or a parent directory, and any .npmrc once the command leaves the
# project (`cd ~ && cat .npmrc`). A relative one is the project's own
# configuration (pnpm/npm settings) and stays readable.
NPMRC_PATH='[[:alnum:]_./+%-]'
match '(^|[[:space:]"'"'"'=:(@<>])((~|\$HOME|\$\{HOME\}|/)('"$NPMRC_PATH"'*/)?|('"$NPMRC_PATH"'*/)?\.\./('"$NPMRC_PATH"'*/)?)\.npmrc([[:space:]"'"'"'/):;,|&<>]|$)' && deny
if match '(^|[/[:space:]"'"'"'=:(@<>])\.npmrc([[:space:]"'"'"'/):;,|&<>]|$)' &&
    match '(^|[;&|(`{])[[:space:]]*(cd|pushd)([[:space:]]+["'"'"']?(~|\$|/|\.\.|-)|[[:space:]]*([;&|)]|$))'; then
    deny
fi
match '(^|[/[:space:]"'"'"'=:(])\.mcp-auth([/[:space:]"'"'"'=:,;]|$)' && deny
match '(^|[/[:space:]"'"'"'=:(])\.gitconfig([[:space:]"'"'"'/):;,]|$)' && deny
match '(^|[/[:space:]"'"'"'=:(])id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)([[:space:]"'"'"'/):;,:\-]|$)' && deny
# leak verb + secret token (.pem/.key/key-like/bare *key)
LEAK='cat|tac|less|more|head|tail|grep|egrep|fgrep|rg|sed|awk|cut|strings|xxd|od|hexdump|base64|base32|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|curl|wget|nc|ncat|socat|telnet|python[0-9.]*|node|deno|bun|perl|ruby|php|sort|nl|rev|tr|split|comm|join|paste|pr|fmt|expand|unexpand|fold|csplit|diff|cmp|xargs|dd|bat|batcat|zcat|zless|zmore|uniq|iconv|column|jq|yq|gojq|prettier|biome'
# The verbs as whole words: "comm" inside "commit", "od" inside "node_modules"
# or "tr" inside "strace" are not the verb.
LEAKW="(^|[^[:alnum:]_.-])($LEAK)([[:space:]]|\$)"
# Public-key tokens (*.pub, public-keys.d/…, authorized_keys) are stripped per
# token instead of exempting the whole command (T-08): `cp server.key x.pub`
# still denies on server.key.
P="$(printf '%s' "$T" | sed -E 's#[^[:space:]"'"'"'|;&<>]*(\.pub|public-keys\.d[^[:space:]"'"'"'|;&<>]*|authorized_keys)([[:space:]"'"'"'|;&<>]|$)#\2#g')"
pmatch() { printf '%s' "$P" | grep -Eq "$1"; }
pmatchi() { printf '%s' "$P" | grep -Eiq "$1"; }
pmatchi "${LEAKW}[^|;&]*\.(p12|pfx|jks)([^[:alnum:]_.]|$)" && deny
pmatch "${LEAKW}[^|;&]*(\.(bash|zsh)_history|\.claude\.json)([^[:alnum:]_.]|$)" && deny
# Key files (*.pem, *.key), key-like names (deploy_key, id_rsa, apikey) and
# `credentials` printed or copied: judged word by word (secret_name_leak,
# below), so `grep -rn primary_key db/`, `sort --key=2`, `cat src/api_key.ts`
# and `ls src/credentials` only share a word with one.
# Whole credential directories (T-10, T-38): a glob, a recursive copy or a
# grep -r over ~/.ssh (its public files aside), ~/.gnupg or flatpak app data
# (browser profiles, app keyrings) reads every key in them; so does copying
# a Claude Code config dir (.credentials.json) wholesale.
PS="$(printf '%s' "$P" | sed -E 's#[^[:space:]"'"'"'|;&<>]*\.ssh/(known_hosts2?|config|allowed_signers)([[:space:]"'"'"'|;&<>]|$)#\2#g')"
printf '%s' "$PS" | grep -Eq "${LEAKW}[^|;&]*(\.ssh|\.gnupg|\.var/app)([/[:space:]\"'|;&*]|\$)" && deny
pmatch '(^|[^[:alnum:]_.-])(cp|tar|rsync|zip|scp)([[:space:]][^|;&]*)?[[:space:]][^[:space:]"'"'"'|;&]*/\.claude/?([[:space:]"'"'"'|;&]|$)' && deny
pmatch '(^|[;&|][[:space:]]*)(source|\.)[[:space:]]+[^[:space:]"'"'"'|;&<>]*\.(pem|key)([^[:alnum:]_.]|$)' && deny
pmatch '<[[:space:]]*[^[:space:]"'"'"'|;&]*\.(pem|key)([^[:alnum:]_.]|$)' && deny
# Shell globs that spell a secret name (T-26): `.en?`, `id_e*`, `.cred*`,
# `server.p?m`. Each globbed word is matched, as a shell pattern, against the
# secret names and extensions; a word needs two literal characters, so `*`
# and `*.*` stay allowed. Extglob is on inside [[ ]], so long words and words
# with parentheses (split off below) are skipped to keep matching cheap.
# A glob counts only when it is aimed at the name: it keeps literal text from
# the name's distinctive part (two characters in a row, GLOB_SECRET_CORES), or
# it has no `*` (a fixed-length `.??v` can only hit a handful of names).
# `*.json` can match auth.json but is not aimed at it.
GLOB_SECRET_NAMES=(.env id_rsa id_dsa id_ecdsa id_ed25519 id_ecdsa_sk id_ed25519_sk
    .credentials.json credentials auth.json .netrc .git-credentials .npmrc .pgpass .pypirc .ssh)
GLOB_SECRET_CORES=(.env id_rsa id_dsa id_ecdsa id_ed25519 id_ecdsa id_ed25519
    .credentials credentials auth .netrc .git-credentials .npmrc .pgpass .pypirc .ssh)
GLOB_SECRET_EXTS=(pem key p12 pfx jks)
# Usage: glob_aimed <glob> <core>: true when the glob has no `*` or one of its
# literal runs shares two consecutive characters with the core.
glob_aimed() {
    local run i lc core="${2,,}"
    case "$1" in *'*'*) ;; *) return 0 ;; esac
    lc="${1,,}"
    lc="$(printf '%s' "$lc" | sed -E 's/\[[^]]*\]?/\x01/g')"
    # (the last run has no newline after it)
    while IFS= read -r run || [ -n "$run" ]; do
        for ((i = 0; i + 2 <= ${#run}; i++)); do
            [[ "$core" == *"${run:i:2}"* ]] && return 0
        done
    done < <(printf '%s' "$lc" | tr '*?\001' '\n\n\n')
    return 1
}
glob_spells_secret() {
    local word base ext literal name k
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
        for k in "${!GLOB_SECRET_NAMES[@]}"; do
            name="${GLOB_SECRET_NAMES[k]}"
            # Like the shell, a leading wildcard never matches a leading dot.
            [[ "$name" == .* && "$base" != .* ]] && continue
            # shellcheck disable=SC2053 # the word is matched as a glob on purpose
            [[ "$name" == $base ]] && glob_aimed "$base" "${GLOB_SECRET_CORES[k]}" && return 0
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
# git hooks/config, Claude's settings.local.json, ~/.local/bin, skills. The
# Edit deny rules do not cover Bash, so redirects and write verbs are matched here.
# User and project settings.json are only protected in strict: balanced and none
# keep them writable (the file hook and the rendered managed policy agree).
WRITEV='(>>?|(^|[^[:alnum:]_.-])(tee|cp|mv|ln|install|truncate|touch|chmod|chown|rm|dd|rsync|sed[[:space:]]+-[a-zA-Z]*i[^|;&]*)[[:space:]])'
SETTINGS_STRICT=''
if [ "$POLICY_MODE" = strict ]; then SETTINGS_STRICT='|\.claude/settings\.json'; fi
PROTECTED='(\.git/hooks([/[:space:]'"'"';|&]|$)|\.git/config([^[:alnum:]_.-]|$)|\.claude/settings\.local\.json'"$SETTINGS_STRICT"'|\.local/bin([/[:space:]'"'"']|$)|\.claude/skills([/[:space:]'"'"']|$)'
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
# Git runs files from the project's git dir on the host (hooks, config,
# commondir, modules/*/config, config.worktree, gitfiles), so no shell write
# may name a `.git` path component or .gitmodules (T-01): a redirect, a
# command that writes, links or edits what it names, interpreter code, `cd`
# into it, `git -C .git`. Git's own porcelain names no .git path. Two
# exceptions: removing a stale lock file (`rm -f .git/index.lock`, how git
# itself says to recover; locks never run) and `--exclude=.git`.
GT="$(printf '%s' "$T" | sed -E \
    -e 's#(^|[;&|[:space:]])rm([[:space:]]+-f)?([[:space:]]+["'"'"']?([[:alnum:]_./-]*/)?\.git/([[:alnum:]_.-]+/)*[[:alnum:]_.-]+\.lock["'"'"']?)+[[:space:]]*([;&|]|$)#\1\6#g' \
    -e 's#--exclude(-dir)?[= ]["'"'"']?\.git(["'"'"'/[:space:]]|$)#\2#g')"
gmatch() { printf '%s' "$GT" | grep -Eiq "$1"; }
GIT_WRITE_VERBS='(cp|mv|tee|ln|link|install|chmod|chown|sed|perl|truncate|dd|touch|rm|mkdir|rmdir|patch|unzip|rsync|sponge|vi|vim|nvim|ex|ed|tar)'
gmatch '>{1,2}\|?[[:space:]]*["'"'"']?([^[:space:]"'"'"'|;&<>]*/)?\.git(/|["'"'"'[:space:];|&)]|$)' && deny
gmatch "(^|[^[:alnum:]_.-])${GIT_WRITE_VERBS}([[:space:]][^|;&]*)?[[:space:]\"'=/]\\.git(/|[\"'[:space:]]|\$)" && deny
# Interpreter code writing into it (reading .git/config is fine).
if gmatch '(^|[^[:alnum:]_.-])(python[0-9.]*|node|deno|bun|ruby|php)([[:space:]][^|;&]*)?[[:space:]"'"'"'=(/]\.git/'; then
    gmatch '(write_text|write_bytes|writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|copyFileSync|copyfile|copy2|renameSync|symlinkSync|linkSync|unlinkSync|rmSync|os\.(rename|replace|symlink|link|remove|unlink)|shutil\.(copy|move|rmtree)|File\.(write|open)|IO\.write)[[:space:]]*\(' && deny
    gmatch 'open[[:space:]]*\([^)]*,[[:space:]]*(mode[[:space:]]*=[[:space:]]*)?["'"'"'][rbt]*[wax+]' && deny
fi
gmatch '(^|[^[:alnum:]_.-])(cd|pushd)[[:space:]]+["'"'"']?([^[:space:]"'"'"'|;&]*/)?\.git([/[:space:]"'"'"';&|)]|$)' && deny
gmatch '(^|[^[:alnum:]_.-])git([[:space:]][^|;&]*)?[[:space:]]-C[[:space:]]*["'"'"']?([^[:space:]"'"'"'|;&]*/)?\.git([/[:space:]"'"'"';&|)]|$)' && deny
gmatch '>{1,2}[[:space:]]*["'"'"']?[^[:space:]"'"'"'|;&]*\.gitmodules' && deny
gmatch "(^|[^[:alnum:]_.-])${GIT_WRITE_VERBS}([[:space:]][^|;&]*)?\\.gitmodules" && deny
# git config writes (T-01): most keys can make the host's git run a program
# (include.path, diff.external, filter.*, core.*, alias.*, gpg.*,
# credential.*, safe.directory widens what git trusts). A session may set
# only identity and cosmetic or line-ending preferences; reads are fine.
GIT_CONFIG_SAFE='^(user\.(name|email)|init\.defaultbranch|pull\.(rebase|ff)|push\.(default|autosetupremote)|core\.(autocrlf|eol)|color\.[[:alnum:]_.-]+)$'
# Usage: git_sub: GSUB/GSUB_AT for W (command index CI), past git's options.
git_sub() {
    local i="$CI"
    GSUB="" GSUB_AT=-1
    [ "$i" -ge 0 ] && [ "${W[i]##*/}" = git ] || return 0
    for ((i = i + 1; i < ${#W[@]}; i++)); do
        case "${W[i]}" in
        -C | -c | --git-dir | --work-tree | --namespace | --config-env | --super-prefix) i=$((i + 1)) ;;
        -*) ;;
        *) break ;;
        esac
    done
    GSUB="${W[i]:-}"
    GSUB_AT="$i"
}
# Usage: git_config_segment: the git in W (git_sub done) writes a config key
# outside the safe ones, a structural change or an explicit file.
git_config_segment() {
    local k w kind explicit file key
    local -a pos
    [ "$GSUB" = config ] || return 1
    {
        kind=read explicit=false file=false pos=()
        for ((k = GSUB_AT + 1; k < ${#W[@]}; k++)); do
            w="${W[k]}"
            case "${w%%=*}" in
            -e | --edit | --rename-section | --remove-section) kind=structural ;;
            --add | --replace-all | --unset | --unset-all) [ "$kind" = structural ] || kind="write" ;;
            -f | --file | --blob)
                file=true
                [[ "$w" == *=* ]] || k=$((k + 1))
                ;;
            --type | --default | --comment | --value | -t) [[ "$w" == *=* ]] || k=$((k + 1)) ;;
            --get | --get-all | --get-regexp | --get-urlmatch | --get-color | --get-colorbool | -l | --list) explicit=true ;;
            ">" | ">>" | "<" | "<<<") k=$((k + 1)) ;;
            -*) ;;
            *) pos+=("$w") ;;
            esac
        done
        case "${pos[0]:-}" in
        get | list)
            explicit=true
            pos=("${pos[@]:1}")
            ;;
        set | unset)
            [ "$kind" = structural ] || kind="write"
            pos=("${pos[@]:1}")
            ;;
        edit | rename-section | remove-section) kind=structural ;;
        esac
        [ "$kind" = read ] && [ "$explicit" = false ] && [ "${#pos[@]}" -ge 2 ] && kind="write"
        [ "$kind" = read ] && return 1
        [ "$kind" = structural ] && return 0
        [ "$file" = true ] && return 0
        key="${pos[0]:-}"
        [[ "${key,,}" =~ $GIT_CONFIG_SAFE ]] || return 0
    }
    return 1
}
# Keys that run a program or load other config (core.hooksPath, core.pager,
# core.sshCommand, core.fsmonitor, core.editor, *.helper, include.path).
GITKEYS='(core\.(hookspath|pager|sshcommand|fsmonitor|editor|askpass|gitproxy)|[^[:space:]=]*\.(helper|textconv|command|process|clean|smudge)|include(if\.[^[:space:]=]*)?\.path|sequence\.editor|diff\.external)'
# ... and the same programs passed for one command: git -c core.sshCommand=…,
# --upload-pack/--receive-pack, ext:: transports (they also defeat the
# remote-flow override above).
if printf '%s' "$T" | grep -Eiq "(^|[^[:alnum:]_.-])git[[:space:]][^|;&]*(-c[[:space:]]*|--config(-env)?[=[:space:]]+)[\"']?(${GITKEYS}|alias\.[^[:space:]=]+=[\"']?!)"; then deny; fi
if printf '%s' "$T" | grep -Eq "(^|[^[:alnum:]_.-])git[[:space:]][^|;&]*(--upload-pack|--receive-pack|[[:space:]]ext::)"; then deny; fi
# openssl reading a private key (generation stays allowed)
match '(^|[^[:alnum:]_])openssl[[:space:]]+(rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)[^|;&]*(-inkey|-in|-text)([^[:alnum:]_]|$)' && deny
# ssh-keygen -y -f (case-sensitive; -Y sign stays allowed)
if printf '%s' "$T" | grep -qE 'ssh-keygen[^|;&]*-y[^|;&]*-f'; then deny; fi
# (git plumbing over key material - show, cat-file, grep, archive, blame, diff,
# log -p - is judged word by word in secret_name_leak.)
KEYTOK='\.pem|\.key|_key|-key|_priv|id_(rsa|dsa|ecdsa|ed25519|eddsa)'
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
# Bare environment dumps, by command position: env/printenv with nothing to
# run (only options, assignments or redirections), a bare set/export/
# declare/typeset, and `declare -x`/`-p` with no name (`declare -x
# NODE_ENV=test` and `export NAME=value` set one variable).
# Usage: env_dump_segment: the env/printenv/set/export/declare/typeset in W
# dumps the environment.
env_dump_segment() {
    local k w name="${W[CI]##*/}" dump
    {
        dump=true
        for ((k = CI + 1; k < ${#W[@]}; k++)); do
            w="${W[k]}"
            case "$w" in
            ">" | ">>" | "<" | "<<<") k=$((k + 1)) ;;
            -u | -C | --unset | --chdir) [ "$name" = env ] && k=$((k + 1)) ;;
            --) ;;
            -*)
                # `set -e`, `export -n`, `declare -i`: options that list nothing.
                case "$name" in
                set | export) [ "$w" = -p ] || dump=false ;;
                declare | typeset) [[ "$w" =~ ^-[a-zA-Z]*[xp][a-zA-Z]*$ ]] || dump=false ;;
                esac
                ;;
            *)
                [ "$name" = env ] && [[ "$w" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && continue
                dump=false
                break
                ;;
            esac
        done
        [ "$dump" = true ] && return 0
    }
    return 1
}
match '(^|[^[:alnum:]_])export[[:space:]]+-p([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])declare[[:space:]]+-p([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])typeset[[:space:]]+-p([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])compgen[[:space:]]+-e([^[:alnum:]]|$)' && deny
match '(^|[^[:alnum:]_])compgen[[:space:]]+-v([^[:alnum:]]|$)' && deny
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
# --- Secret names, word by word (T-10, T-26) ---
# Each word is judged where it stands (Pi's guard 15): after a command that
# prints or copies what it names, never as a grep pattern or a commit message.
# The verb sets as `case` lists (is_leak_verb: $LEAK above): a regex in [[ =~ ]]
# is compiled again at every test, which is slow word by word.
is_leak_verb() {
    case "$1" in
    cat | tac | less | more | head | tail | grep | egrep | fgrep | rg | sed | awk | cut | strings | xxd | od | \
        hexdump | base64 | base32 | cp | mv | install | scp | rsync | tar | zip | gzip | bzip2 | xz | curl | \
        wget | nc | ncat | socat | telnet | python | python[0-9]* | node | deno | bun | perl | ruby | php | sort | \
        nl | rev | tr | split | comm | join | paste | pr | fmt | expand | unexpand | fold | csplit | diff | cmp | \
        xargs | dd | bat | batcat | zcat | zless | zmore | uniq | iconv | column | jq | yq | gojq | prettier | biome) return 0 ;;
    esac
    return 1
}
is_read_verb() {
    case "$1" in
    cat | tac | less | more | head | tail | cp | mv | install | scp | rsync | tar | zip | gzip | bzip2 | xz | \
        base64 | base32 | xxd | od | hexdump | strings | dd | python | python[0-9]* | node | deno | bun | perl | \
        ruby | php | bat | batcat | zcat | zless | zmore) return 0 ;;
    esac
    return 1
}
# Source, test and documentation files named after a secret are code about
# it (`api_key.ts`, `credentials.md`); `enc` is an encrypted store.
CODE_EXTS='ts|tsx|mts|cts|js|jsx|mjs|cjs|py|pyi|rb|go|rs|java|kt|kts|swift|c|h|cc|cpp|cxx|hpp|cs|php|md|mdx|rst|adoc|html|htm|css|scss|sass|less|vue|svelte|astro|sql|ex|exs|erl|hs|lua|dart|scala|clj|test|spec|stories|d|snap|enc'
# Ordinary words ending in "key" are not key material (`cat monkey.py`).
SAFE_KEY_WORDS='monkey|donkey|turkey|hockey|jockey|whiskey|lackey|hotkey|turnkey|lowkey|smokey|pokey|hokey|mickey|malarkey'

# Usage: secret_file_kind <word>: SFK=pem (*.pem, *.key, a glob over them),
# named (deploy_key, api-key, id_rsa, credentials), bare (any other word
# ending in key) or "". Never an option, an all-caps identifier (API_KEY), a
# public key, a safe English word or a source file named after one.
secret_file_kind() {
    local w="$1" base lc stem="" tail="" n j
    SFK=""
    case "$w" in -*) [[ "$w" == *=* ]] || return 0 ;; esac
    case "$w" in *://*) return 0 ;; esac
    base="${w##*[=@:,<>]}"
    while [[ "$base" == */ ]]; do base="${base%/}"; done
    base="${base##*/}"
    # (`]` first and `-` last in the bracket: POSIX classes take no escapes.)
    if [[ "$base" =~ ^[]A-Za-z0-9_.*?[-]*\.([Pp][Ee][Mm]|[Kk][Ee][Yy])$ ]]; then
        SFK=pem
        return 0
    fi
    [ -n "$base" ] || return 0
    [[ "$base" =~ [^A-Za-z0-9_.-] ]] && return 0
    lc="${base,,}"
    [[ "$lc" == *.pub ]] && return 0
    [[ "$base" =~ ^[A-Z0-9_]+$ ]] && return 0
    if [[ "$lc" =~ ^credentials((\.[a-z0-9_-]+)*)$ ]]; then
        [[ "${BASH_REMATCH[1]}" =~ ^(\.[a-z0-9_-]+)*\.($CODE_EXTS)$ ]] || SFK=named
        return 0
    fi
    if [[ "$lc" =~ ^(id_(rsa|dsa|ecdsa|ed25519|eddsa)(_sk)?)((\.[a-z0-9_-]+)*)$ ]]; then
        stem="${BASH_REMATCH[1]}"
        tail="${BASH_REMATCH[4]}"
    else
        # The shortest stem ending in "key" or "_priv" with only extensions after it.
        n=${#lc}
        [ "$n" -le 256 ] || return 0
        for ((j = 3; j <= n; j++)); do
            stem="${lc:0:j}"
            if [[ "$stem" == *key || "$stem" == *_priv ]]; then
                tail="${lc:j}"
                [[ -z "$tail" || "$tail" =~ ^(\.[a-z0-9_-]+)+$ ]] && break
            fi
            stem=""
        done
        if [ -z "$stem" ]; then
            # A key-like name with a suffix (api_key_backup, server-key-old):
            # still a key file unless it is a source file.
            if [[ "$lc" =~ ^(.*(_key|-key|_priv))[_-][a-z0-9_-]*((\.[a-z0-9_-]+)*)$ ]]; then
                [[ "${BASH_REMATCH[3]}" =~ ^(\.[a-z0-9_-]+)*\.($CODE_EXTS)$ ]] || SFK=named
            fi
            return 0
        fi
    fi
    [[ "$tail" =~ ^(\.[a-z0-9_-]+)*\.($CODE_EXTS)$ ]] && return 0
    [[ "$stem" =~ ^($SAFE_KEY_WORDS)$ ]] && return 0
    if [[ "$stem" =~ (_key|-key|_priv)$ || "$stem" == id_* ]]; then SFK=named; else SFK=bare; fi
    return 0
}

# Usage: glob_can_end_with <glob> <suffix>: true when the glob (one path
# component) can match a name ending in the suffix. Probed with names built
# from its first tokens (`*` empty, `?` one letter, a bracket its first
# character): `deploy_ke?` can be deploy_key.
glob_can_end_with() {
    local g="$1" suf="$2" i=0 n c stem="" probe
    local -a toks=()
    n=${#g}
    while [ "$i" -lt "$n" ]; do
        c="${g:i:1}"
        if [ "$c" = "[" ] && [[ "${g:i}" =~ ^\[[^]]+\] ]]; then
            toks+=("${BASH_REMATCH[0]}")
            i=$((i + ${#BASH_REMATCH[0]}))
            continue
        fi
        toks+=("$c")
        i=$((i + 1))
    done
    for ((i = 0; i <= ${#toks[@]}; i++)); do
        probe="$stem"
        [ -n "$probe" ] || { [[ "$g" == .* ]] || probe=x; }
        # shellcheck disable=SC2053 # the glob is matched as a pattern on purpose
        [[ "$probe$suf" == $g ]] && return 0
        [ "$i" -lt "${#toks[@]}" ] || break
        c="${toks[i]}"
        case "$c" in
        "*") ;;
        "?") stem+=a ;;
        "[") stem+="[" ;;
        "["[!^]*) stem+="${c:1:1}" ;;
        "["*) stem+=$'\001' ;;
        *) stem+="$c" ;;
        esac
    done
    return 1
}

# Usage: glob_secret_kind <word>: SFK as secret_file_kind for a glob that can
# expand to a key file or `credentials` (`*_key`, `deploy_ke?`,
# `credential?.json`), else "". Aimed only (glob_aimed): `cat *` and `cat
# *.txt` stay ordinary.
GLOB_CREDENTIAL_EXTS=("" .json .yml .yaml .toml .ini .txt .xml .csv .conf .cfg)
glob_secret_kind() {
    local w="$1" base ext name
    SFK=""
    case "$w" in -*) [[ "$w" == *=* ]] || return 0 ;; esac
    base="${w##*[=@:,<>]}"
    base="${base##*/}"
    case "$base" in *[][?*]*) ;; *) return 0 ;; esac
    # Extglob is on inside [[ ]]: long words and parentheses are skipped.
    [ "${#base}" -le 128 ] || return 0
    case "$base" in *[\(\)\|]*) return 0 ;; esac
    base="${base,,}"
    for ext in "${GLOB_CREDENTIAL_EXTS[@]}"; do
        # shellcheck disable=SC2053 # the glob is matched as a pattern on purpose
        [[ "credentials$ext" == $base ]] && glob_aimed "$base" credentials && SFK=named && return 0
    done
    for name in id_rsa id_dsa id_ecdsa id_ed25519 id_eddsa; do
        # shellcheck disable=SC2053 # the glob is matched as a pattern on purpose
        [[ "$name" == $base ]] && glob_aimed "$base" id_rsa_dsa_ecdsa_ed25519 && SFK=named && return 0
    done
    for ext in _key -key _priv; do
        glob_can_end_with "$base" "$ext" && glob_aimed "$base" "$ext" && SFK=named && return 0
    done
    glob_can_end_with "$base" key && glob_aimed "$base" key && SFK=bare
    return 0
}

# Usage: secret_kind <word>: SFK for a file name or a glob over one.
secret_kind() {
    secret_file_kind "$1"
    [ -n "$SFK" ] || glob_secret_kind "$1"
}

# Usage: grep_pattern_index: GPI = index in W of a grep-family command's
# search pattern (grep, rg, ag, ack, git grep), else -1. An option that
# supplies the pattern makes every positional a file.
grep_pattern_index() {
    local i="$CI" k w n=${#W[@]}
    GPI=-1
    [ "$i" -ge 0 ] || return 0
    if [ "${W[i]##*/}" = git ]; then
        for ((i = i + 1; i < n; i++)); do
            case "${W[i]}" in
            -C | -c) i=$((i + 1)) ;;
            -*) ;;
            *) break ;;
            esac
        done
        [ "${W[i]:-}" = grep ] || return 0
    else
        case "${W[i]##*/}" in grep | egrep | fgrep | zgrep | rg | ag | ack) ;; *) return 0 ;; esac
    fi
    for ((k = i + 1; k < n; k++)); do
        [[ "${W[k]}" =~ ^(-[A-Za-z]*[ef]|--(regexp|file|match|files)(=.*)?)$ ]] && return 0
    done
    for ((k = i + 1; k < n; k++)); do
        w="${W[k]}"
        if [ "$w" = "--" ]; then
            [ $((k + 1)) -lt "$n" ] && GPI=$((k + 1))
            return 0
        fi
        case "$w" in
        ">" | ">>" | "<" | "<<<")
            k=$((k + 1))
            continue
            ;;
        esac
        if [[ "$w" =~ ^(-[ABCmgtTdDjM]|--(include|exclude|exclude-dir|glob|iglob|type|type-not|max-count|max-depth|context|after-context|before-context|colou?r|sort|threads|encoding))$ ]]; then
            k=$((k + 1))
            continue
        fi
        [[ "$w" == -* ]] && continue
        GPI="$k"
        return 0
    done
}

# Git messages are prose: the words after -m/--message of git commit, tag,
# stash, notes and merge are blanked in W (after cmd_index and git_sub).
mask_git_messages() {
    local k
    case "$GSUB" in commit | tag | stash | notes | merge) ;; *) return 0 ;; esac
    for ((k = GSUB_AT + 1; k < ${#W[@]}; k++)); do
        case "${W[k]}" in
        -m | --message | -[a-zA-Z]*m) [ $((k + 1)) -lt ${#W[@]} ] && W[k + 1]="" ;;
        --message=* | -m?*) W[k]="" ;;
        esac
    done
}

# Whether a leak reaches every command (SECRET_FED: `ls *.pem | xargs cat`,
# the names reach the reader through the pipe) and whether a command outside
# substitutions prints or copies (SECRET_OUTER: a substitution's words become
# its arguments). One pass before judge_segments, only when a secret name can
# occur at all.
SECRET_FED=false
SECRET_OUTER=false
secret_prepass() {
    local i k w name
    for i in "${!SEGS[@]}"; do
        sh_load "$i"
        for ((k = 0; k < ${#W[@]}; k++)); do
            name="${W[k]##*/}"
            is_leak_verb "$name" && [ "${SEG_NESTED[i]}" = 0 ] && SECRET_OUTER=true
            if [ "$name" = xargs ] || [ "$name" = parallel ]; then
                for w in "${W[@]:k+1}"; do is_leak_verb "${w##*/}" && SECRET_FED=true; done
            fi
        done
    done
}

# The words of the segment in W that a leak reaches: key files, key-like
# names and `credentials` after a command that prints or copies what it
# names (cmd_index, git_sub, mask_git_messages, grep_pattern_index done).
# Usage: secret_leak_segment <segment index>: true when one is leaked.
secret_leak_segment() {
    local i="$1" k w name leak read
    {
        # An input redirection reads its file whatever the command (`<
        # deploy_key cat`, `while read l; do ...; done < id_rsa`).
        for ((k = 1; k < ${#W[@]}; k++)); do
            [ "${W[k - 1]}" = "<" ] || continue
            secret_kind "${W[k]}"
            [ -n "$SFK" ] && return 0
        done
        leak="$SECRET_FED"
        [ "${SEG_NESTED[i]}" = 1 ] && [ "$SECRET_OUTER" = true ] && leak=true
        # find ... -exec READER: the reader runs on what matches.
        for ((k = 0; k < ${#W[@]}; k++)); do
            case "${W[k]}" in
            -exec | -execdir | -ok | -okdir)
                for w in "${W[@]:k+1}"; do is_leak_verb "${w##*/}" && leak=true; done
                ;;
            esac
        done
        case "$GSUB" in
        show | cat-file | grep | archive | blame | annotate) leak=true ;;
        diff) ws_has --stat || leak=true ;;
        log) for w in "${W[@]}"; do [[ "$w" == --patch || "$w" =~ ^-[a-zA-Z]*p ]] && leak=true; done ;;
        esac
        read="$leak"
        for ((k = 0; k < ${#W[@]}; k++)); do
            w="${W[k]}"
            [ -n "$w" ] || continue
            name="${w##*/}"
            is_leak_verb "$name" && leak=true
            is_read_verb "$name" && read=true
            [ "$leak" = true ] || continue
            [ "$k" -eq "$GPI" ] && continue
            secret_kind "$w"
            case "$SFK" in
            pem | named) return 0 ;;
            bare) [ "$read" = true ] && return 0 ;;
            esac
        done
    }
    return 1
}

# --- Dotenv files (T-26) ---
# A dotenv file by any name (.env, .env.local, x/.env.production), but not
# its templates (.env.example, .sample, .template, .dist, .defaults) nor
# direnv's .envrc. Usage: is_dotenv <text>: true when it names one.
is_dotenv() {
    local w="${1,,}" pre post
    while [[ "$w" == *.env* ]]; do
        pre="${w%%.env*}"
        post="${w#*.env}"
        case "$pre" in
        "" | *[[:space:]\'\"=:\(/@,\<\>-])
            case "$post" in
            rc | rc[!a-z0-9_]*) ;;
            .example | .example[!a-z0-9_]* | .sample | .sample[!a-z0-9_]* | .template | .template[!a-z0-9_]* | \
                .dist | .dist[!a-z0-9_]* | .defaults | .defaults[!a-z0-9_]*) ;;
            *) return 0 ;;
            esac
            ;;
        esac
        w="$post"
    done
    return 1
}
# The same for a long text (the whole command): the candidates come from one
# grep, so the cost does not grow with every occurrence.
is_dotenv_text() {
    local c
    while IFS= read -r c; do
        is_dotenv "$c" && return 0
    done < <(printf '%s' "$1" | grep -oiE "(^|[[:space:]'\"=:(/@,<>-])\\.env[[:alnum:]_.-]*")
    return 1
}

# True when the segment in W (cmd_index, git_sub, grep_pattern_index done)
# may read a dotenv file it names. Not a read: listing or testing it (ls,
# test -f, stat, chmod, touch, git check-ignore/status/ls-files, git rm
# --cached), a grep pattern, the target of an output redirection, text echoed
# to the terminal or into an ignore file, the destination of a copy.
# Usage: dotenv_read <segment index>
dotenv_read() {
    local i="$1" k w name last
    local -a hits=() rest=() targets=() args=()
    for ((k = 0; k < ${#W[@]}; k++)); do
        [[ "${W[k],,}" == *.env* ]] && is_dotenv "${W[k]}" && hits+=("$k")
    done
    [ "${#hits[@]}" -gt 0 ] || return 1
    DOTENV_NAMED=true
    name=""
    [ "$CI" -ge 0 ] && name="${W[CI]##*/}"
    if [ "${SEG_PIPED[i]}" = 0 ] && [ "${SEG_NESTED[i]}" = 0 ] && ! ws_has "<"; then
        case "$name" in
        ls | ll | la | dir | test | "[" | "[[" | stat | chmod | chown | chgrp | touch | du | basename | dirname | realpath | readlink) return 1 ;;
        git)
            case "$GSUB" in check-ignore | ls-files | status) return 1 ;; esac
            [ "$GSUB" = rm ] && ws_has --cached && return 1
            ;;
        esac
    fi
    for k in "${hits[@]}"; do
        [ "$k" -gt 0 ] && { [ "${W[k - 1]}" = ">" ] || [ "${W[k - 1]}" = ">>" ]; } && continue
        [ "$k" -eq "$GPI" ] && continue
        rest+=("$k")
    done
    [ "${#rest[@]}" -gt 0 ] || return 1
    ws_has "<" && return 0
    case "$name" in
    echo | printf)
        [ "${SEG_PIPED[i]}" = 1 ] || [ "${SEG_NESTED[i]}" = 1 ] && return 0
        for ((k = 1; k < ${#W[@]}; k++)); do
            [ "${W[k - 1]}" = ">" ] || [ "${W[k - 1]}" = ">>" ] && targets+=("${W[k]}")
        done
        for w in "${targets[@]}"; do
            [[ "${w##*/}" =~ [Ii][Gg][Nn][Oo][Rr][Ee]$ ]] || is_dotenv "$w" || return 0
        done
        return 1
        ;;
    cp | mv)
        # `cp .env.example .env`: the only dotenv named is the destination.
        for ((k = CI + 1; k < ${#W[@]}; k++)); do
            case "${W[k]}" in
            ">" | ">>" | "<" | "<<<") k=$((k + 1)) ;;
            -*) ;;
            *) args+=("$k") ;;
            esac
        done
        last="${args[${#args[@]} - 1]:-}"
        [ "${#rest[@]}" -eq 1 ] && [ "${#args[@]}" -ge 2 ] && [ "${rest[0]}" = "$last" ] && return 1
        return 0
        ;;
    esac
    return 0
}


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

# --- Destructive actions (asked about; refused in strict) ---
# Legitimate now and then, but they cost the user their work when they are a
# mistake: deleting the home, the project, a parent of either or what lies
# outside it, discarding uncommitted changes or git history, shredding,
# overwriting an existing dotenv file, interpreter code that deletes the home
# or the working directory. balanced and none ask (permissionDecision "ask";
# no dialog means no), strict refuses. A catalog, not a proof: targets are
# judged as written (`rm -rf "$dir"` with an unknown variable is not flagged).
# Deleting named paths inside the project (`rm -rf node_modules dist`, `find .
# -name '*.log' -delete`) stays ordinary work.
DESTRUCTIVE=""
DESTR_HOMES=()
case "${HOME:-}" in /?*) DESTR_HOMES+=("${HOME%/}") ;; esac
if [ -r "$HOOK_DIR/homes" ]; then
    while IFS= read -r _home || [ -n "$_home" ]; do
        case "$_home" in /?*) DESTR_HOMES+=("${_home%/}") ;; esac
    done <"$HOOK_DIR/homes"
fi
# Collapse ".", ".." and duplicate slashes without touching the filesystem.
lexical() {
    local p="$1" out="" part
    local -a parts=()
    IFS=/ read -r -a parts <<<"$p"
    for part in "${parts[@]}"; do
        case "$part" in
        "" | .) ;;
        ..) out="${out%/*}" ;;
        *) out="$out/$part" ;;
        esac
    done
    printf '%s' "${out:-/}"
}
DESTR_CWD="$(lexical "$PWD")"
DESTR_PROJECT="$DESTR_CWD"
case "${CLAUDE_PROJECT_DIR:-}" in /?*) DESTR_PROJECT="$(lexical "$CLAUDE_PROJECT_DIR")" ;; esac
_uid="$(id -u 2>/dev/null || echo x)"
DESTR_SCRATCH=(/tmp/claude "/tmp/claude-$_uid" /tmp /var/tmp /dev/shm)
inside() { [ "$1" = "$2" ] || [[ "$1" == "$2/"* ]]; }

# Usage: target_kind <word> <where>: TK = home | project | ancestor |
# outside | "" (inside the project or a scratch dir, or unresolvable). <where>
# is where relative paths start: project, inside (after `cd` into it) or
# elsewhere (after `cd` out of it).
target_kind() {
    local p="$1" where="$2" h
    TK=""
    if [[ "$p" =~ ^(.*)/+(\*|\.\*|\.\[!\.\]\*)$ ]]; then p="${BASH_REMATCH[1]}/"; fi
    p="${p//\$(pwd)/\$PWD}"
    p="${p//\$\{HOME\}/\$HOME}"
    p="${p//\$\{PWD\}/\$PWD}"
    case "$p" in "*" | ".*") p="." ;; esac
    # shellcheck disable=SC2088,SC2016 # literal ~ and $HOME spellings
    case "$p" in
    "~" | "~/"*) p="${HOME%/}${p#\~}" ;;
    '$HOME' | '$HOME/'*) p="${HOME%/}${p#\$HOME}" ;;
    '$PWD' | '$PWD/'*) p=".${p#\$PWD}" ;;
    esac
    case "$p" in *[\$\`*?[]*) return 0 ;; esac # a variable or a narrower glob
    if [[ "$p" != /* ]]; then
        case "$where" in
        elsewhere)
            TK=outside
            return 0
            ;;
        inside) return 0 ;;
        esac
        p="$DESTR_CWD/$p"
    fi
    p="$(lexical "$p")"
    for h in "${DESTR_HOMES[@]}"; do
        if [ "$p" = "$h" ]; then
            TK=home
            return 0
        fi
    done
    if [ "$p" = "$DESTR_PROJECT" ]; then
        TK=project
        return 0
    fi
    if inside "$DESTR_PROJECT" "$p"; then
        TK=ancestor
        return 0
    fi
    for h in "${DESTR_HOMES[@]}"; do
        if inside "$h" "$p"; then
            TK=ancestor
            return 0
        fi
    done
    inside "$p" "$DESTR_PROJECT" && return 0
    for h in "${DESTR_SCRATCH[@]}"; do inside "$p" "$h" && return 0; done
    TK=outside
}
destr_text() {
    case "$1" in
    home) printf 'the home directory' ;;
    project) printf 'the whole project directory' ;;
    ancestor) printf 'a directory that contains the project or the home' ;;
    *) printf 'a path outside the project' ;;
    esac
}
# Operands of the command in W from index $1: no options, no redirections.
# Usage: operands <from>: fills OPS.
operands() {
    local k literal=false
    OPS=()
    for ((k = $1; k < ${#W[@]}; k++)); do
        case "${W[k]}" in
        ">" | ">>" | "<" | "<<<") k=$((k + 1)) ;;
        --) literal=true ;;
        -*) [ "$literal" = true ] && OPS+=("${W[k]}") ;;
        *) OPS+=("${W[k]}") ;;
        esac
    done
}
# Usage: has_flag <short letters ERE> <long>: an option of W's command.
has_flag() {
    local w
    for w in "${W[@]:CI+1}"; do
        [ "$w" = "$2" ] || [[ "$w" =~ ^-[a-zA-Z]*$1 ]] && return 0
    done
    return 1
}
# `cd` changes where relative paths start. Usage: cd_where <target> <where>
cd_where() {
    local to="$1" p h
    if [ -z "$to" ] || [[ "$to" == [~\$/-]* ]]; then
        if [[ "$to" == /* ]]; then
            p="$(lexical "$to")"
            [ "$p" = "$DESTR_PROJECT" ] && WHERE=project && return 0
            for h in "${DESTR_SCRATCH[@]}"; do inside "$p" "$h" && WHERE=inside && return 0; done
            inside "$p" "$DESTR_PROJECT" && WHERE=inside && return 0
        fi
        WHERE=elsewhere
        return 0
    fi
    p="$(lexical "/x/$to")"
    [ "$p" = /x ] && return 0
    if [[ "$p" == /x/* ]]; then WHERE=inside; else WHERE=elsewhere; fi
}
# Tests that narrow a find to some files (`-type` and `-maxdepth` do not).
FIND_NARROWING='^-(i?name|i?path|i?wholename|i?regex|empty|newer[[:alnum:]]*|[acm](time|min)|size|user|group|perm|links|inum|samefile|i?lname)$'
CODE_DELETE='(shutil[[:space:]]*\.[[:space:]]*rmtree|rmSync|rmdirSync|fs(Promises|[[:space:]]*\.[[:space:]]*promises)?[[:space:]]*\.[[:space:]]*rm(dir)?|rimraf([[:space:]]*\.[[:space:]]*sync)?|removeSync|emptyDirSync|FileUtils[[:space:]]*\.[[:space:]]*rm_r?f?|rm_rf)[[:space:]]*\(?[[:space:]]*(os[[:space:]]*\.[[:space:]]*path[[:space:]]*\.[[:space:]]*expanduser|(pathlib[[:space:]]*\.[[:space:]]*)?Path[[:space:]]*\.[[:space:]]*(home|cwd)|os[[:space:]]*\.[[:space:]]*getcwd|process[[:space:]]*\.[[:space:]]*cwd|(os|require\([[:space:]]*["'"'"']?(node:)?os["'"'"']?[[:space:]]*\))[[:space:]]*\.[[:space:]]*homedir|process[[:space:]]*\.[[:space:]]*env[[:space:]]*\.[[:space:]]*(HOME|PWD)|os[[:space:]]*\.[[:space:]]*environ|Dir[[:space:]]*\.[[:space:]]*(home|pwd)|ENV[[:space:]]*\[|["'"'"']?(\.|\.\.|/|~)/?["'"'"']?[[:space:]]*[,)])'

# Usage: destructive_segment <where>: DESTRUCTIVE for the command in W.
destructive_segment() {
    local where="$1" name k w op mode all=false staged=false worktree=false
    name="${W[CI]##*/}"
    case "$name" in
    rm)
        local recursive=false
        has_flag '[rR]' --recursive && recursive=true
        operands $((CI + 1))
        for op in "${OPS[@]}"; do
            [ "$recursive" = true ] || [[ "$op" == \* || "$op" == */\* ]] || continue
            target_kind "$op" "$where"
            [ -n "$TK" ] && DESTRUCTIVE="rm $op deletes $(destr_text "$TK")" && return 0
        done
        ;;
    find)
        local deletes=false narrowed=false
        local -a roots=()
        for ((k = CI + 1; k < ${#W[@]}; k++)); do
            w="${W[k]}"
            [ "$w" = -delete ] && deletes=true
            if [[ "$w" =~ ^-(exec|execdir|ok|okdir)$ ]]; then
                case "${W[k + 1]##*/}" in rm | shred | unlink | rmdir) deletes=true ;; esac
            fi
            [[ "$w" =~ $FIND_NARROWING ]] && narrowed=true
        done
        [ "$deletes" = true ] || return 0
        for ((k = CI + 1; k < ${#W[@]}; k++)); do
            w="${W[k]}"
            [[ "$w" == [-!\(]* ]] && [[ ! "$w" =~ ^-[HLPOD] ]] && break
            [[ "$w" =~ ^-[HLPOD] ]] || roots+=("$w")
        done
        [ "${#roots[@]}" -gt 0 ] || roots=(.)
        # The whole filesystem, like `rm -rf /`: refused, never asked.
        for op in "${roots[@]}"; do
            [[ "$op" == /* ]] && [ "$(lexical "$op")" = / ] && deny
        done
        for op in "${roots[@]}"; do
            target_kind "$op" "$where"
            if [ -n "$TK" ] && { [ "$TK" != project ] || [ "$narrowed" = false ]; }; then
                DESTRUCTIVE="find $op ... deletes files across $(destr_text "$TK")"
                return 0
            fi
        done
        ;;
    git)
        git_sub
        local -a rest=("${W[@]:GSUB_AT+1}")
        for w in "${rest[@]}"; do
            case "$w" in . | ./ | :/ | '*' | ':/*' | --all) all=true ;; --staged | -S) staged=true ;; --worktree | -W) worktree=true ;; esac
        done
        case "$GSUB" in
        checkout)
            if printf '%s\n' "${rest[@]}" | grep -qxE -- '-f|--force'; then
                DESTRUCTIVE="git checkout --force discards uncommitted changes"
            elif [ "$all" = true ]; then
                DESTRUCTIVE="git checkout of every path discards uncommitted changes"
            fi
            ;;
        restore)
            [ "$all" = true ] && { [ "$staged" = false ] || [ "$worktree" = true ]; } &&
                DESTRUCTIVE="git restore of every path discards uncommitted changes"
            ;;
        stash) [ "${rest[0]:-}" = clear ] && DESTRUCTIVE="git stash clear drops every stash" ;;
        branch)
            if printf '%s\n' "${rest[@]}" | grep -qx -- -D ||
                { printf '%s\n' "${rest[@]}" | grep -qxE -- '-d|--delete' && printf '%s\n' "${rest[@]}" | grep -qxE -- '-f|--force'; }; then
                DESTRUCTIVE="git branch -D deletes a branch that may hold unmerged commits"
            fi
            ;;
        reflog) [[ "${rest[0]:-}" == expire || "${rest[0]:-}" == delete ]] && DESTRUCTIVE="git reflog expire/delete removes the way back to lost commits" ;;
        gc | prune) printf '%s\n' "${rest[@]}" | grep -qxE -- '--(prune|expire)=(now|all)' && DESTRUCTIVE="git $GSUB --prune=now deletes unreachable commits for good" ;;
        update-ref) printf '%s\n' "${rest[@]}" | grep -qxE -- '-d|--delete' && DESTRUCTIVE="git update-ref -d deletes a ref" ;;
        filter-branch | filter-repo) DESTRUCTIVE="git $GSUB rewrites history" ;;
        rm)
            [ "$all" = true ] && ! printf '%s\n' "${rest[@]}" | grep -qx -- --cached &&
                printf '%s\n' "${rest[@]}" | grep -qE -- '^(-[a-zA-Z]*r|--recursive)' &&
                DESTRUCTIVE="git rm -r of every path deletes the tracked files"
            ;;
        esac
        ;;
    chmod)
        has_flag R --recursive || return 0
        operands $((CI + 1))
        mode="${OPS[0]:-}"
        [[ "$mode" =~ ^(0{3,4}|[ugoa]*-[rwxXst]+|[ugoa]*=)$ ]] || return 0
        for op in "${OPS[@]:1}"; do
            target_kind "$op" "$where"
            [ -n "$TK" ] && DESTRUCTIVE="chmod -R $mode locks $(destr_text "$TK")" && return 0
        done
        ;;
    shred | wipe | srm) DESTRUCTIVE="$name destroys file contents beyond recovery" ;;
    mv)
        operands $((CI + 1))
        [ "${#OPS[@]}" -gt 0 ] && [ "${OPS[${#OPS[@]} - 1]}" = /dev/null ] && DESTRUCTIVE="mv ... /dev/null throws the files away"
        ;;
    esac
    [ -n "$DESTRUCTIVE" ] && return 0
    # An existing dotenv file overwritten (`> .env`, `cp x .env`): the secrets
    # it holds are lost, and no session can read them back.
    w=""
    for ((k = 1; k < ${#W[@]}; k++)); do
        [ "${W[k - 1]}" = ">" ] && is_dotenv "${W[k]}" && w="${W[k]}" && break
    done
    if [ -z "$w" ] && { [ "$name" = cp ] || [ "$name" = mv ] || [ "$name" = install ]; }; then
        operands $((CI + 1))
        [ "${#OPS[@]}" -ge 2 ] && is_dotenv "${OPS[${#OPS[@]} - 1]}" && w="${OPS[${#OPS[@]} - 1]}"
    fi
    if [ -n "$w" ] && [[ "$w" != *[\$\`*?[]* ]]; then
        if [[ "$w" == "~"* ]] || [ "$where" != project ] || [ -e "$(lexical "$([[ "$w" == /* ]] && printf '%s' "$w" || printf '%s/%s' "$DESTR_CWD" "$w")")" ]; then
            DESTRUCTIVE="this overwrites the existing $w"
        fi
    fi
    return 0
}

# --- One pass over the segments ---
# Every rule that judges a command by what it runs: program rules, dd onto a
# device, environment dumps, git config writes, hardened and destructive git,
# secret names and dotenv files word by word, and the destructive catalog
# (in order, following `cd`). One pass keeps long command lines linear.
DOTENV_NAMED=false
judge_segments() {
    # The words as the analysis read them too: an ANSI-C string ($'\x2eenv')
    # names a file the text does not spell.
    local i name interp=false lc="${T,,} ${SEGS[*],,}" need_secret=false need_dotenv=false
    # (A glob may name a key file without spelling it: `deploy_ke?`.)
    [[ "$lc" == *key* || "$lc" == *_priv* || "$lc" == *id_* || "$lc" == *credentials* || "$lc" == *.pem* ||
        "$lc" == *[*?[]* ]] && need_secret=true
    [[ "$lc" == *.env* ]] && need_dotenv=true
    [ "$need_secret" = true ] && secret_prepass
    WHERE=project
    for i in "${!SEGS[@]}"; do
        sh_load "$i"
        cmd_index
        name=""
        [ "$CI" -ge 0 ] && name="${W[CI]##*/}"
        GSUB="" GSUB_AT=-1
        if [ "$name" = git ]; then
            git_sub
            mask_git_messages
        fi
        case "$name" in
        sudo | doas | pkexec | run0 | su | mkfs | mkfs.* | shutdown | reboot | halt | poweroff | systemd-run | nsenter | \
            flatpak-spawn | host-spawn | distrobox-host-exec | journalctl | coredumpctl | podman-remote) deny ;;
        dd) dd_segment && deny ;;
        env | printenv | set | export | declare | typeset) env_dump_segment && deny ;;
        git)
            git_config_segment && deny
            git_verdict "${W[@]:CI+1}"
            ;;
        python[0-9]* | python | node | nodejs | bun | deno | ruby | perl | php) interp=true ;;
        esac
        if [ "$need_secret" = true ] || [ "$need_dotenv" = true ]; then
            grep_pattern_index
            [ "$need_secret" = true ] && secret_leak_segment "$i" && deny
            [ "$need_dotenv" = true ] && dotenv_read "$i" && deny
        fi
        if [ -z "$DESTRUCTIVE" ] && [ "$CI" -ge 0 ]; then
            case "$name" in
            cd | pushd) [ "$WHERE" = elsewhere ] || cd_where "${W[CI + 1]:-}" "$WHERE" ;;
            *) destructive_segment "$WHERE" ;;
            esac
        fi
    done
    [ "$SH_CODE" = true ] && program_named_in_code && deny
    # Inside another language's code only an unmistakable key file counts: a
    # quoted string ending in .pem/.key (`open('server.key')`); a property
    # (`o.key`) or a dictionary key (`d['api_key']`) is code.
    if [ "$SH_CODE" = true ] && printf '%s' "$T" | grep -Eiq '(^|[^[:alnum:]_.-])[[:alnum:]_/~.-]*\.(pem|key)["'"'"'`]'; then
        deny
    fi
    if [ "$need_dotenv" = true ]; then
        # Named, but not as a word the analysis saw (assembled by the shell):
        # fail closed. Where text is parsed again as code, or ANSI-C quoting
        # hides a name (`$'\x2eenv'`), a dotenv name anywhere counts.
        [ "$DOTENV_NAMED" = false ] && is_dotenv_text "$LITERAL" && deny
        if [ "$SH_CODE" = true ] || [[ "$CMD" == *"\$'"* ]]; then
            is_dotenv_text "$T" && deny
        fi
    fi
    if [ -z "$DESTRUCTIVE" ] && [ "$interp" = true ]; then
        if printf '%s' "$CMD" | grep -Eq "$CODE_DELETE" || printf '%s' "$UNQUOTED" | grep -Eq "$CODE_DELETE"; then
            DESTRUCTIVE="this code deletes the home or the working directory recursively"
        fi
    fi
    return 0
}
judge_segments

# --- Verdict: hardened git, destructive actions, git push ---
if [ -n "$GIT_FOUND_DENY" ]; then
    if [ "$GIT_HARDENING" = true ]; then
        deny_reason "$GIT_FOUND_DENY (git hardening). Ask the user to run it themselves if it is really wanted."
    fi
    # Hardening off: a destructive action like the others.
    DESTRUCTIVE="$GIT_FOUND_DENY"
fi
if [ -n "$DESTRUCTIVE" ]; then
    if [ "$POLICY_MODE" = strict ]; then
        deny_reason "$DESTRUCTIVE (a destructive action; the strict policy refuses it). Ask the user to run it themselves if it is really wanted."
    fi
    GIT_FOUND_ASK="destructive action: $DESTRUCTIVE"
fi
if [ -n "$GIT_FOUND_ASK" ]; then
    _reason="$(printf '%s' "$GIT_FOUND_ASK" | tr -d '\000-\037')"
    _reason="${_reason//\\/\\\\}"
    _reason="${_reason//\"/\\\"}"
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"claude-guard: %s"}}\n' "$_reason"
fi

exit 0

