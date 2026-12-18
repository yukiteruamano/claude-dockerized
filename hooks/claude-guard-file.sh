#!/bin/bash -p
# claude-guard-file.sh - Claude Code PreToolUse hook
# (matcher: Read|Edit|MultiEdit|Write|NotebookEdit|Glob|Grep|LSP|Artifact|WebFetch|mcp__.*).
#
# The file tools are judged by what they read and write. Every other tool
# routed here (LSP, Artifact, MCP tools) is judged by the local paths in its
# input, wherever they are: a secret is never read through one of them, and a
# path outside the project handed to an MCP or Artifact tool is asked about.
# The strict policy asks about every write and every MCP or Artifact call.
#
# Native security enforcement for Claude Code (claude-guard). install.sh
# copies this file root-owned to /opt/claude-guard/, and the managed policy
# (/etc/claude-code/managed-settings.json) wires it from there; `install.sh
# check` verifies the installed copy byte for byte against the repo. Edit the
# repo copy (hooks/) and reinstall.
#
# Protocol: JSON via stdin, exit 2 + stderr blocks, exit 0 means no objection.
# Any other exit is a non-blocking error for Claude Code (the tool still
# runs), so every failure path here exits 2.
#
# The shebang is `bash -p`: privileged mode never sources $BASH_ENV/$ENV, which
# a project's settings `env` could otherwise point at a script that exits 0
# before this file runs. The managed policy also pins those variables empty.
#
# CLAUDE_GUARD_VERSION=20

set -u
# Fail closed on any exit that is neither an allow (0) nor a deny (2): a
# `set -u` error or a crash exits 1, which Claude Code treats as a
# non-blocking hook error and runs the tool anyway. An exit 0 is an allow only
# at the end of the judgment: one that comes from anywhere else (a sourced
# file that exits, a stray `exit`) is refused too.
VERDICT_REACHED=false
trap 'case $? in 0) [ "$VERDICT_REACHED" = true ] || { printf "Blocked by claude-guard security policy: the hook ended before its verdict\n" >&2; exit 2; } ;; 2) ;; *) exit 2 ;; esac' EXIT

HOOK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Trusted tool path (T-04): never the inherited PATH (see claude-guard-bash.sh).
TRUSTED_PATH="/usr/bin:/bin"
if [ -r "$HOOK_DIR/hook-path" ]; then
    IFS= read -r TRUSTED_PATH <"$HOOK_DIR/hook-path" || true
fi
export PATH="$TRUSTED_PATH"
# Nothing injected through settings `env` may reach the tools this hook spawns;
# python3 runs isolated (-I), never with the project on sys.path.
unset BASH_ENV ENV NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT \
    PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONSAFEPATH PYTHONUSERBASE

# Verdicts and the audit log (see guard-log.sh): the message names the rule,
# this hook's version and the line that refused (`file-v20:L412`).
GUARD_HOOK="file"
GUARD_VERSION=20
# shellcheck source=hooks/guard-log.sh
[ -r "$HOOK_DIR/guard-log.sh" ] && . "$HOOK_DIR/guard-log.sh" || {
    printf 'Blocked by claude-guard security policy: guard-log.sh is missing or unreadable\n' >&2
    exit 2
}
# Usage: deny_reason <reason> [rule]
deny_reason() {
    local rule="${2:-L${BASH_LINENO[0]}}"
    audit_log deny "$rule" "$1"
    printf 'Blocked by claude-guard security policy [%s-v%s:%s]: %s\n' "$GUARD_HOOK" "$GUARD_VERSION" "$rule" "$1" >&2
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

# Parse the payload into "key<TAB>value" lines:
#   tool   <tool_name>
#   write  1                       (the call writes: content/edits/new_source)
#   read   <path-like field>       (checked against the secret deny list)
#   target <path being written>    (checked against the write roots)
#   search <Grep/Glob root dir>    (refused when it would sweep secret stores)
#   glob   <Grep's glob>           (the files Grep reads: checked as a glob)
#   other  1                       (not a file tool: LSP, Artifact, an MCP tool)
# Grep's `pattern` is a content regex, not a path, so only Glob's is a target.
# Values with control characters are refused by the parsers (exit 3).
#
# LSP, Artifact, WebFetch, WebSearch and the MCP tools (`mcp__*`) have no
# known fields (any other name, or none, is judged as a file tool: fields it
# does not have are simply absent): every
# string of its input that is shaped like a local path is a `read` line,
# wherever it sits (`filePath`, `files[].path`, `uri`, nested objects). A
# value is a path when it starts like one (`/`, `~/`, `./`, `../`, `file://`,
# `$HOME`) or when its key says so (it ends in path, file, filename, uri, dir,
# directory, folder or cwd; not `profile`, `xpath`, `jsonpath`, `jmespath`)
# and the value is no other kind of URL nor a JSONPath (`$.data.key`). Text with
# control characters and values over 4096 characters are content (blanks and
# line ends around a value are dropped first: a server would trim them). More than
# 64 distinct paths in one call are refused (exit 3): nothing is waved through
# unjudged.
# shellcheck disable=SC2016 # jq program, not a shell expansion
JQ_PROG='
def s: if type == "string" then . else empty end;
def clean: if test("[\u0000-\u001f]") then error("control character") else . end;
def trimmed: if length <= 4352 then (sub("^[ \\t\\r\\n]+"; "") | sub("[ \\t\\r\\n]+$"; "")) else . end;
def shaped($k): (length > 0) and (length <= 4096) and (test("[\u0000-\u001f]") | not)
  and (test("^(/|~/|~$|\\./|\\.\\./|file://|\\$HOME|\\$\\{HOME\\})")
       or (($k | ascii_downcase | (test("(path|file|filename|uri|dir|directory|folder|cwd)$") and (test("(profile|xpath|jsonpath|jmespath)$") | not)))
           and (test("^[A-Za-z][A-Za-z0-9+.-]*://|^\\$([.\\[]|$)") | not)));
if type != "object" then error("not an object") else . end
| (.tool_name | if type == "string" then . else "" end) as $tool
| (.tool_input // {}) as $ti
| if ($ti | type) != "object" then error("tool_input") else . end
| "tool\t\($tool | clean)",
  (if ($tool | test("^(LSP|Artifact|WebFetch|WebSearch)$|^mcp__") | not) then
    (if ($ti.content | type) == "string" or ($ti.edits | type) == "array" or ($ti.new_source | type) == "string" then "write\t1" else empty end),
    ([$ti.file_path, $ti.notebook_path, $ti.path, $ti.glob, (if $tool == "Glob" then $ti.pattern else empty end)][] | s | clean | "read\t\(.)"),
    ([$ti.file_path, $ti.notebook_path][] | s | clean | "target\t\(.)"),
    (if $tool == "Grep" or $tool == "Glob" then ($ti.path | s | clean | "search\t\(.)") else empty end),
    (if $tool == "Grep" then ($ti.glob | s | clean | "glob\t\(.)") else empty end)
  else
    "other\t1",
    (if $tool == "WebFetch" then ($ti.url | s | clean | "url\t\(.)") else empty end),
    ([$ti | paths(type == "string") as $p | {k: ([$p[] | select(type == "string")] | last // ""), v: (getpath($p) | trimmed)}
      | select(.k as $k | .v | shaped($k)) | .v] | unique
      | if length > 64 then error("too many paths") else .[] end | "read\t\(.)"),
    (if $tool | test("^mcp__") then
      ([mv($ti; ($tool | test($XT; "i")); 0)] | unique) as $vals
      | if ($vals | length) > 512 or ([$vals[] | select(.exec)] | length) > 32 then error("too many values") else . end
      | $vals[]
      | if .exec then "exec\t\({tool_name: $tool, session_id: $sid, tool_input: {command: .value}} | tojson)"
        else "text\t\(.value | gsub("[\u0000-\u001f]"; " "))" end
     else empty end)
  end)
'
# The values of an MCP tool's input (Pi guard 22's unknownToolValues): every
# string, each marked `exec` when it may run (under a key in EXEC_KEYS, or
# anywhere in a tool whose name says it executes), except prose and payloads
# (DATA_KEYS, PAYLOAD_KEYS: a post's body, a thought, base64 data), which are
# never judged. A tool that executes runs its own top-level values, prose
# keys included. Keys are compared lower-cased without `_` and `-`.
MCP_DK='content contenthtml contentmarkdown rawcontent body bodyhtml html markdown text title excerpt summary description caption message comment note notes subject headline subtitle alt alttext thought thoughts thinking reasoning rationale explanation observation observations question answer feedback prompt instructions'
MCP_PK='contentbase64 filebase64 imagebase64 base64 data dataurl blob bytes filedata filecontent imagedata binary encoded sha256'
MCP_EK='command commands cmd cmds code script scripts args argv input stdin keys shell exec program expression expr function line lines interpreter run statement'
MCP_XT='(^|[^A-Za-z0-9])(exec\w*|execute\w*|shell|bash|sh|zsh|terminal|console|command|cmd|run\w*|process|script|eval\w*|ssh|docker|podman|kube\w*|tmux|repl|python|node|interpreter|sandbox)([^A-Za-z0-9]|$)'
# shellcheck disable=SC2016 # jq program, not a shell expansion
JQ_PROG='
def mv($v; $x; $d):
  if ($v | type) == "string" then {value: $v, exec: $x}
  elif ($v | type) == "array" then $v[] as $e | mv($e; $x; $d + 1)
  elif ($v | type) == "object" then
    $v | to_entries[] | (.key | ascii_downcase | gsub("[_-]"; "")) as $k | .value as $e
    | ((($e | type) == "string") or (($e | type) == "array" and all($e[]; type == "string"))) as $prose
    | if ($prose and any($PK | split(" ")[]; . == $k) and ($x | not))
         or ($prose and any($DK | split(" ")[]; . == $k) and (($x and $d == 0) | not)) then empty
      else mv($e; ($x or any($EK | split(" ")[]; . == $k)); $d + 1) end
  else empty end;
(.session_id | if type == "string" then .[0:120] else "" end) as $sid
| '"$JQ_PROG"
PY_PROG='import json,sys
def bad(): sys.exit(3)
try:
    d=json.load(sys.stdin)
except Exception:
    bad()
if not isinstance(d,dict): bad()
ti=d.get("tool_input") or {}
if not isinstance(ti,dict): bad()
tool=d.get("tool_name") if isinstance(d.get("tool_name"),str) else ""
def clean(v):
    if any(ord(c)<32 for c in v): bad()
    return v
out=["tool\t"+clean(tool)]
import re
if not re.match(r"^(LSP|Artifact|WebFetch|WebSearch)$|^mcp__",tool):
    if isinstance(ti.get("content"),str) or isinstance(ti.get("edits"),list) or isinstance(ti.get("new_source"),str):
        out.append("write\t1")
    fields=["file_path","notebook_path","path","glob"]+(["pattern"] if tool=="Glob" else [])
    for f in fields:
        if isinstance(ti.get(f),str): out.append("read\t"+clean(ti[f]))
    for f in ["file_path","notebook_path"]:
        if isinstance(ti.get(f),str): out.append("target\t"+clean(ti[f]))
    if tool in ("Grep","Glob") and isinstance(ti.get("path"),str): out.append("search\t"+clean(ti["path"]))
    if tool=="Grep" and isinstance(ti.get("glob"),str): out.append("glob\t"+clean(ti["glob"]))
else:
    PFX=re.compile(r"^(/|~/|~$|\./|\.\./|file://|\$HOME|\$\{HOME\})")
    KEY=re.compile(r"(path|file|filename|uri|dir|directory|folder|cwd)$")
    NOKEY=re.compile(r"(profile|xpath|jsonpath|jmespath)$")
    URL=re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://|^\$([.\[]|$)")
    acc=set()
    def walk(v,k):
        if isinstance(v,str):
            if len(v)<=4352: v=v.strip(" \t\r\n")
            if 0<len(v)<=4096 and not any(ord(c)<32 for c in v) and (PFX.match(v) or (KEY.search(k.lower()) and not NOKEY.search(k.lower()) and not URL.match(v))): acc.add(v)
        elif isinstance(v,dict):
            for kk,vv in v.items(): walk(vv,kk)
        elif isinstance(v,list):
            for vv in v: walk(vv,k)
    try:
        walk(ti,"")
    except RecursionError:
        bad()
    if len(acc)>64: bad()
    out.append("other\t1")
    if tool=="WebFetch" and isinstance(ti.get("url"),str): out.append("url\t"+clean(ti["url"]))
    out+=["read\t"+v for v in sorted(acc)]
    if tool.startswith("mcp__"):
        DK,PK,EK=(set(a.split()) for a in sys.argv[1:4])
        vals={}
        def mv(v,x,dp):
            if isinstance(v,str): vals[(v,x)]=1
            elif isinstance(v,list):
                for e in v: mv(e,x,dp+1)
            elif isinstance(v,dict):
                for k,e in v.items():
                    nk=k.lower().replace("_","").replace("-","")
                    prose=isinstance(e,str) or (isinstance(e,list) and all(isinstance(s,str) for s in e))
                    if (prose and nk in PK and not x) or (prose and nk in DK and not (x and dp==0)): continue
                    mv(e,x or nk in EK,dp+1)
        try:
            mv(ti,bool(re.search(sys.argv[4],tool,re.I|re.A)),0)
        except RecursionError:
            bad()
        if len(vals)>512 or sum(1 for _,x in vals if x)>32: bad()
        sid=d.get("session_id") if isinstance(d.get("session_id"),str) else ""
        for v,x in vals:
            if x: out.append("exec\t"+json.dumps({"tool_name":tool,"session_id":sid[:120],"tool_input":{"command":v}}))
            else: out.append("text\t"+re.sub(r"[\x00-\x1f]"," ",v))
print("\n".join(out))'
NODE_PROG='let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{
const bad=()=>process.exit(3);let d;try{d=JSON.parse(s)}catch{bad()}
if(!d||typeof d!=="object"||Array.isArray(d))bad();
const ti=d.tool_input??{};if(typeof ti!=="object"||Array.isArray(ti))bad();
const tool=typeof d.tool_name==="string"?d.tool_name:"";
const clean=v=>{if(/[\u0000-\u001f]/.test(v))bad();return v};
const out=["tool\t"+clean(tool)];
if(!/^(LSP|Artifact|WebFetch|WebSearch)$|^mcp__/.test(tool)){
if(typeof ti.content==="string"||Array.isArray(ti.edits)||typeof ti.new_source==="string")out.push("write\t1");
for(const f of ["file_path","notebook_path","path","glob",...(tool==="Glob"?["pattern"]:[])])if(typeof ti[f]==="string")out.push("read\t"+clean(ti[f]));
for(const f of ["file_path","notebook_path"])if(typeof ti[f]==="string")out.push("target\t"+clean(ti[f]));
if((tool==="Grep"||tool==="Glob")&&typeof ti.path==="string")out.push("search\t"+clean(ti.path));
if(tool==="Grep"&&typeof ti.glob==="string")out.push("glob\t"+clean(ti.glob));
}else{
const PFX=/^(\/|~\/|~$|\.\/|\.\.\/|file:\/\/|\$HOME|\$\{HOME\})/,KEY=/(path|file|filename|uri|dir|directory|folder|cwd)$/,NOKEY=/(profile|xpath|jsonpath|jmespath)$/,URL=/^[A-Za-z][A-Za-z0-9+.-]*:\/\/|^\$([.\[]|$)/;
const acc=new Set();
const walk=(v,k)=>{if(typeof v==="string"){if(v.length<=4352)v=v.replace(/^[ \t\r\n]+/,"").replace(/[ \t\r\n]+$/,"");if(v.length>0&&v.length<=4096&&!/[\u0000-\u001f]/.test(v)&&(PFX.test(v)||(KEY.test(k.toLowerCase())&&!NOKEY.test(k.toLowerCase())&&!URL.test(v))))acc.add(v)}else if(Array.isArray(v)){for(const x of v)walk(x,k)}else if(v&&typeof v==="object"){for(const[kk,x]of Object.entries(v))walk(x,kk)}};
try{walk(ti,"")}catch{bad()}
if(acc.size>64)bad();
out.push("other\t1");
if(tool==="WebFetch"&&typeof ti.url==="string")out.push("url\t"+clean(ti.url));
for(const v of [...acc].sort())out.push("read\t"+v);
if(tool.startsWith("mcp__")){
const [DK,PK,EK]=process.argv.slice(1,4).map(a=>new Set(a.split(" ")));const vals=new Map();
const mv=(v,x,dp)=>{if(typeof v==="string"){vals.set(JSON.stringify([v,x]),[v,x])}else if(Array.isArray(v)){for(const e of v)mv(e,x,dp+1)}else if(v&&typeof v==="object"){for(const[k,e]of Object.entries(v)){const nk=k.toLowerCase().replace(/[_-]/g,"");const prose=typeof e==="string"||(Array.isArray(e)&&e.every(s=>typeof s==="string"));if((prose&&PK.has(nk)&&!x)||(prose&&DK.has(nk)&&!(x&&dp===0)))continue;mv(e,x||EK.has(nk),dp+1)}}};
try{mv(ti,new RegExp(process.argv[4],"i").test(tool),0)}catch{bad()}
const list=[...vals.values()];if(list.length>512||list.filter(([,x])=>x).length>32)bad();
const sid=typeof d.session_id==="string"?d.session_id.slice(0,120):"";
for(const[v,x]of list)out.push(x?"exec\t"+JSON.stringify({tool_name:tool,session_id:sid,tool_input:{command:v}}):"text\t"+v.replace(/[\u0000-\u001f]/g," "));
}
}
console.log(out.join("\n"))})'

parse_payload() {
    if command -v jq >/dev/null 2>&1; then
        jq -r --arg DK "$MCP_DK" --arg PK "$MCP_PK" --arg EK "$MCP_EK" --arg XT "$MCP_XT" "$JQ_PROG" 2>/dev/null <<<"$INPUT" || return 3
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -I -c "$PY_PROG" "$MCP_DK" "$MCP_PK" "$MCP_EK" "$MCP_XT" 2>/dev/null <<<"$INPUT" || return 3
        return 0
    fi
    if command -v node >/dev/null 2>&1; then
        node -e "$NODE_PROG" "$MCP_DK" "$MCP_PK" "$MCP_EK" "$MCP_XT" 2>/dev/null <<<"$INPUT" || return 3
        return 0
    fi
    return 4
}

PARSED="$(parse_payload)"
case $? in
0) ;;
4) deny_reason "no JSON parser (jq, python3 or node) on the trusted path" ;;
*) deny_reason "unparseable hook payload" ;;
esac

# Every parser prints a "tool" line first; anything else means the payload was
# not understood (e.g. a jq filter that produced nothing), so refuse it.
case "$PARSED" in
tool$'\t'*) ;;
*) deny_reason "unparseable hook payload" ;;
esac

# Usage: host_side <absolute path>: the host's root as a toolbox sees it, or
# the runtime directories of the host session (sockets, keyrings) (T-38).
host_side() {
    case "$1" in /run/host | /run/host/* | /run/user | /run/user/* | /var/run/user | /var/run/user/*) return 0 ;; esac
    return 1
}

TOOL="" WRITES=false OTHER=false
READS=() TARGETS=() SEARCHES=() GLOBS=() URLS=() EXECS=() TEXTS=()
while IFS=$'\t' read -r key value; do
    # A trailing slash names the same file to the name rules (`~/.npmrc/`,
    # `.netrc//`): they judge the last component and anchor at its end.
    case "$key:$value" in
    read:?*/ | target:?*/)
        value="${value%"${value##*[!/]}"}"
        [ -n "$value" ] || value=/
        ;;
    esac
    case "$key" in
    tool) TOOL="$value" ;;
    write) WRITES=true ;;
    other) OTHER=true ;;
    read) [ -n "$value" ] && READS+=("$value") ;;
    target) [ -n "$value" ] && TARGETS+=("$value") ;;
    search) [ -n "$value" ] && SEARCHES+=("$value") ;;
    glob) [ -n "$value" ] && GLOBS+=("$value") ;;
    url) [ -n "$value" ] && URLS+=("$value") ;;
    exec) EXECS+=("$value") ;;
    text) [ -n "$value" ] && TEXTS+=("$value") ;;
    esac
done <<<"$PARSED"

# WebFetch to a cloud metadata service (T-38): instance credentials. The
# managed policy denies the plain hosts; the hook also knows their other
# spellings: any link-local address, the metadata host names, and an IPv4
# address written as one number, in hex or octal, or IPv4-mapped.
for url in "${URLS[@]}"; do
    host="${url#*://}"
    host="${host%%[/?#]*}"
    host="${host##*@}"
    host="${host,,}"
    case "$host" in
    \[*\]*)
        host="${host%%]*}"
        host="${host#\[}"
        ;;
    *:*) host="${host%:*}" ;;
    esac
    host="${host%.}"
    _numeric=false
    [[ "$host" =~ ^[0-9a-fx.]+$ ]] && [[ "$host" =~ ^(0x[0-9a-f]+|[0-9]+)$ || "$host" =~ (^|\.)(0x[0-9a-f]*|0[0-9]+)(\.|$) || "$host" =~ ^169\.[0-9]+$ ]] && _numeric=true
    if [ "$_numeric" = true ] || [[ "$host" =~ ^169\.254 || "$host" =~ ^(metadata|metadata\.google\.internal|metadata\.goog|instance-data(\.ec2\.internal)?)$ ||
        "$host" =~ ^fd00:ec2: || "$host" =~ ^::ffff:(a9fe:|169\.254\.) || "$host" =~ ^100\.100\.100\.200$ ]]; then
        deny_reason "WebFetch to a cloud metadata service ($host) hands out the instance's credentials" metadata-fetch
    fi
done

case "$TOOL" in
Edit | MultiEdit | Write | NotebookEdit) WRITES=true ;;
esac
# What the audit log shows of the call: the tool and the paths it names.
AUDIT_INPUT="$TOOL"
_seen=$'\n'
for _v in "${TARGETS[@]}" "${READS[@]}" "${SEARCHES[@]}" "${GLOBS[@]}"; do
    case "$_seen" in *$'\n'"$_v"$'\n'*) continue ;; esac
    _seen+="$_v"$'\n'
    AUDIT_INPUT+=" $_v"
done

deny_read() {
    deny_reason "refusing to read $1" "L${BASH_LINENO[0]}"
}

deny_write() {
    deny_reason "write outside project directory: $1" "L${BASH_LINENO[0]}"
}

# Questions are collected and answered once, at the end (the first leads).
# Usage: ask_later <rule> <reason>
ASK_RULE=""
ASK_REASON=""
ask_later() {
    if [ -z "$ASK_RULE" ]; then
        ASK_RULE="$1" ASK_REASON="$2"
    else
        case "; $ASK_REASON; " in *"; also: $2; "* | *"; $2; "*) return 0 ;; esac
        [ "$ASK_REASON" = "$2" ] || ASK_REASON="$ASK_REASON; also: $2"
    fi
}
# Usage: finish: answer (a collected question, or the strict policy's) and end.
finish() {
    if [ -n "$ASK_RULE" ]; then
        ask "$ASK_RULE" "$ASK_REASON"
    elif [ "$POLICY_MODE" = strict ]; then
        # Strict: nothing changes and nothing leaves unseen. Reads stay free
        # (the secret rules above have judged them); a write, an Artifact or
        # an MCP call is the user's call, one by one.
        if [ "$WRITES" = true ]; then
            [ "${OWN_STATE_ONLY:-false}" = true ] ||
                ask "" "strict policy: every write to the project needs your confirmation"
        elif [ "$OTHER" = true ] && [ "$TOOL" != LSP ]; then
            ask "" "strict policy: every $TOOL call needs your confirmation"
        fi
    fi
    VERDICT_REACHED=true
    exit 0
}

# Collapse ".", ".." and duplicate slashes without touching the filesystem.
lexical_path() {
    local p="$1" abs="" out="" part
    case "$p" in /*) abs=1 ;; esac
    # collapse duplicate slashes
    p="$(printf '%s' "$p" | tr -s '/')"
    local IFS='/'
    # shellcheck disable=SC2162
    for part in $p; do
        case "$part" in
        ""|.) continue ;;
        ..) out="${out%/*}" ;;
        *) out="$out/$part" ;;
        esac
    done
    [ -z "$out" ] && out="/"
    [ -z "$abs" ] && out="${out#/}"
    printf '%s' "$out"
}

# --- Secret reads (literal path + symlink-resolved target) ---
# Credential stores (T-10): OAuth store, git/pypi creds, netrc, docker/gh/kube/gcloud.
# Case-insensitive (grep -i below): SERVER.KEY or .PEM exports are the same secrets.
# (Dotenv files, `credentials`, key-like names and .npmrc are judged by name in
# check_deny_read: their templates, source files and the project's own .npmrc
# are ordinary files.)
DENY_RE='\.pem$|\.key$|(^|/)auth\.json$|(^|/)id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)$|(^|/)\.ssh(/|$)''|(^|/)\.mcp-auth(/|$)|(^|/)\.credentials(\.|$)|(^|/)private-keys-v1\.d(/|$)|(^|/)\.gitconfig$|(^|/)\.(netrc|git-credentials|pypirc)$|(^|/)\.docker/config\.json$|(^|/)gh/hosts\.yml$|(^|/)\.kube/config$|(^|/)\.config/gcloud(/|$)|(^|/)\.pgpass$|(^|/)\.aws(/|$)|\.(p12|pfx|jks)$|(^|/)\.(bash|zsh)_history$|(^|/)\.claude\.json$|^/proc/.*/environ$'
# Desktop secret stores of a host or toolbox install (T-38): the login keyring,
# pass, browser profiles (saved logins, cookies, key databases).
DENY_RE="$DENY_RE"'|(^|/)\.local/share/keyrings(/|$)|(^|/)\.password-store(/|$)|(^|/)\.mozilla(/|$)|(^|/)\.config/(google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|opera)(/|$)'
# ... flatpak apps keep their data, browser profiles included (Chrome, Brave,
# Edge, LibreWolf, ...), under ~/.var/app; other Firefox forks; GnuPG.
DENY_RE="$DENY_RE"'|(^|/)\.var/app(/|$)|(^|/)\.(librewolf|waterfox|thunderbird)(/|$)|(^|/)\.gnupg(/|$)'
# ... the shell and REPL histories (commands typed with tokens in them), and
# the guard's audit log (the user's, read with `claude-guarded --audit`).
DENY_RE="$DENY_RE"'|(^|/)\.(python|node_repl|psql|mysql|sqlite|rediscli|irb)_history$|(^|/)\.local/share/fish/fish_history$|(^|/)\.local/state/claude-guard(/|$)'

# Source, test and documentation files named after a secret are code about it
# (`credentials.ts`); `enc` is an encrypted store (credentials.yml.enc).
CODE_EXTS='ts|tsx|mts|cts|js|jsx|mjs|cjs|py|pyi|rb|go|rs|java|kt|kts|swift|c|h|cc|cpp|cxx|hpp|cs|php|md|mdx|rst|adoc|html|htm|css|scss|sass|less|vue|svelte|astro|sql|ex|exs|erl|hs|lua|dart|scala|clj|test|spec|stories|d|snap|enc'
# Ordinary words ending in "key" are not key material (`docs/hotkey`).
SAFE_KEY_WORDS='monkey|donkey|turkey|hockey|jockey|whiskey|lackey|hotkey|turnkey|lowkey|smokey|pokey|hokey|mickey|malarkey'

# What marks a template of a secret file: placeholders, checked into the
# repository (.env.example, .env.local.sample, credentials.example.yml).
DOTENV_TEMPLATES='example|sample|template|dist|defaults'
# Usage: dotenv_name <base name>: a dotenv file (.env, or .env with a suffix
# after `.`, `-` or `_`: .env.local, .env-prod, .env_local), not one of its
# templates (a suffix part that says example, sample, template, dist or
# defaults: .env.example, .env.local.sample) nor a longer word (direnv's
# .envrc, .envoy.yaml). The bash hook (is_dotenv) and the launcher's masks use
# the same definition.
dotenv_name() {
    local b="${1,,}" suf
    case "$b" in
    .env) return 0 ;;
    .env[._-]*)
        suf="${b#.env}"
        case "${suf//[-_]/.}." in
        *.example.* | *.sample.* | *.template.* | *.dist.* | *.defaults.*) return 1 ;;
        esac
        return 0
        ;;
    esac
    # A name ending in .env (prod.env, staging.env, .prod.env, a glob such as
    # *.env or pro[d].env: Pi guard 22's ENV_FILE_NAME), not a template of
    # one (example.env, prod.sample.env). A path handed to a file tool is a
    # file, `deploy/process.env` too.
    if [[ "$b" =~ $ENV_NAME_RE ]]; then
        [[ "${b%.env}" =~ (^|[._-])($DOTENV_TEMPLATES)([._-]|$) ]] && return 1
        return 0
    fi
    return 1
}
ENV_STEM_RE='[][a-z0-9_*?-]+'
ENV_NAME_RE="^\\.?${ENV_STEM_RE}(\\.${ENV_STEM_RE})*\\.env\$"

check_deny_read() {
    local p="$1" base="${1##*/}" lc tail
    lc="${base,,}"
    # Exemptions look at the final path component only (T-08): a directory that
    # merely contains one of these names must not whitelist what is inside it.
    case "$base" in
    *.pub | authorized_keys) return 1 ;;
    esac
    # public-keys.d/ holds public material, unless the file itself is a secret
    case "$p" in
    */public-keys.d/*) printf '%s' "$base" | grep -Eiq "$DENY_RE" || return 1 ;;
    esac
    printf '%s' "$p" | grep -Eiq "$DENY_RE" && return 0
    dotenv_name "$base" && return 0
    # `credentials` unless it is a source or doc file (credentials.ts).
    # A template of it (credentials.example.yml) holds placeholders.
    if [[ "$lc" =~ ^credentials((\.[a-z0-9_-]+)*)$ ]]; then
        tail="${BASH_REMATCH[1]}"
        if [[ ! "$tail" =~ \.($DOTENV_TEMPLATES)(\.|$) ]]; then
            [[ "$tail" =~ ^(\.[a-z0-9_-]+)*\.($CODE_EXTS)$ ]] || return 0
        fi
    fi
    # Key-like names (deploy_key, api-key, mykey): never an ordinary word.
    if [[ "$lc" =~ ^[a-z0-9._-]*key$ ]]; then
        [[ "$lc" =~ ^($SAFE_KEY_WORDS)$ ]] || return 0
    fi
    [[ "$lc" =~ ^[a-z0-9._-]*(_key|-key|_priv)$ ]] && return 0
    return 1
}


# --- Path forms ---
# Claude Code expands a leading `~` itself, so `~/.bashrc` is the home's
# .bashrc, never "<project>/~/.bashrc". The homes are the hook's $HOME plus
# every absolute path listed in ./homes (root-owned, written by install.sh,
# T-38): settings `env` could move $HOME, and in a toolbox $HOME is the
# toolbox's own home while the real one stays mounted and reachable.
HOMES=()
# The session's own home (in a toolbox, the toolbox home): the only one whose
# Claude Code state the file tools may write. The other homes are only ever
# protected, never written.
SESSION_HOME=""
case "${HOME:-}" in
/?*) HOMES+=("${HOME%/}") && SESSION_HOME="${HOME%/}" ;;
esac
# The homes install.sh recorded (root-owned): the only ones that may exempt a
# project nested in another home's dot-directory (nested_home_holds), never
# a $HOME the session's settings could move.
INSTALLED_HOMES=()
if [ -r "$HOOK_DIR/homes" ]; then
    while IFS= read -r _home || [ -n "$_home" ]; do
        # Compared with normalized paths: `/home//me/` is /home/me.
        case "$_home" in
        /?*)
            HOMES+=("$(lexical_path "$_home")")
            INSTALLED_HOMES+=("$(lexical_path "$_home")")
            ;;
        esac
    done <"$HOOK_DIR/homes"
fi
# No home at all: "~" still has to expand to something the write confinement
# refuses, never to nothing (an empty expansion would skip every check).
[ "${#HOMES[@]}" -gt 0 ] || HOMES=(/nonexistent/claude-guard-no-home)

# Print every absolute spelling of a path, one per line: "~", "~/x", "~user/x"
# and a leading $HOME/${HOME} are expanded, other relative paths are joined to
# the project directory (relative means "inside the project", whatever the
# hook's cwd is). Spellings a tool may resolve further (a leading `@` of a
# file mention, a `file://` URL, percent-decoded) are also judged where they
# land, so `@.env`, `@~/.bashrc` or `file:///…/%2egit/config` cannot slip
# past (Pi's guard 16: its tools read paths that way).
absolute_forms() {
    local p="$1" rest home url
    case "$p" in
    @?*) absolute_forms "${p#@}" ;;
    file://*)
        url="${p#file://}"
        url="${url#localhost}"
        if [[ "$url" == /* ]]; then
            # %XX decoded (printf %b on \xXX); a literal backslash stays one.
            url="${url//\\/\\\\}"
            url="$(printf '%b' "${url//%/\\x}" | tr -d '\000-\037')"
            printf '%s\n' "$url"
        fi
        ;;
    esac
    # shellcheck disable=SC2088,SC2016 # literal ~ and $HOME spellings, matched on purpose
    case "$p" in
    "~" | "~/"* | '$HOME' | '$HOME/'* | '${HOME}' | '${HOME}/'*)
        rest="${p#\~}"
        rest="${rest#\$HOME}"
        rest="${rest#\$\{HOME\}}"
        for home in "${HOMES[@]}"; do printf '%s%s\n' "$home" "$rest"; done
        ;;
    "~"*)
        rest="${p#\~}"
        printf '/home/%s\n' "$rest"
        ;;
    /*) printf '%s\n' "$p" ;;
    *) printf '%s/%s\n' "$BASE" "$p" ;;
    esac
}

# The project directory must be a real, absolute project path: unset, relative,
# "/", the home (or an ancestor of it), a credential or tool dir in the home and
# system directories are refused, so a forged CLAUDE_PROJECT_DIR cannot widen
# the write roots. Prints the problem, nothing when the path is usable.
# Usage: nested_home_holds <path> <dot-dir>: true when a home install.sh
# recorded lies inside the dot-dir and holds the path (not the home itself).
nested_home_holds() {
    local h
    for h in "${INSTALLED_HOMES[@]}"; do
        [[ "$h" == "$2/"* && "$1" == "$h/"* ]] && return 0
    done
    return 1
}
project_dir_problem() {
    local p="$1" home d
    case "$p" in
    /*) ;;
    *) printf 'CLAUDE_PROJECT_DIR is not set or not absolute'; return 0 ;;
    esac
    p="$(lexical_path "$p")"
    if [ "$p" = "/" ]; then printf 'the project directory is /'; return 0; fi
    for home in "${HOMES[@]}"; do
        if [ "$p" = "$home" ] || [[ "$home" == "$p/"* ]]; then
            printf 'the project directory %s is the home or contains it' "$p"
            return 0
        fi
        for d in .claude .config .local .cache .ssh .gnupg .mcp-auth .aws .kube .docker; do
            if [ "$p" = "$home/$d" ] || [[ "$p" == "$home/$d/"* ]]; then
                # A toolbox home kept in a dot-directory of the host home
                # (~/.local/share/toolbox-homes/dev): a project under it is
                # judged by that home's own list.
                nested_home_holds "$p" "$home/$d" && continue
                printf 'the project directory %s is inside %s' "$p" "$home/$d"
                return 0
            fi
        done
    done
    case "$p" in
    /proc | /proc/* | /sys | /sys/* | /dev | /dev/* | /etc | /etc/* | /usr | /usr/* | /bin | /bin/* | /sbin | /sbin/* | /lib | /lib/* | /lib64 | /lib64/* | /boot | /boot/* | /root | /root/* | /run | /run/*)
        printf 'the project directory %s is a system directory' "$p"
        ;;
    esac
    return 0
}

PROJECT_PROBLEM="$(project_dir_problem "${CLAUDE_PROJECT_DIR:-}")"
if [ -z "$PROJECT_PROBLEM" ] && command -v realpath >/dev/null 2>&1; then
    PROJECT_REAL="$(realpath -m "$CLAUDE_PROJECT_DIR" 2>/dev/null || true)"
    PROJECT_PROBLEM="$(project_dir_problem "$PROJECT_REAL")"
fi
# Relative read paths still need a base when the project dir is unusable; the
# read checks only ever deny, so the cwd is a safe fallback there.
if [ -z "$PROJECT_PROBLEM" ]; then BASE="$CLAUDE_PROJECT_DIR"; else BASE="$PWD"; fi

# Write creates or replaces a file without reading it (the write confinement
# below still applies; an existing dotenv file overwritten is asked about).
[ "$TOOL" = Write ] && READS=()
# Glob lists names: `*.pem` asks where the certificates are and reads none of
# them. A named secret (`**/.env`, `id_rsa`) stays refused.
if [ "$TOOL" = Glob ]; then
    _reads=()
    for _r in "${READS[@]}"; do
        [[ "${_r,,}" =~ (^|/)\*+\.(pem|key)$ ]] || _reads+=("$_r")
    done
    READS=("${_reads[@]}")
fi
# Grep's glob is judged as a glob below (the secrets it can select), not as
# the name it spells (`.env.*example` selects templates only).
if [ "$TOOL" = Grep ] && [ "${#GLOBS[@]}" -gt 0 ]; then
    _reads=()
    for _r in "${READS[@]}"; do
        _g=false
        for _x in "${GLOBS[@]}"; do [ "$_r" = "$_x" ] && _g=true; done
        [ "$_g" = true ] || _reads+=("$_r")
    done
    READS=("${_reads[@]}")
fi
for target in "${READS[@]}"; do
    # A tool that is not a file tool (an MCP server's API, Artifact) may name
    # a route that only looks like a path: `/v1/users/42/credentials`. An
    # absolute path whose first directory does not exist on this machine
    # names no file here, and nothing can be created in / without root. A
    # path from the home (`~/`, `$HOME`), a relative one (the server's own
    # directory may be anywhere) and a file:// URL are judged as always.
    if [ "$OTHER" = true ] && [[ "$target" == /* ]]; then
        _top="$(lexical_path "$target")"
        _top="${_top#/}"
        _top="/${_top%%/*}"
        [ "$_top" = / ] || [ -e "$_top" ] || continue
    fi
    check_deny_read "$target" && deny_read "$target"
    while IFS= read -r abs_target; do
        check_deny_read "$abs_target" && deny_read "$target"
        LEX="$(lexical_path "$abs_target")"
        check_deny_read "$LEX" && deny_read "$target"
        host_side "$LEX" && deny_read "$target (the host's side of the toolbox)"
        if command -v realpath >/dev/null 2>&1; then
            REAL="$(realpath -m "$abs_target" 2>/dev/null || true)"
            if [ -n "$REAL" ] && check_deny_read "$REAL"; then deny_read "$target"; fi
            # A toolbox links /etc/hosts, resolv.conf, host.conf and localtime
            # to the host's copy: by their /etc name they are no way in.
            if [ -n "$REAL" ] && host_side "$REAL" && ! [[ "$LEX" =~ ^/etc/[[:alnum:]_.-]+$ && "$REAL" == "/run/host$LEX" ]]; then
                deny_read "$target (the host's side of the toolbox)"
            fi
        fi
    done < <(absolute_forms "$target")
done

# --- Grep's glob (T-10, T-26) ---
# Grep passes `glob` to `rg --glob`, which picks the files it reads (and
# overrides .gitignore): a glob that can only select a secret (`.env*`,
# `*credentials*`, `*_key`, `id_*`, `{src/*.ts,.env}`) reads it. Aimed only,
# as in the bash hook: the glob keeps literal text of the name (two
# characters in a row) or has no `*`, so `*.json` and `*.{ts,tsx}` stay
# ordinary. `!glob` excludes and selects nothing.
GLOB_SECRET_PROBES=(.env:.env .env.local:.env .env.production:.env .env-prod:.env .env_local:.env prod.env:.env
    auth.json:auth .credentials.json:.credentials
    .netrc:.netrc .git-credentials:.git-credentials .npmrc:.npmrc .pgpass:.pgpass .pypirc:.pypirc
    .gitconfig:.gitconfig .claude.json:.claude .bash_history:_history .zsh_history:_history
    id_rsa:id_rsa_dsa_ecdsa_ed25519 id_dsa:id_rsa_dsa_ecdsa_ed25519 id_ecdsa:id_rsa_dsa_ecdsa_ed25519
    id_ed25519:id_rsa_dsa_ecdsa_ed25519 id_eddsa:id_rsa_dsa_ecdsa_ed25519)
GLOB_SECRET_SUFFIXES=(.pem:.pem .key:.key .p12:.p12 .pfx:.pfx .jks:.jks _key:_key -key:-key _priv:_priv key:key)
for _ext in "" .json .yml .yaml .toml .ini .txt .xml .csv .conf .cfg; do
    GLOB_SECRET_PROBES+=("credentials$_ext:credentials")
done

# Usage: glob_aimed <glob> <core> (see the bash hook).
glob_aimed() {
    local run i lc core="${2,,}"
    case "$1" in *'*'*) ;; *) return 0 ;; esac
    lc="$(printf '%s' "${1,,}" | sed -E 's/\[[^]]*\]?/\x01/g')"
    while IFS= read -r run || [ -n "$run" ]; do
        for ((i = 0; i + 2 <= ${#run}; i++)); do
            [[ "$core" == *"${run:i:2}"* ]] && return 0
        done
    done < <(printf '%s' "$lc" | tr '*?\001' '\n\n\n')
    return 1
}
# Usage: glob_can_end_with <glob> <suffix> (see the bash hook).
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
# Usage: expand_braces <glob>: one word per line, `{a,b}` expanded (innermost
# first, at most 64 words).
expand_braces() {
    local -a todo=("$1") out=()
    local w pre body post alt
    local -a alts
    while [ "${#todo[@]}" -gt 0 ] && [ "${#out[@]}" -lt 64 ]; do
        w="${todo[-1]}"
        unset 'todo[-1]'
        if [[ "$w" =~ ^(.*)\{([^{}]*,[^{}]*)\}(.*)$ ]]; then
            pre="${BASH_REMATCH[1]}" body="${BASH_REMATCH[2]}" post="${BASH_REMATCH[3]}"
            IFS=, read -r -a alts <<<"$body,"
            for alt in "${alts[@]}"; do todo+=("$pre$alt$post"); done
        else
            out+=("$w")
        fi
    done
    printf '%s\n' "${out[@]}"
}
# Usage: glob_reads_secret <glob>: prints the secret it selects; fails when none.
glob_reads_secret() {
    local word base entry name core
    while IFS= read -r word; do
        for word in $word; do
            case "$word" in '!'*) continue ;; esac
            base="${word##*/}"
            # A literal name is judged as a name; a glob by the secrets it can
            # select (`.env.*example` selects only templates, `.env.*` a
            # .env.local too).
            case "$base" in
            *[][?*]*) ;;
            *)
                check_deny_read "$word" && printf '%s' "$word" && return 0
                continue
                ;;
            esac
            [ "${#base}" -le 128 ] || continue
            case "$base" in *[\(\)\|]*) continue ;; esac
            base="${base,,}"
            for entry in "${GLOB_SECRET_PROBES[@]}"; do
                name="${entry%:*}" core="${entry##*:}"
                # shellcheck disable=SC2053 # the glob is matched as a pattern on purpose
                [[ "$name" == $base ]] && glob_aimed "$base" "$core" && printf '%s' "$name" && return 0
            done
            for entry in "${GLOB_SECRET_SUFFIXES[@]}"; do
                name="${entry%:*}" core="${entry##*:}"
                glob_can_end_with "$base" "$name" && glob_aimed "$base" "$core" && printf '*%s' "$name" && return 0
            done
        done
    done < <(expand_braces "$1")
    return 1
}
for target in "${GLOBS[@]}"; do
    _hit="$(set -f && glob_reads_secret "$target")" && deny_read "$target (the Grep glob selects $_hit)"
done

# --- Recursive search roots (Grep/Glob) ---
# Read-deny only sees the path a tool names, but a recursive search over a
# directory reads every file below it. Refuse roots that are, or contain, the
# credential stores, and the kernel trees (/proc/<pid>/environ holds the
# session's credentials); searching a project directory stays allowed.
in_project() {
    local c="$1" r
    [ -z "$PROJECT_PROBLEM" ] || return 1
    for r in "$(lexical_path "$CLAUDE_PROJECT_DIR")" "${PROJECT_REAL:-}"; do
        [ -n "$r" ] || continue
        if [ "$c" = "$r" ] || [[ "$c" == "$r/"* ]]; then return 0; fi
    done
    return 1
}

# An .npmrc is the project's own (pnpm/npm settings) only when the path as
# written and where it really lands are both inside the project; the home's
# holds registry tokens.
for target in "${READS[@]}"; do
    [[ "${target##*/}" =~ ^\.[Nn][Pp][Mm][Rr][Cc]$ ]] || continue
    case "$target" in "~"*) deny_read "$target" ;; esac
    while IFS= read -r abs_target; do
        in_project "$(lexical_path "$abs_target")" || deny_read "$target"
        if command -v realpath >/dev/null 2>&1; then
            REAL="$(realpath -m "$abs_target" 2>/dev/null || true)"
            [ -n "$REAL" ] && ! in_project "$REAL" && deny_read "$target"
        fi
    done < <(absolute_forms "$target")
done

search_root_too_broad() {
    local p="$1" home rest
    [ "$p" = "/" ] && return 0
    case "$p" in
    /proc | /proc/* | /sys | /sys/* | /dev | /dev/*) return 0 ;;
    # the host filesystem of a toolbox and the runtime dirs (sockets, keyrings)
    /run | /run/host | /run/host/* | /run/user | /run/user/* | /var/run | /var/run/*) return 0 ;;
    esac
    in_project "$p" && return 1
    for home in "${HOMES[@]}"; do
        # the home itself and every ancestor of it
        if [ "$p" = "$home" ] || [[ "$home" == "${p%/}/"* ]]; then return 0; fi
        # inside a home: every dot dir (config, caches, credential stores) and
        # every direct child (~/GIT holds every other repo's .env); a deeper
        # directory such as another checkout stays searchable
        if [[ "$p" == "$home/"* ]]; then
            rest="${p#"$home"/}"
            case "$rest" in
            .* | */.*) return 0 ;;
            */*) ;;
            *) return 0 ;;
            esac
        fi
    done
    return 1
}

for target in "${SEARCHES[@]}"; do
    while IFS= read -r abs_target; do
        ROOT="$(lexical_path "$abs_target")"
        search_root_too_broad "$ROOT" && deny_read "$target (recursive search over secret stores)"
        if command -v realpath >/dev/null 2>&1; then
            REAL="$(realpath -m "$abs_target" 2>/dev/null || true)"
            [ -n "$REAL" ] && search_root_too_broad "$REAL" && deny_read "$target (recursive search over secret stores)"
        fi
    done < <(absolute_forms "$target")
done

# --- Write confinement (every tool that writes) ---
# A plain read ends here; so does LSP, which only reads (definitions and
# references also live in the toolchain's own directories).
[ "$WRITES" = true ] || [ "$OTHER" = true ] || finish
[ "$OTHER" = true ] && [ "$TOOL" = LSP ] && finish
if [ "$WRITES" = true ]; then
    [ "${#TARGETS[@]}" -gt 0 ] || deny_reason "write without a target path"
fi

# Roots: the project dir + approved scratch. Never "/", never the home, never
# the hook's cwd: without a usable CLAUDE_PROJECT_DIR only the scratch dir is
# writable (fail closed).
ROOTS=(/tmp/claude)
if [ -z "$PROJECT_PROBLEM" ]; then
    ROOTS+=("$(lexical_path "$CLAUDE_PROJECT_DIR")")
    [ -n "${PROJECT_REAL:-}" ] && ROOTS+=("$PROJECT_REAL")
fi
# Claude Code's per-user temp root (/tmp/claude-<uid>: the session scratchpad,
# where artifacts and other scratch files are written, and task outputs).
# Taken from the uid, never from the environment (settings `env` could point
# it anywhere), and only while it is a real directory owned by this user, so
# another account cannot pre-create it (T-17).
_uid="$(id -u 2>/dev/null || true)"
case "$_uid" in
'' | *[!0-9]*) ;;
*)
    _scratch="/tmp/claude-$_uid"
    if [ -d "$_scratch" ] && [ ! -L "$_scratch" ] &&
        [ "$(stat -c '%u' "$_scratch" 2>/dev/null)" = "$_uid" ]; then
        ROOTS+=("$_scratch")
    fi
    ;;
esac

# Claude Code state the file tools may write: plan mode's plan files
# (~/.claude/plans/*.md), auto memory (~/.claude/projects/<project>/memory/*.md)
# and the user's settings.json (writable unless the strict policy protects it,
# see is_protected). Markdown only for the state paths, one project segment,
# nothing else in ~/.claude (settings.local.json, skills, agents, commands,
# CLAUDE.md stay refused: they change what later sessions run, T-03/T-05).
# Auto memory directory names: the project dir (and the git checkout holding
# it) with every non-alphanumeric character turned into "-".
MEMORY_SEGS=()
if [ -z "$PROJECT_PROBLEM" ]; then
    for _d in "$(lexical_path "$CLAUDE_PROJECT_DIR")" "${PROJECT_REAL:-}"; do
        [ -n "$_d" ] || continue
        MEMORY_SEGS+=("${_d//[^[:alnum:]]/-}")
        while [ -n "$_d" ] && [ "$_d" != / ]; do
            if [ -e "$_d/.git" ]; then MEMORY_SEGS+=("${_d//[^[:alnum:]]/-}") && break; fi
            _d="${_d%/*}"
        done
    done
fi
SESSION_HOMES=()
if [ -n "$SESSION_HOME" ]; then
    SESSION_HOMES+=("$SESSION_HOME")
    _r="$(realpath -m "$SESSION_HOME" 2>/dev/null || true)"
    [ -n "$_r" ] && [ "$_r" != "$SESSION_HOME" ] && SESSION_HOMES+=("$_r")
fi

is_claude_state() {
    local c="$1" home rest seg s ok
    [ "${#SESSION_HOMES[@]}" -gt 0 ] || return 1
    for home in "${SESSION_HOMES[@]}"; do
        rest="${c#"$home"/.claude/}"
        [ "$rest" != "$c" ] || continue
        # The user's settings are writable unless strict protects them (the
        # is_protected check below refuses them there).
        if [ "$rest" = settings.json ]; then return 0; fi
        case "$rest" in *.md) ;; *) continue ;; esac
        case "$rest" in
        plans/*)
            rest="${rest#plans/}"
            case "$rest" in */*) ;; ?*) return 0 ;; esac
            ;;
        projects/*/memory/*)
            rest="${rest#projects/}"
            seg="${rest%%/*}"
            rest="${rest#"$seg"/memory/}"
            case "$seg" in '' | . | ..) continue ;; esac
            # this project's memory only, never another project's (its
            # MEMORY.md is loaded by every later session there)
            ok=false
            for s in "${MEMORY_SEGS[@]}"; do [ "$seg" = "$s" ] && ok=true; done
            [ "$ok" = true ] || continue
            case "$rest" in */* | '') ;; *) return 0 ;; esac
            ;;
        esac
    done
    return 1
}

is_inside() {
    local c="$1" r
    for r in "${ROOTS[@]}"; do
        if [ "$c" = "$r" ] || [[ "$c" == "$r/"* ]]; then return 0; fi
    done
    is_claude_state "$c"
}
# Claude Code's own working files: the scratch directories, plan files and
# auto memory. The strict policy does not ask about them (plan mode and the
# scratchpad keep working); it asks about what changes the project.
is_own_state() {
    local c="$1" r
    for r in /tmp/claude "${_scratch:-}"; do
        [ -n "$r" ] || continue
        if [ "$c" = "$r" ] || [[ "$c" == "$r/"* ]]; then return 0; fi
    done
    is_claude_state "$c"
}
OWN_STATE_ONLY=true

deny_outside() {
    [ -n "$PROJECT_PROBLEM" ] && deny_reason "write outside /tmp/claude refused: $PROJECT_PROBLEM: $1"
    deny_write "$1"
}

# Strict mode also protects files the host executes or that relax the policy
# (T-01, T-03): git hooks/config, submodules, MCP servers, Claude settings
# (user and project scope), commands and agents. Balanced and none leave them
# writable (review their diffs: they run on the host or in later sessions).
is_protected() {
    case "$1" in
    */.git/hooks/* | */.git/config | */.gitmodules | */.mcp.json | */.claude/settings.json | */.claude/settings.local.json | \
        */.claude/commands/* | */.claude/agents/* | */.claude/skills/* | */.claude/workflows/*) return 0 ;;
    esac
    return 1
}

# --- Local paths handed to an Artifact or MCP tool ---
# What such a tool does with a path is not known here (publish it, read it,
# write it). Inside the project and the scratch directories it is the
# session's own material; anywhere else on this machine, and in git metadata,
# the user is asked. A path that exists nowhere here (`/wiki/spaces/X` of a
# remote API: neither it nor its directory exists; `/help`: only the root
# would be its directory) is not a local path.
# --- What an MCP tool is told (L2 step 13a, Pi guard 22) ---
# A value that names a secret file (Pi's scanTargets): in a short value (one
# or two words: a file name, a query) a dotenv name anywhere
# (`filename:.env API_KEY`); in prose (three words or more: a search
# question, a prompt) only its path-like words count, so "how to load .env
# in vite" or `filename:.env org:example` for a GitHub search say a word. One
# word that reads like a path is also judged by the read deny list (an
# all-caps identifier such as API_KEY is a name).
# Usage: dotenv_in_text <text>
dotenv_in_text() {
    local c
    while IFS= read -r c; do
        c="${c#[^.]}"
        [[ "$c" == */ ]] && continue
        dotenv_name "$c" && return 0
    done < <(printf '%s' "$1" | grep -oiE "(^|[[:space:]'\"=:(/@,<>-])\\.env[[:alnum:]_.-]*/?")
    return 1
}
for _t in "${TEXTS[@]}"; do
    read -r -a _parts <<<"$_t"
    # One word that is a remote URL (`https://example.com/a.pem`) or a
    # JSONPath (`$.data.key`) names no local file (Pi: scanUrl).
    # An absolute route whose first directory does not exist here
    # (`/api/.env`, `/v1/users/42/credentials`) is the server's, as in the
    # read loop above.
    if [ "${#_parts[@]}" -eq 1 ]; then
        [[ "${_t,,}" =~ ^[a-z][a-z0-9+.-]*:// && "${_t,,}" != file://* ]] && continue
        [[ "$_t" =~ ^\$([.\[]|$) ]] && continue
        if [[ "$_t" == /* ]]; then
            _top="$(lexical_path "$_t")"
            _top="${_top#/}"
            _top="/${_top%%/*}"
            [ "$_top" = / ] || [ -e "$_top" ] || continue
        fi
    fi
    _subjects=()
    if [ "${#_parts[@]}" -ge 3 ]; then
        for _p in "${_parts[@]}"; do
            [[ "$_p" == */* || "$_p" == "~"* ]] && _subjects+=("$_p")
        done
    else
        _subjects=("$_t")
    fi
    for _s in "${_subjects[@]}"; do
        dotenv_in_text "$_s" && deny_reason "the $TOOL tool is handed a dotenv file: $_t" secret-path
    done
    if [ "${#_parts[@]}" -eq 1 ] && [[ ! "$_t" =~ ^[A-Z0-9_]+$ ]] && [[ "$_t" == */* || "$_t" == *.* || "$_t" == "~"* || "$_t" == id_* ]]; then
        check_deny_read "$_t" && deny_reason "the $TOOL tool is handed a secret file: $_t" secret-path
    fi
done
# A value the tool may run (a command-like key, or a tool whose name says it
# executes: `run_command`, `shell_exec`): judged by the Bash hook, as if the
# session ran it. Its refusal is this call's refusal; its question, a
# question. Anything else from it (a crash, a missing hook) refuses.
for _x in "${EXECS[@]}"; do
    _res="$({ printf '%s' "$_x" | bash -p "$HOOK_DIR/claude-guard-bash.sh"; printf '\n%s' "$?"; } 2>&1)"
    _rc="${_res##*$'\n'}"
    _res="${_res%$'\n'*}"
    case "$_rc" in
    0)
        if [[ "$_res" == *'"permissionDecision":"ask"'* ]] && [ "$POLICY_MODE" != strict ]; then
            _r="${_res##*claude-guard: }"
            ask_later mcp-command "the $TOOL tool is given a command the Bash rules ask about: ${_r%\"\}\}}"
        fi
        ;;
    2) deny_reason "the $TOOL tool is given a command the Bash rules refuse: ${_res#Blocked by claude-guard security policy }" mcp-command ;;
    *) deny_reason "the $TOOL tool's command could not be judged" mcp-command ;;
    esac
done
# A tool whose name says it deletes (`wp_delete_post`, `removeFile`,
# `drop_table`; Pi guard 22's destructive tools): a destructive action, asked
# about and refused in strict.
if [[ "$TOOL" == mcp__* ]]; then
    read -r -a _wl <<<"$(printf '%s' "$TOOL" | sed -E 's/([a-z0-9])([A-Z])/\1_\2/g' | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9\n' ' ')"
    for _w in "${_wl[@]}"; do
        case "$_w" in
        delete | remove | destroy | drop | purge)
            [ "$POLICY_MODE" = strict ] &&
                deny_reason "the tool $TOOL deletes what it is given (destructive actions are refused in strict mode)" destructive
            ask_later destructive "destructive action: the tool $TOOL deletes what it is given"
            break
            ;;
        esac
    done
fi

if [ "$OTHER" = true ]; then
    for target in "${READS[@]}"; do
        while IFS= read -r abs_target; do
            ABS="$(lexical_path "$abs_target")"
            CANDIDATES=("$ABS")
            if command -v realpath >/dev/null 2>&1; then
                R="$(realpath -m "$ABS" 2>/dev/null || true)"
                [ -n "$R" ] && CANDIDATES+=("$R")
            fi
            for c in "${CANDIDATES[@]}"; do
                case "${c,,}" in
                */.git | */.git/* | */.gitmodules)
                    ask_later other-git "the $TOOL tool is handed git metadata, which runs on the host: $target"
                    continue
                    ;;
                esac
                is_inside "$c" && continue
                # (Not the root as that directory: `/help`, `/foo.*/` and a
                # `// comment` are text, and nothing is created in / anyway.)
                _dir="${c%/*}"
                [ -e "$c" ] || { [ -n "$_dir" ] && [ -d "$_dir" ]; } || continue
                ask_later other-path "the $TOOL tool is handed a path outside the project: $target"
            done
        done < <(absolute_forms "$target")
    done
    finish
fi

for target in "${TARGETS[@]}"; do
    while IFS= read -r abs_target; do
        ABS="$(lexical_path "$abs_target")"

        # realpath -m resolves every symlink on the way (also below directories
        # that do not exist yet, and dangling links); an unresolvable path is refused.
        CANDIDATES=("$ABS")
        if command -v realpath >/dev/null 2>&1; then
            R="$(realpath -m "$ABS" 2>/dev/null)" && [ -n "$R" ] || deny_write "$target"
            CANDIDATES+=("$R")
        fi

        for c in "${CANDIDATES[@]}"; do
            is_inside "$c" || deny_outside "$target"
            is_own_state "$c" || OWN_STATE_ONLY=false
            # Git metadata runs on the host (hooks, config, commondir, gitfiles):
            # no write under a `.git` component, nor .gitmodules, in any mode (T-01).
            case "${c,,}" in
            */.git | */.git/* | */.gitmodules) deny_reason "git metadata runs on the host: refusing to write $target" ;;
            esac
            if [ "$POLICY_MODE" = strict ] && is_protected "$c"; then
                deny_reason "strict policy protects $target (git hooks/config, MCP servers, Claude settings)"
            fi
            # Outside strict they stay writable, with the user's consent each
            # time (T-03): an MCP server is a program every later session
            # starts, and settings.json holds permissions, environment and
            # helper commands of later sessions.
            case "$c" in
            */.mcp.json)
                ask_later mcp-config "this writes $target: the MCP servers in it are programs later sessions start"
                ;;
            */.claude/settings.json)
                ask_later claude-settings "this writes $target: permissions, environment and helper commands of later sessions"
                ;;
            # The project's commands, agents, skills and workflows: instructions
            # every later session loads (Pi guard 22 asks about `.pi/agents`
            # and `.pi/extensions` the same way).
            */.claude/commands/* | */.claude/agents/* | */.claude/skills/* | */.claude/workflows/*)
                ask_later project-agent-files "this writes $target: instructions every later session loads"
                ;;
            esac
        done
        # A hard link shares its inode with another name, possibly .git/config
        # (`ln .git/config cfg`): writing it writes that file too.
        if [ -f "${R:-$ABS}" ] && [ ! -L "${R:-$ABS}" ] && [ "$(stat -c %h -- "${R:-$ABS}" 2>/dev/null || echo 1)" -gt 1 ]; then
            deny_reason "the file has other hard links (it may alias git metadata): $target"
        fi
        # An existing dotenv file overwritten: the secrets it holds are lost and
        # no session can read them back. A destructive action: asked about
        # (refused in strict).
        if [ "$TOOL" = Write ] && dotenv_name "${ABS##*/}" && [ -e "${R:-$ABS}" ]; then
            [ "$POLICY_MODE" = strict ] &&
                deny_reason "overwriting the existing $target is a destructive action (the strict policy refuses it)" destructive
            ask_later destructive "destructive action: this overwrites the existing $target"
        fi
    done < <(absolute_forms "$target")
done

finish
