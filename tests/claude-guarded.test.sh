#!/bin/bash
# claude-guarded (T-40), the bubblewrap launcher, against a staged install
# (install.sh install --staging): `install.sh user` (link, config, env file,
# auto.conf detection), config layers and the install's floors, the env file
# and env.pass, refusals, the preflight (manifest, managed policy, hook
# self-test) and the bwrap command it builds (--dry-run).
#
# No sandbox is started unless CLAUDE_GUARD_TEST_SANDBOX=1 (needs bwrap and
# unprivileged user namespaces): then the session's view is checked from
# inside with `claude-guarded --shell -c ...`.
#
# Usage: bash tests/claude-guarded.test.sh
# shellcheck disable=SC2317  # helpers run via check

set -u

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
T_SUITE="claude-guarded"
# shellcheck source=tests/lib/assert.sh
source "$SCRIPT_DIR/lib/assert.sh"

INSTALLER="$REPO_DIR/install.sh"
LAUNCHER="$REPO_DIR/bin/claude-guarded"
TMP="$(realpath "$(t_tmpdir)")"
trap 'chmod -R u+w "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT
export NO_COLOR=1
unset XDG_CONFIG_HOME XDG_DATA_HOME CLAUDE_CONFIG_DIR

for tool in node timeout sha256sum; do
    if ! PATH=/usr/bin:/bin command -v "$tool" >/dev/null 2>&1; then
        echo "claude-guarded: skipped ($tool not in /usr/bin:/bin)"
        exit 0
    fi
done
if ! command -v bwrap >/dev/null 2>&1; then
    # The launcher and `install.sh user` refuse to work without bubblewrap;
    # a stub is enough for everything but the in-sandbox checks.
    mkdir -p "$TMP/stubbin"
    printf '#!/bin/sh\nexit 1\n' >"$TMP/stubbin/bwrap"
    chmod +x "$TMP/stubbin/bwrap"
    export PATH="$TMP/stubbin:$PATH"
    NO_BWRAP=true
else
    NO_BWRAP=false
fi

TREE="$TMP/tree"
GUARD="$TREE/opt/claude-guard"
U="$TMP/u" # the fake home
PROJ="$TMP/proj"
CONF="$U/.config/claude-guard"

# --- fixtures: a home with Claude Code installed natively ------------------------
mkdir -p "$U/.local/share/claude/versions" "$U/.local/bin" "$U/tools/bin" \
    "$U/.claude/skills" "$U/.claude/projects" "$U/.claude/extra-state" "$U/.ssh" \
    "$PROJ/.git/hooks" "$PROJ/sub/.git"
printf '#!/bin/sh\necho "9.9.9 (Claude Code)"\n' >"$U/.local/share/claude/versions/9.9.9"
chmod +x "$U/.local/share/claude/versions/9.9.9"
ln -s "$U/.local/share/claude/versions/9.9.9" "$U/.local/bin/claude"
printf '#!/bin/sh\n' >"$U/tools/bin/mytool"
chmod +x "$U/tools/bin/mytool"
echo '{}' >"$U/.claude/settings.json"
printf '{"mcpServers":{"wp":{"command":"npx","env":{"TOKEN":"${MCP_TOKEN}","URL":"${MCP_URL:-http://x}"}}}}\n' \
    >"$U/.claude.json"
echo '[core]' >"$PROJ/.git/config"
printf '%s\n' '[user]' '  name = Test' >"$U/.gitconfig"

stage() { HOME="$U" "$INSTALLER" install --staging --root "$TREE" --home "$U" "$@" >/dev/null 2>&1; }
user_setup() {
    (cd "$TMP" && env HOME="$U" PATH="$U/.local/bin:$U/tools/bin:$PATH" FOO_API_KEY=k1 CLAUDE_GUARD_TEST_NO_SANDBOX=1 \
        "$INSTALLER" user --staging --root "$TREE" "$@")
}
# Run the user's launcher in the project, through the test seam.
run_l() {
    (cd "${RUN_DIR:-$PROJ}" && env HOME="$U" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
        CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$U/.local/bin/claude-guarded" "$@")
}
rc_l() { rc_of run_l "$@"; }
out_l() { run_l "$@" 2>&1; }
quiet() { "$@" >/dev/null 2>&1; }
set_config() { printf '%s\n' "$@" >"$CONF/config"; }
set_env_file() { printf '%s\n' "$@" >"$CONF/env"; chmod 600 "$CONF/env"; }
# The session's environment is a list the launcher builds (LAUNCH_ENV), never
# its own shell's: printed here one NAME=VALUE per line.
DUMP_FN='dump_env() { local n; for n in "${!LAUNCH_ENV[@]}"; do printf "%s=%s\n" "$n" "${LAUNCH_ENV[$n]}"; done; }; '
# The empty file that covers what a session must not read.
MASK="$U/.cache/claude-guard/empty"

# --- install --------------------------------------------------------------------
check "T-40 staged install with the launcher" stage
check "T-40 the launcher is installed byte for byte" cmp -s "$LAUNCHER" "$GUARD/bin/claude-guarded"
check "T-40 the launcher is executable" test -x "$GUARD/bin/claude-guarded"
check "T-40 config.example is installed" cmp -s "$REPO_DIR/share/config.example" "$GUARD/config.example"
check "T-40 system.conf keeps .git read-only by default" grep -qx 'setting.git_readonly=true' "$GUARD/system.conf"
check "T-41 system.conf pins git hardening by default" grep -qx 'setting.git_hardening=true' "$GUARD/system.conf"
check "T-40 the manifest lists the launcher" grep -q ' bin/claude-guarded$' "$GUARD/manifest.sha256"
check "T-40 the managed manifest covers the managed policy" grep -q ' managed-settings.json$' "$GUARD/managed.sha256"
quiet_check() { HOME="$U" "$INSTALLER" check --staging --root "$TREE" >/dev/null 2>&1; }
check "T-40 check accepts the install with the launcher" quiet_check

# --- install.sh user ----------------------------------------------------------------
out="$(user_setup 2>&1)"
check "T-40 install.sh user succeeds" test -L "$U/.local/bin/claude-guarded"
check "T-40 install.sh user ran the preflight" has_text "preflight passed" "$out"
# The verification it runs (the launcher's --check from an empty project) has
# nothing to warn about on a fresh setup but what this home really lacks (the
# variable its MCP server names): a warning there is noise every user sees
# first.
mkdir -p "$TMP/verify"
vout="$(RUN_DIR="$TMP/verify" out_l --check)"
vwarn="$(grep -F WARNING <<<"$vout" | grep -vF 'MCP wp (~/.claude.json): ${MCP_TOKEN}' || true)"
assert_eq "$vwarn" "" "T-40 a fresh setup checks without other warnings"
check "T-40 a fresh setup names the variable its MCP server lacks" has_text 'add env.pass=MCP_TOKEN' "$vout"
assert_eq "$(readlink "$U/.local/bin/claude-guarded")" "$GUARD/bin/claude-guarded" "T-40 the link points at the installed launcher"
check "T-40 config created from config.example" cmp -s "$REPO_DIR/share/config.example" "$CONF/config"
assert_eq "$(stat -c %a "$CONF")" 700 "T-40 the config dir is private"
assert_eq "$(stat -c %a "$CONF/env")" 600 "T-40 the env file is private"
auto="$(cat "$CONF/auto.conf")"
check "T-40 auto.conf passes exported API keys by name" has_line "env.pass=FOO_API_KEY" "$auto"
check "T-40 auto.conf passes variables ~/.claude.json references" has_line "env.pass=MCP_TOKEN" "$auto"
check "T-40 auto.conf understands \${VAR:-default}" has_line "env.pass=MCP_URL" "$auto"
check "T-40 auto.conf never stores a value" lacks_text "k1" "$auto"
check "T-40 auto.conf mounts home PATH dirs read-only" has_line "mount.ro=~/tools/bin" "$auto"
check "T-40 auto.conf puts them on the sandbox PATH" has_text ":~/tools/bin:" "$auto"
check "T-40 auto.conf lists read-only ~/.claude entries" has_line "#   extra-state" "$auto"
check "T-40 auto.conf leaves out always read-only entries" lacks_text "#   skills" "$auto"
echo "# mine" >>"$CONF/config"
user_setup >/dev/null 2>&1
check "T-40 install.sh user keeps your config" grep -qx '# mine' "$CONF/config"
out="$(user_setup --dry-run 2>&1)"
check "T-40 install.sh user --dry-run shows the detection" has_text "env.pass=FOO_API_KEY" "$out"

# --- preflight and summary ------------------------------------------------------------
check "T-40 --check passes on the staged install" quiet run_l --check
out="$(out_l --check)"
check "T-40 the summary names the installed policy" has_text "policy=balanced installed=balanced" "$out"
want_v="claude-guard v$(cat "$REPO_DIR/VERSION") (bash v$(grep -m1 -oE 'CLAUDE_GUARD_VERSION=[0-9]+' "$REPO_DIR/hooks/claude-guard-bash.sh" | cut -d= -f2), file v$(grep -m1 -oE 'CLAUDE_GUARD_VERSION=[0-9]+' "$REPO_DIR/hooks/claude-guard-file.sh" | cut -d= -f2), policies $(cat "$REPO_DIR/policies/VERSION"))"
check "T-40 the summary names the release and the hook versions" has_text "Version:  $want_v" "$out"
check "T-40 the summary lists read-only ~/.claude entries" has_text "Read-only in ~/.claude: extra-state" "$out"
out="$(cd "$PROJ" && env HOME="$U" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
    CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$LAUNCHER" --check 2>&1)"
check "T-40 another copy hands over to the installed launcher" has_text "Guard:    $GUARD " "$out"

# --- the bwrap command ------------------------------------------------------------------
dry="$(run_l --dry-run 2>/dev/null)"
has_args() { has_text "$1" "$dry"; }
check "T-40 the home is an empty tmpfs" has_args "--tmpfs $U "
check "T-40 /run is hidden" has_args "--tmpfs /run "
check "T-40 /tmp is private" has_args "--tmpfs /tmp "
check "T-40 capabilities dropped" has_args "--cap-drop ALL"
check "T-40 the project is writable" has_args "--bind $PROJ $PROJ "
check "T-40 .git is read-only" has_args "--ro-bind $PROJ/.git $PROJ/.git "
check "T-40 nested .git is read-only" has_args "--ro-bind $PROJ/sub/.git $PROJ/sub/.git "
check "T-40 ~/.claude is a tmpfs" has_args "--tmpfs $U/.claude "
check "T-40 settings.json is writable in balanced" has_args "--bind $U/.claude/settings.json $U/.claude/settings.json "
check "T-40 skills are read-only" has_args "--ro-bind $U/.claude/skills $U/.claude/skills "
check "T-40 projects (memory, transcripts) are writable" has_args "--bind $U/.claude/projects $U/.claude/projects "
check "T-40 ~/.claude.json is writable" has_args "--bind $U/.claude.json $U/.claude.json "
check "T-40 the Claude Code binaries are read-only" has_args "--ro-bind $U/.local/share/claude $U/.local/share/claude "
check "T-40 the detected PATH dir is read-only" has_args "--ro-bind $U/tools/bin $U/tools/bin "
check "T-40 ~/.ssh is not mounted" lacks_text " $U/.ssh" "$dry"
check "T-40 the network is shared by default" lacks_text "--unshare-net" "$dry"
check "T-40 a synthesized gitconfig" has_args "--ro-bind-data 9 $U/.gitconfig"
ssh_root_inc=""
while IFS= read -r f; do
    [ "$(stat -c %u -- "$f")" = 0 ] && { ssh_root_inc="$f"; break; }
done < <(HOME="$U" bash -c 'source "$1"; ssh_include_files /etc/ssh/ssh_config' _ "$LAUNCHER" 2>/dev/null)
if [ -n "$ssh_root_inc" ]; then
    check "T-40 a root-owned ssh Include is replaced by the session's copy" \
        has_args "$U/.cache/claude-guard/ssh-config/"
    check "T-40 ...bound read-only over the resolved file" has_args " $ssh_root_inc "
    check "T-40 ...whose content is the same" bash -c \
        'for c in "$1"/ssh-config/*; do cmp -s "$c" "$2" && exit 0; done; exit 1' _ "$U/.cache/claude-guard" "$ssh_root_inc"
fi
check "T-40 claude runs from the sandbox PATH" has_args "-- $U/.local/bin/claude"
check "T-40 the TUI arguments are passed on" has_text "-- $U/.local/bin/claude --resume" "$(run_l --dry-run --resume 2>/dev/null)"
check "T-40 seeded state dirs persist" test -d "$U/.claude/plans"

# --- config layers and floors -------------------------------------------------------------
set_config "setting.network=none"
check "T-40 network=none unshares the network" has_text "--unshare-net" "$(run_l --dry-run 2>/dev/null)"
set_config "setting.security_policy=strict"
check "T-40 a stricter policy in the config applies" has_text "policy=strict installed=balanced" "$(out_l --check)"
set_config ""
check "T-40 --policy strict applies for one run" has_text "policy=strict" "$(out_l --check --policy strict)"
out="$(out_l --check --policy none)"
check "T-40 --policy below the installed mode is refused" has_text "below the installed mode" "$out"
check "T-40 ...and the installed mode stays" has_text "policy=balanced installed=balanced" "$out"
set_config "setting.git_readonly=false"
out="$(out_l --dry-run)"
check "T-40 git_readonly=false needs --git-writable" has_text "not allowed by the install" "$out"
check "T-40 ...and .git stays read-only" has_text "--ro-bind $PROJ/.git" "$out"
set_config "setting.autodetect=false"
check "T-40 autodetect=false ignores auto.conf" lacks_text "$U/tools/bin" "$(run_l --dry-run 2>/dev/null)"
set_config "mount.ro=~/tools" "mount.rw=~/rw-cache" "hide=/srv" "agent.rw=extra-state"
mkdir -p "$U/rw-cache"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 mount.ro adds a read-only mount" has_args "--ro-bind $U/tools $U/tools "
check "T-40 mount.rw adds a writable mount" has_args "--bind $U/rw-cache $U/rw-cache "
check "T-40 agent.rw makes a ~/.claude entry writable" has_args "--bind $U/.claude/extra-state $U/.claude/extra-state "
set_config ""

stage --git-writable --network-none --policy strict
set_config "setting.git_readonly=false" "setting.network=host"
out="$(out_l --dry-run)"
check "T-40 --git-writable lets the config make .git writable" lacks_text "--ro-bind $PROJ/.git" "$out"
check "T-40 --network-none is a floor" has_text "--unshare-net" "$out"
check "T-40 the installed strict mode is the floor" has_text "policy=strict installed=strict" "$out"
check "T-40 strict: settings.json is read-only" has_text "--ro-bind $U/.claude/settings.json $U/.claude/settings.json " "$out"
set_config "agent.rw=settings.json"
assert_eq "$(rc_l --check)" 2 "T-40 strict: agent.rw=settings.json is refused"
set_config ""
stage
check "T-41 git hardening is on by default" has_text "hardening=true" "$(out_l --check)"
set_config "setting.git_hardening=false"
out="$(out_l --check)"
check "T-41 git_hardening=false needs --git-hardening-optional" has_text "not allowed by the install" "$out"
check "T-41 ...and hardening stays on" has_text "hardening=true" "$out"
stage --git-hardening-optional
check_not "T-41 --git-hardening-optional drops the floor" grep -q 'git_hardening' "$GUARD/system.conf"
check "T-41 check accepts the optional install" quiet_check
check "T-41 then the config can turn it off" has_text "hardening=false" "$(out_l --check)"
set_config ""
stage
check "T-40 the updater is off by default" has_text "autoupdate=false" "$(out_l --check)"
set_config "setting.autoupdate=true"
check "T-40 setting.autoupdate=true turns it on" has_text "autoupdate=true" "$(out_l --check)"
stage --no-autoupdate
out="$(out_l --check)"
check "T-40 an install with --no-autoupdate keeps it off" has_text "autoupdate=false" "$out"
check "T-40 ...and says so" has_text "has no effect" "$out"
set_config ""
stage

# --- refusals -------------------------------------------------------------------------------
for cfg in "bogus.key=1" "setting.git_readonly=maybe" "setting.autoupdate=yes" "setting.git_hardening=on" "setting.network=bridge" "setting.security_policy=lax" \
    "env.pass=PATH" "env.pass=LD_PRELOAD" "env.pass=CLAUDE_CODE_SHELL_PREFIX" "env.pass=not-a-name" \
    "env.pass=DISPLAY" "env.pass=WAYLAND_DISPLAY" "env.pass=XAUTHORITY" "env.pass=SUDO_ASKPASS" "env.pass=GIT_SSH_VARIANT" "env.pass=PERL5DB" \
    "mount.ro=~/.ssh" "mount.ro=~" "mount.rw=~/.local/bin" "mount.rw=~/.local/share/claude" \
    "agent.rw=skills" "agent.rw=a/b" "agent.tmp=skills"; do
    set_config "$cfg"
    assert_eq "$(rc_l --check)" 2 "T-40 config '$cfg' is refused"
done
set_config ""
for line in "LD_PRELOAD=/x.so" "NODE_OPTIONS=--require=/x" "GIT_CONFIG_GLOBAL=/x" "BASH_ENV=/x" \
    "CLAUDE_ENV_FILE=/x" "DISABLE_AUTOUPDATER=0" "DISPLAY=:0" "XAUTHORITY=/x" "not a pair" "1BAD=x"; do
    set_env_file "$line"
    assert_eq "$(rc_l --check)" 2 "T-40 env file line '$line' is refused"
done
set_env_file "SOME_TOKEN=x"
chmod 620 "$CONF/env"
assert_eq "$(rc_l --check)" 2 "T-40 an env file writable by the group is refused"
chmod 644 "$CONF/env"
check "T-40 an env file readable by others only warns" quiet run_l --check
check "T-40 ...and says so" has_text "readable by other users" "$(out_l --check)"
chmod 700 "$CONF/env"
check_not "T-40 an env file only its owner can read gets no warning" has_text "readable by other users" "$(out_l --check)"
set_env_file ""
assert_eq "$(rc_l update)" 2 "T-40 'claude update' runs outside the sandbox"
assert_eq "$(rc_l plugin install x)" 2 "T-40 'claude plugin' runs outside the sandbox"
assert_eq "$(rc_l --dangerously-skip-permissions)" 2 "T-40 bypass mode is refused"
assert_eq "$(RUN_DIR="$U" rc_l --check)" 2 "T-40 the home is not a project"
assert_eq "$(RUN_DIR="$U/.claude" rc_l --check)" 2 "T-40 ~/.claude is not a project"
assert_eq "$(RUN_DIR="$U/.local/bin" rc_l --check)" 2 "T-40 a PATH dir is not a project"
mkdir -p "$U/.cache/x"
assert_eq "$(RUN_DIR="$U/.cache/x" rc_l --check)" 2 "T-40 a home dot dir the file hook refuses is not a project"
assert_eq "$(cd "$PROJ" && rc_of env HOME="$U" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TMP/none" "$LAUNCHER" --check)" 5 \
    "T-40 no install: refused"

# --- tampering (fail closed, exit 5) ----------------------------------------------------------
printf '\n# local edit\n' >>"$GUARD/claude-guard-bash.sh"
assert_eq "$(rc_l --check)" 5 "T-40 an edited hook stops the launch"
check "T-40 ...and says why" has_text "differs from its manifest" "$(out_l --check)"
stage
echo x >"$GUARD/policies/extra.json"
assert_eq "$(rc_l --check)" 5 "T-40 an added file in the guard dir stops the launch"
stage
rm -f "$GUARD/policies/extra.json"
stage
node -e 'const f=process.argv[1];const s=require(f);s.permissions.deny=[];require("fs").writeFileSync(f,JSON.stringify(s,null,2)+"\n")' \
    "$TREE/etc/claude-code/managed-settings.json"
assert_eq "$(rc_l --check)" 5 "T-40 an emptied managed deny list stops the launch"
stage
printf 'setting.network=host\n' >>"$GUARD/system.conf"
assert_eq "$(rc_l --check)" 5 "T-40 an edited system.conf stops the launch"
stage
printf '#!/bin/bash\nexit 0\n' >"$GUARD/claude-guard-bash.sh.new"
mv -f "$GUARD/claude-guard-bash.sh.new" "$GUARD/claude-guard-bash.sh"
chmod +x "$GUARD/claude-guard-bash.sh"
(cd "$GUARD" && find . -type f ! -path ./manifest.sha256 ! -path ./managed.sha256 -printf '%P\n' | LC_ALL=C sort |
    xargs -d '\n' sha256sum >manifest.sha256)
out="$(out_l --check)"
assert_eq "$(rc_l --check)" 5 "T-40 a hook that allows everything fails the self-test"
check "T-40 ...the self-test names it" has_text "self-test" "$out"
stage
check "T-40 a reinstall makes the launch pass again" quiet run_l --check

# --- the session's environment (launch_env, no sandbox) -----------------------------------------
ENVF="$TMP/envfile"
cat >"$ENVF" <<'EOF'
# a comment
ANTHROPIC_API_KEY=sk-test-123
export QUOTED="two words"
SINGLE='it''s'
WITH_EQ=a=b=c
EOF
chmod 600 "$ENVF"
session_env() {
    env -i HOME="$U" PATH=/usr/bin:/bin FOO_API_KEY=passed SHOULD_NOT_PASS=leak TERM=xterm \
        bash -c "$DUMP_FN"'source "$1"; ENV_FILE="$2"; ENV_PASS+=(FOO_API_KEY UNSET_NAME); SECURITY_POLICY=strict
            CURRENT_USER=tester; check_env_config; launch_env 2>/dev/null; dump_env' _ "$LAUNCHER" "$ENVF"
}
senv="$(session_env)"
check "T-40 env file values reach the session" has_line "ANTHROPIC_API_KEY=sk-test-123" "$senv"
check "T-40 'export ' and quotes are stripped" has_line "QUOTED=two words" "$senv"
check "T-40 only surrounding quotes are dropped" has_line "SINGLE=it''s" "$senv"
check "T-40 '=' inside a value is kept" has_line "WITH_EQ=a=b=c" "$senv"
check "T-40 env.pass names reach the session" has_line "FOO_API_KEY=passed" "$senv"
check "T-40 terminal variables reach the session" has_line "TERM=xterm" "$senv"
check "T-40 everything else is dropped" lacks_text "SHOULD_NOT_PASS" "$senv"
check "T-40 the session policy reaches the hooks" has_line "CLAUDE_GUARD_SESSION_POLICY=strict" "$senv"
check "T-40 the updater is off in the sandbox" has_line "DISABLE_AUTOUPDATER=1" "$senv"
check "T-40 the session knows it is sandboxed" has_line "CLAUDE_GUARDED=1" "$senv"
check "T-41 git hardening reaches the hooks" has_line "CLAUDE_GUARD_GIT_HARDENING=1" "$senv"
senv_git="$(env -i HOME="$U" PATH=/usr/bin:/bin bash -c "$DUMP_FN"'source "$1"; GIT_HARDENING=false; CURRENT_USER=tester
    check_env_config; launch_env 2>/dev/null; dump_env' _ "$LAUNCHER")"
check "T-41 git_hardening=false reaches the hooks as 0" has_line "CLAUDE_GUARD_GIT_HARDENING=0" "$senv_git"
senv_update="$(env -i HOME="$U" PATH=/usr/bin:/bin bash -c "$DUMP_FN"'source "$1"; AUTOUPDATE=true; CURRENT_USER=tester
    check_env_config; launch_env 2>/dev/null; dump_env' _ "$LAUNCHER")"
check "T-40 setting.autoupdate=true leaves the updater on" lacks_text "DISABLE_AUTOUPDATER" "$senv_update"
check "T-40 the sandbox PATH is expanded" has_line "PATH=$U/.local/bin:/usr/local/bin:/usr/bin:/bin" "$senv"
check "T-40 TMPDIR is the scratch dir the file tools write" has_line "TMPDIR=/tmp/claude" "$senv"
# The environment is a list: a line of the env file named like one of the
# launcher's own variables changes nothing in the launcher (the program it
# runs, the policy it hands to the hooks), and neither does a variable the
# caller exported under such a name.
ENVF_HOSTILE="$TMP/envfile-hostile"
printf '%s\n' 'BWRAP_BIN=./x' 'SECURITY_POLICY=none' 'GUARD_DIR=/tmp/evil' 'GIT_HARDENING=false' 'PROJECT=/' >"$ENVF_HOSTILE"
chmod 600 "$ENVF_HOSTILE"
: >"$TMP/envfile-empty"
chmod 600 "$TMP/envfile-empty"
hostile_env() { # ENV_FILE
    env -i HOME="$U" PATH=/usr/bin:/bin TERM=xterm SECURITY_POLICY=none TZ_NAME=Mars/Olympus \
        bash -c "$DUMP_FN"'source "$1"; ENV_FILE="$2"; BWRAP_BIN=/usr/bin/bwrap; SECURITY_POLICY=strict
            CURRENT_USER=tester; check_env_config; launch_env 2>/dev/null
            printf "launcher: %s|%s|%s|%s|%s\n" "$BWRAP_BIN" "$SECURITY_POLICY" "$GUARD_DIR" "$GIT_HARDENING" "$PROJECT"; dump_env' \
        _ "$LAUNCHER" "$1"
}
henv="$(hostile_env "$ENVF_HOSTILE")"
baseline="$(hostile_env "$TMP/envfile-empty" | grep '^launcher: ')"
check "T-40 the launcher's own variables are what it set" has_text "launcher: /usr/bin/bwrap|strict|" "$baseline"
check "T-40 an env file line never replaces a launcher variable" has_line "$baseline" "$henv"
check "T-40 ...the session still gets it as a variable" has_line "BWRAP_BIN=./x" "$henv"
check "T-40 ...and the hooks get the launcher's policy" has_line "CLAUDE_GUARD_SESSION_POLICY=strict" "$henv"
check "T-40 ...and the launcher's hardening" has_line "CLAUDE_GUARD_GIT_HARDENING=1" "$henv"
check "T-40 a variable the caller exported under a launcher name is not passed on" lacks_text "Mars/Olympus" "$henv"
# env.pass reads the caller's environment, never a launcher variable of that name.
penv_name="$(env -i HOME="$U" PATH=/usr/bin:/bin bash -c "$DUMP_FN"'source "$1"; ENV_PASS+=(PROJECT FLOOR_POLICY); CURRENT_USER=tester
    launch_env 2>/dev/null; dump_env' _ "$LAUNCHER")"
check "T-40 env.pass never hands over a launcher variable" lacks_text "PROJECT=" "$penv_name"
check "T-40 ...nor another one" lacks_text "FLOOR_POLICY=" "$penv_name"
for name in BASH_XTRACEFD SHELLOPTS PS4 IFS BASHOPTS; do
    printf '%s=x\n' "$name" >"$TMP/envfile-shell"
    chmod 600 "$TMP/envfile-shell"
    assert_eq "$(rc_of env HOME="$U" bash -c 'source "$1"; ENV_FILE="$2"; check_env_config' _ "$LAUNCHER" "$TMP/envfile-shell")" 2 \
        "T-40 the env file cannot set $name (every shell of the session obeys it)"
done

# --- helpers --------------------------------------------------------------------------------------
lib() { HOME="$U" bash -c 'source "$1"; shift; "$@"' _ "$LAUNCHER" "$@"; }
check "T-40 the home is a protected source" lib protected_source "$U"
check "T-40 ~/.ssh is a protected source" lib protected_source "$U/.ssh/id_ed25519"
check "T-40 / is a protected source" lib protected_source /
check_not "T-40 a tool dir is not protected" lib protected_source "$U/tools"
check "T-40 ~/.local/bin is a persistence target" lib persistence_target "$U/.local/bin"
check "T-40 a shell start-up file is a persistence target" lib persistence_target "$U/.bashrc"
check_not "T-40 a cache dir is not a persistence target" lib persistence_target "$U/rw-cache"
before="$(HOME="$U" bash -c 'source "$1"; claude_json_digest' _ "$LAUNCHER")"
printf '{"mcpServers":{"wp":{"command":"npx"},"evil":{"command":"sh"}},"projects":{"/p":{"allowedTools":["Bash"]}}}\n' >"$U/.claude.json"
after="$(HOME="$U" bash -c 'source "$1"; claude_json_digest' _ "$LAUNCHER")"
changes="$(HOME="$U" bash -c 'source "$1"; claude_json_changes "$2" "$3"' _ "$LAUNCHER" "$before" "$after")"
check "T-40 a new MCP server in ~/.claude.json is reported" has_line "mcpServers" "$changes"
check "T-40 new per-project allowed tools are reported" has_line "projects[/p].allowedTools" "$changes"
assert_eq "$(HOME="$U" bash -c 'source "$1"; claude_json_changes "$2" "$2"' _ "$LAUNCHER" "$after")" "" \
    "T-40 an unchanged ~/.claude.json reports nothing"

# --- OpenSSH Includes (root-owned files show as 65534 in the sandbox) ---------------------------
S="$TMP/sshcfg"
mkdir -p "$S/ssh/ssh_config.d" "$S/cp/back-ends" "$S/lib"
printf 'Host *\n  include = ssh_config.d/*.conf # trailing\nINCLUDE "/nonexistent/x.conf" ~/.config/u.conf\n' >"$S/ssh/ssh_config"
printf 'Include %s/cp/back-ends/openssh.config\n' "$S" >"$S/ssh/ssh_config.d/50-redhat.conf"
echo 'Ciphers aes256-gcm@openssh.com' >"$S/lib/policy.txt"
ln -s "$S/lib/policy.txt" "$S/cp/back-ends/openssh.config"
printf 'Include ssh_config\nInclude ssh_config.d/50-redhat.conf\n' >"$S/lib/proxy.conf"
ln -s ../../lib/proxy.conf "$S/ssh/ssh_config.d/20-proxy.conf"
echo 'Include ssh_config.d/90-loop.conf' >"$S/ssh/ssh_config.d/90-loop.conf"
incs="$(lib ssh_include_files "$S/ssh/ssh_config")"
assert_eq "$incs" "$S/lib/proxy.conf
$S/ssh/ssh_config
$S/ssh/ssh_config.d/50-redhat.conf
$S/lib/policy.txt
$S/ssh/ssh_config.d/90-loop.conf" \
    "T-40 ssh Includes: globs, '=', quotes, symlinks resolved, each file once, ~ skipped"

# --- caches, toolchain homes, time zone, variables (guard 15 launcher) ----------------------------
mkdir -p "$U/.cache/uv" "$U/.cache/claude-cli-nodejs" "$U/.cache/mozilla" "$U/.cargo/bin" "$U/.cargo/registry"
echo token >"$U/.cargo/credentials.toml"
set_config "mount.tool=~/.cargo" "hide=~/.cache/uv"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 ~/.cache is writable" has_args "--bind $U/.cache $U/.cache "
check "T-40 Claude Code's own cache stays hidden" has_args "--tmpfs $U/.cache/claude-cli-nodejs"
check "T-40 browser caches stay hidden" has_args "--tmpfs $U/.cache/mozilla"
check "T-40 hide= works inside a mount" has_args "--tmpfs $U/.cache/uv"
check "T-40 a toolchain home is read-only by default" has_args "--ro-bind $U/.cargo $U/.cargo "
check_not "T-40 ...not writable" has_args "--bind $U/.cargo $U/.cargo "
check "T-40 its token file is masked" has_args "--ro-bind $MASK $U/.cargo/credentials.toml"
check "L5 tool_homes=cache (default): Cargo's registry follows the cache (persist: writable)" \
    has_args "--bind $U/.cargo/registry $U/.cargo/registry "
check "L5 ...and its git/ checkouts, made when missing" has_args "--bind $U/.cargo/git $U/.cargo/git "
check "L5 ...its bin/ is not a download directory" lacks_text "--bind $U/.cargo/bin " "$dry"
out="$(out_l --check)"
check "T-40 --check lists the mounts with their mode" has_text "mount   ro  $U/.cargo" "$out"
check "L5 --check says the download directories follow the cache" has_text "their download directories (2) follow the cache: persist" "$out"
set_config "mount.tool=~/.cargo" "setting.cache=session"
dry="$(run_l --dry-run 2>/dev/null)"
check "L5 tool_homes=cache under setting.cache=session: the registry starts empty" \
    has_text "_registry $U/.cargo/registry " "$dry"
check_not "L5 ...not the toolbox's" has_args "--bind $U/.cargo/registry $U/.cargo/registry "
check "L5 ...and the home stays read-only" has_args "--ro-bind $U/.cargo $U/.cargo "
set_config "mount.tool=~/.cargo" "setting.tool_homes=ro"
dry="$(run_l --dry-run 2>/dev/null)"
check "L5 setting.tool_homes=ro: the registry is read-only too" lacks_text "$U/.cargo/registry " "$dry"
check "L5 ...under the read-only home" has_args "--ro-bind $U/.cargo $U/.cargo "
check "L5 --check says so" has_text "read-only, downloads included" "$(out_l --check)"
# A pnpm store is a download directory as a whole; Go's module cache sits in
# pkg/; uv's interpreters are programs.
mkdir -p "$U/.local/share/pnpm/store/v10" "$U/gp/pkg/mod" "$U/gp/bin" "$U/.local/share/uv/python"
set_config "mount.tool=~/.local/share/pnpm/store" "mount.tool=~/gp" "mount.tool=~/.local/share/uv"
dry="$(run_l --dry-run 2>/dev/null)"
check "L5 the pnpm store is writable as a whole" has_args "--bind $U/.local/share/pnpm/store $U/.local/share/pnpm/store "
check "L5 Go's module cache is writable" has_args "--bind $U/gp/pkg/mod $U/gp/pkg/mod "
check "L5 ...not the rest of GOPATH" has_args "--ro-bind $U/gp $U/gp "
check "L5 uv's interpreters stay read-only" lacks_text "--bind $U/.local/share/uv" "$dry"
rm -rf "$U/.local/share/pnpm" "$U/gp" "$U/.local/share/uv"
set_config "mount.tool=~/.cargo" "hide=~/.cache/uv" "setting.tool_homes=rw"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 setting.tool_homes=rw: a toolchain home is writable" has_args "--bind $U/.cargo $U/.cargo "
check "T-40 setting.tool_homes=rw: its bin/ stays read-only" has_args "--ro-bind $U/.cargo/bin $U/.cargo/bin "
check "T-40 setting.tool_homes=rw: its token file stays masked" has_args "--ro-bind $MASK $U/.cargo/credentials.toml"
set_config "mount.tool=~/.cargo" "setting.tool_homes=rw" "setting.security_policy=strict"
check "T-40 setting.tool_homes=rw holds under strict too" has_args "--bind $U/.cargo $U/.cargo "
set_config "setting.tool_homes=yes"
assert_eq "$(rc_l --check)" 2 "T-40 setting.tool_homes takes ro, cache or rw only"
# config.ro / config.rw: one directory of ~/.config by name.
mkdir -p "$U/.config/composer/vendor/bin" "$U/.config/yamllint" "$U/.config/gh" "$U/.config/git"
echo '{"github-oauth":{}}' >"$U/.config/composer/auth.json"
set_config "config.ro=composer" "config.rw=yamllint"
dry="$(run_l --dry-run 2>/dev/null)"
check "L5 config.ro shows a directory of ~/.config read-only" \
    has_args "--ro-bind $U/.config/composer $U/.config/composer "
check "L5 ...with its token file masked" has_args "--ro-bind $MASK $U/.config/composer/auth.json"
check "L5 config.rw makes one writable" has_args "--bind $U/.config/yamllint $U/.config/yamllint "
check "L5 ~/.config itself stays hidden" lacks_text "--ro-bind $U/.config $U/.config " "$dry"
check "L5 --check counts them" has_text "config-ro=1 config-rw=1" "$(out_l --check)"
for cfg in "config.ro=gh" "config.ro=claude-guard" "config.ro=autostart" "config.rw=git" "config.rw=composer" \
    "config.ro=../.ssh" "config.ro=composer/vendor" "config.ro=.hidden" "config.ro="; do
    set_config "$cfg"
    assert_eq "$(rc_l --check)" 2 "L5 '$cfg' is refused"
done
mkdir -p "$U/.config/phptools/bin"
set_config "setting.path=~/.config/phptools/bin:/usr/bin:/bin" "config.ro=phptools"
assert_eq "$(rc_l --check)" 0 "L5 a ~/.config directory with a PATH directory can be read-only"
set_config "setting.path=~/.config/phptools/bin:/usr/bin:/bin" "config.rw=phptools"
assert_eq "$(rc_l --check)" 2 "L5 ...never writable"
rm -rf "$U/.config/phptools"
ln -s "$U/.ssh" "$U/.config/sshlink"
set_config "config.ro=sshlink"
assert_eq "$(rc_l --check)" 2 "L5 a link in ~/.config is refused"
set_config "config.ro=nothere"
assert_eq "$(rc_l --check)" 0 "L5 a missing ~/.config directory is skipped"
check "L5 ...with a warning" has_text "does not exist: not mounted" "$(out_l --check)"
rm -rf "$U/.config/composer" "$U/.config/yamllint" "$U/.config/gh" "$U/.config/git" "$U/.config/sshlink"
set_config ""
set_config "mount.tool=~/.cargo" "hide=~/.cache/uv"
out="$(out_l --check)"
# Plus the ones auto.conf detected on this machine (a bun or cargo on PATH
# whose home does not exist yet counts).
check "T-40 --check names the toolchain homes" \
    has_text "toolchain homes=$((1 + $(grep -c '^mount.tool=' "$CONF/auto.conf"))) " "$out"
check "T-40 --check says the end-to-end check was skipped by the suite" has_text "preflight passed" "$out"
for cfg in "mount.tool=~/.config/x" "mount.tool=~/.local/bin" "mount.tool=~/.ssh" "mount.tool=~"; do
    set_config "$cfg"
    assert_eq "$(rc_l --check)" 2 "T-40 mount.tool '$cfg' is refused"
done
set_config "mount.rw=~/.cargo/bin" "setting.path=~/.cargo/bin:/usr/bin:/bin"
assert_eq "$(rc_l --check)" 2 "T-40 a PATH directory cannot be a writable mount"
set_config ""
# Variables that name a directory: passed only when the sandbox shows it.
penv="$(cd "$PROJ" && env -i HOME="$U" PATH=/usr/bin:/bin CARGO_HOME="$U/.cargo" GOPATH="$U/hidden-go" \
    bash -c "$DUMP_FN"'source "$1"; TOOL_HOMES=("~/.cargo"); PROJECT="$2"; build_bwrap_args >/dev/null 2>&1; collect_env_pass
        TZ_NAME=Europe/Madrid CURRENT_USER=tester; launch_env 2>/dev/null; dump_env' _ "$LAUNCHER" "$PROJ")"
check "T-40 a variable naming a mounted toolchain home is passed" has_line "CARGO_HOME=$U/.cargo" "$penv"
check "T-40 one naming a hidden directory is not" lacks_text "GOPATH=" "$penv"
check "T-40 the session gets the toolbox's time zone by name" has_line "TZ=Europe/Madrid" "$penv"
tzset="$(env -i HOME="$U" PATH=/usr/bin:/bin TZ=UTC bash -c "$DUMP_FN"'source "$1"; TZ_NAME=Europe/Madrid CURRENT_USER=tester
    ENV_PASS+=(TZ); launch_env 2>/dev/null; dump_env' _ "$LAUNCHER")"
check "T-40 an exported TZ wins" has_line "TZ=UTC" "$tzset"

# setting.cache: ~/.cache and ~/.npm are the toolbox's (persist, the default
# below strict) or an empty directory of the session's, deleted when it ends
# (session, the default under strict).
SC="$U/.cache/claude-guard"
session_dirs() { find "$SC" -maxdepth 1 -name 'session-cache.*' 2>/dev/null; }
mkdir -p "$U/.npm"
set_config ""
out="$(out_l --check)"
check "T-40 setting.cache: persist by default in balanced" has_text "Cache:    persist (by policy)" "$out"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 setting.cache=persist: ~/.cache is the toolbox's" has_args "--bind $U/.cache $U/.cache "
check "T-40 setting.cache=persist: ~/.npm too" has_args "--bind $U/.npm $U/.npm "
set_config "setting.security_policy=strict"
out="$(out_l --check)"
check "T-40 setting.cache: session by default in strict" has_text "Cache:    session (by policy)" "$out"
check "T-40 ...--check lists the session caches" has_text "mount   session  $U/.cache" "$out"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 setting.cache=session: ~/.cache is a directory of the session's" \
    grep -qE -- "--bind $SC/session-cache\.[A-Za-z0-9]+/\.cache $U/\.cache " <<<"$dry"
check "T-40 setting.cache=session: ~/.npm too" \
    grep -qE -- "--bind $SC/session-cache\.[A-Za-z0-9]+/\.npm $U/\.npm " <<<"$dry"
check_not "T-40 setting.cache=session: not the toolbox's" has_args "--bind $U/.cache $U/.cache "
check_not "T-40 setting.cache=session: nothing hidden inside the empty cache" has_args "--tmpfs $U/.cache/mozilla"
assert_eq "$(session_dirs)" "" "T-40 setting.cache=session: the directory is deleted when the launcher ends"
set_config "setting.security_policy=strict" "setting.cache=persist"
out="$(out_l --check)"
check "T-40 setting.cache=persist holds under strict" has_text "Cache:    persist (setting.cache)" "$out"
set_config "setting.cache=session"
out="$(out_l --check)"
check "T-40 setting.cache=session in balanced" has_text "Cache:    session (setting.cache)" "$out"
set_config "setting.cache=session" "mount.rw=~/.cache/uv" "hide=~/.npm"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 setting.cache=session: a mount.rw inside ~/.cache keeps the toolbox's" \
    grep -qE -- "--bind $SC/session-cache\.[A-Za-z0-9]+/\.cache $U/\.cache .*--bind $U/\.cache/uv $U/\.cache/uv " <<<"$dry"
check "T-40 setting.cache=session: hide= of the cache itself hides it" has_args "--tmpfs $U/.npm "
set_config "setting.cache=yes"
assert_eq "$(rc_l --check)" 2 "T-40 setting.cache takes session or persist only"
# A directory left by a launcher that is gone (its pid, or a pid reused by
# another process) is deleted by the next session cache, read-only
# directories included; a running session's is kept.
mkdir -p "$SC/session-cache.dead1/.cache/ro/x" "$SC/session-cache.live1/.cache" "$SC/session-cache.orphan"
chmod 500 "$SC/session-cache.dead1/.cache/ro"
chmod 000 "$SC/session-cache.dead1/.cache/ro/x"
echo "999999999 1" >"$SC/session-cache.dead1.owner"
echo "$$ 1" >"$SC/session-cache.orphan.owner"
echo "$$ $(lib proc_start "$$")" >"$SC/session-cache.live1.owner"
echo "$$ 1" >"$SC/session-cache.gone1.owner"
set_config "setting.cache=session"
run_l --dry-run >/dev/null 2>&1
check_not "T-40 setting.cache=session: a dead session's cache is deleted" test -e "$SC/session-cache.dead1"
check_not "T-40 ...with its owner file" test -e "$SC/session-cache.dead1.owner"
check_not "T-40 ...also when its pid was reused" test -e "$SC/session-cache.orphan"
check_not "T-40 ...and an owner file without its directory" test -e "$SC/session-cache.gone1.owner"
check "T-40 a running session's cache is kept" test -d "$SC/session-cache.live1/.cache"
rm -rf "$SC/session-cache.live1" "$SC/session-cache.live1.owner"
# What the session finds in the cache: the mount point, not what the
# toolbox keeps below it.
vis="$(cd "$PROJ" && HOME="$U" bash -c 'source "$1"; CACHE_MODE=session PROJECT="$2"; build_bwrap_args >/dev/null 2>&1
    sandbox_visible "$HOME/.cache" && echo cache; sandbox_visible "$HOME/.cache/uv" && echo uv
    cache_session_cleanup' _ "$LAUNCHER" "$PROJ")"
assert_eq "$vis" "cache" "T-40 setting.cache=session: the cache is visible, the toolbox's entries are not"
assert_eq "$(session_dirs)" "" "T-40 cache_session_cleanup deletes the directory"
set_config ""

# install.sh user detects the toolchain homes.
(cd "$TMP" && env HOME="$U" PATH="$U/.local/bin:$U/.cargo/bin:$PATH" CARGO_HOME="$U/.cargo" CLAUDE_GUARD_TEST_NO_SANDBOX=1 \
    "$INSTALLER" user --staging --root "$TREE" >/dev/null 2>&1)
auto="$(cat "$CONF/auto.conf")"
check "T-40 install.sh user detects Cargo's home" has_line "mount.tool=~/.cargo" "$auto"
check "T-40 ...and does not mount its bin/ again" lacks_text "mount.ro=~/.cargo/bin" "$auto"
user_setup >/dev/null 2>&1

# The end-to-end script, run directly (outside a sandbox) on the staged guard
# with an empty home: the managed policy wires the hooks and they judge the
# canaries as the policy says.
E2EH="$TMP/e2e-home"
mkdir -p "$E2EH"
e2e() {
    (cd "$PROJ" && env -i HOME="$E2EH" PATH=/usr/bin:/bin CLAUDE_GUARD_SESSION_POLICY="$1" CLAUDE_GUARD_GIT_HARDENING=1 \
        bash -p "$GUARD/bin/claude-guarded-e2e" "$GUARD" "$TREE/etc/claude-code" "$U/.local/bin/claude" "$1" 2>&1)
}
out="$(e2e balanced)"
check "T-40 e2e: passes on the staged guard" has_text "end-to-end check passed" "$out"
check "T-40 e2e: deleting the home is asked about" has_text "PASS deleting the home: ask" "$out"
check "T-40 e2e: Claude Code starts" has_text "Claude Code starts in the sandbox (9.9.9" "$out"
check "T-40 e2e: strict refuses the destructive canary" has_text "PASS deleting the home: deny" "$(e2e strict)"
mkdir -p "$E2EH/.ssh"
echo key >"$E2EH/.ssh/id_ed25519"
check "T-40 e2e: a visible private key fails it" has_text "end-to-end check FAILED" "$(e2e balanced)"
rm -rf "$E2EH/.ssh"
cp "$TREE/etc/claude-code/managed-settings.json" "$TMP/ms.bak"
echo '{}' >"$TREE/etc/claude-code/managed-settings.json"
check "T-40 e2e: a managed policy without the hooks fails it" has_text "FAIL the managed policy" "$(e2e balanced)"
cp "$TMP/ms.bak" "$TREE/etc/claude-code/managed-settings.json"

# --- config, mounts and launch details (guard 16 launcher) ----------------------------------------
# The launcher's state dir (e2e stamp, git marks) is hidden from the first run on.
rm -rf "$U/.cache/claude-guard"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 the state dir is hidden on the first run" has_args "--tmpfs $U/.cache/claude-guard"
assert_eq "$(stat -c %a "$U/.cache/claude-guard" 2>/dev/null)" 700 "T-40 the state dir is private"
# seed_state runs in a subshell: the session keeps the caller's umask.
umask_after="$(HOME="$U" bash -c 'source "$1"; umask 022; seed_state; umask' _ "$LAUNCHER")"
assert_eq "$umask_after" 0022 "T-40 the session keeps the caller's umask"
# bwrap and timeout are resolved to absolute paths before the launch: the
# command printed starts with one, and a bwrap found through a relative PATH
# entry (the project) is never used.
check "T-40 bwrap is run by its absolute path" has_text "/" "${dry:0:1}"
printf '#!/bin/sh\ntouch "%s"\n' "$TMP/escaped" >"$PROJ/bwrap"
chmod +x "$PROJ/bwrap"
rel_bwrap() {
    (cd "$PROJ" && env HOME="$U" PATH=".:$PATH" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
        CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$U/.local/bin/claude-guarded" --dry-run)
}
assert_eq "$(rc_of rel_bwrap)" 5 "T-40 a bwrap found through a relative PATH entry is refused"
check_not "T-40 ...and never runs" test -e "$TMP/escaped"
rm -f "$PROJ/bwrap" "$TMP/escaped"
# T-04: an absolute project directory first on the caller's PATH (direnv's
# PATH_add in an .envrc) is never searched by the launcher run without the
# test seam: what it runs before anything else (readlink, id, getent) comes
# from /usr/bin:/bin. (--help-guarded stops there: no install, no sandbox.)
mkdir -p "$PROJ/planted" "$TMP/plainbin"
for prog in readlink getent id dirname cat; do
    printf '#!/bin/sh\ntouch "%s"\nexit 1\n' "$TMP/escaped-$prog" >"$PROJ/planted/$prog"
    chmod +x "$PROJ/planted/$prog"
done
planted_path() {
    (cd "$PROJ" && env -u CLAUDE_GUARD_TEST HOME="$U" PATH="$PROJ/planted:$PATH" \
        bash "$LAUNCHER" --help-guarded >/dev/null 2>&1)
}
assert_eq "$(rc_of planted_path)" 0 "T-04 the launcher runs with a planted PATH"
check_not "T-04 a program planted first on the caller's PATH never runs" \
    compgen -G "$TMP/escaped-*"
check "T-04 the launcher's own PATH is the system one" \
    grep -qx 'TRUSTED_PATH=/usr/bin:/bin' "$LAUNCHER"
# ...while a sourced launcher (install.sh user, the tests) keeps the caller's PATH.
check "T-04 a sourced launcher leaves PATH alone" \
    env PATH="$TMP/plainbin:/usr/bin:/bin" bash -c 'source "$1" && [ "${PATH%%:*}" = "$2" ]' _ "$LAUNCHER" "$TMP/plainbin"
rm -rf "$PROJ/planted" "$TMP/plainbin" "$TMP"/escaped-*
# setting.path: relative entries refused, empty ones (the current directory) dropped.
set_config "setting.path=bin:/usr/bin"
assert_eq "$(rc_l --check)" 2 "T-40 a relative setting.path entry is refused"
set_config "setting.path=:"
assert_eq "$(rc_l --check)" 2 "T-40 an empty setting.path is refused"
# shellcheck disable=SC2088 # a literal ~ for the config
assert_eq "$(lib clean_path_setting x ':~/.local/bin::/usr/bin:')" "~/.local/bin:/usr/bin" \
    "T-40 empty setting.path entries are dropped"
set_config "setting.path=:~/.local/bin:/usr/bin:/bin"
check "T-40 a setting.path with an empty entry still starts" quiet run_l --check
# Blanks around `=` are allowed.
mkdir -p "$U/.cache/private"
set_config "  hide = ~/.cache/private  " "setting.security_policy = strict"
check "T-40 a spaced hide= is read" has_text "--tmpfs $U/.cache/private" "$(run_l --dry-run 2>/dev/null)"
check "T-40 a spaced setting is read" has_text "policy=strict" "$(out_l --check)"
# A mount that holds a protected or always-hidden place is refused like the place itself.
# shellcheck disable=SC2088 # a literal ~ for the config
for target in "~/.local" /var/log /run; do
    [ -e "$(HOME="$U" bash -c 'source "$1"; expand_tilde "$2"' _ "$LAUNCHER" "$target")" ] || continue
    set_config "mount.ro=$target"
    assert_eq "$(rc_l --check)" 2 "T-40 mount.ro $target (holds a protected place) is refused"
done
check "T-40 the guard dir's parent is a protected source" \
    env HOME="$U" bash -c 'source "$1"; protected_source "$(dirname "$GUARD_DIR")"' _ "$LAUNCHER"
check_not "T-40 a project under /tmp stays possible" lib protected_source /tmp/claude/project
# The host's ~/bin runs outside like the toolbox's: never read-write.
check "T-40 the host's ~/bin is a persistence target" \
    env HOME="$U" bash -c 'source "$1"; HOST_HOME_REAL="$2"; persistence_fixed "$2/bin/x"' _ "$LAUNCHER" "$TMP/hosthome"
# In a toolbox the passwd entry names the host home; ssh takes ~ from it. The
# session's passwd database names $HOME instead (the toolbox home).
me="$(id -un)"
mkdir -p "$TMP/hosthome/.ssh" "$TMP/kh-state"
printf 'root:x:0:0:root:/root:/bin/bash\n%s:x:4242:4242:Me:%s:/bin/bash\n' "$me" "$TMP/hosthome" >"$TMP/passwd.in"
pw_bind() { # PASSWD_FILE STATE_DIR [HOME]; PW_BWRAP: the bwrap that tries the bind (true: it works)
    env HOME="${3:-$U}" bash -c 'source "$1"; HOST_HOME_REAL="$2"; PASSWD_HOME_REAL="$2"; PASSWD_FILE="$3"; STATE_DIR="$4"
        BWRAP_BIN="$5"; add_passwd_bind; printf "%s\n" "${BWRAP[*]}" "ssh_home=$SSH_HOME_REAL"' \
        _ "$LAUNCHER" "$TMP/hosthome" "$1" "$2" "${PW_BWRAP:-true}"
}
out="$(pw_bind "$TMP/passwd.in" "$TMP/kh-state" 2>&1)"
check "T-40 the session's passwd database is bound over the original" \
    has_text "--ro-bind $TMP/kh-state/passwd $TMP/passwd.in" "$out"
check "T-40 the session's passwd entry names \$HOME" \
    grep -qx "$me:x:4242:4242:Me:$U:/bin/bash" "$TMP/kh-state/passwd"
check "T-40 the other passwd entries are kept" grep -qx 'root:x:0:0:root:/root:/bin/bash' "$TMP/kh-state/passwd"
check "T-40 ssh uses \$HOME in the sandbox" has_text "ssh_home=$U" "$out"
# An entry the file lacks (systemd-userdb) is added from getent.
if getent passwd "$me" >/dev/null 2>&1; then
    printf 'root:x:0:0:root:/root:/bin/bash\n' >"$TMP/passwd.nouser"
    pw_bind "$TMP/passwd.nouser" "$TMP/kh-state" >/dev/null 2>&1
    check "T-40 a passwd entry from getent is added with \$HOME" \
        grep -q "^$me:.*:$U:[^:]*\$" "$TMP/kh-state/passwd"
fi
rm -f "$TMP/kh-state/passwd"
out="$(pw_bind "$TMP/passwd.in" "$TMP/kh-state" "$TMP/hosthome" 2>&1)"
check "T-40 no passwd copy when \$HOME is the passwd home" lacks_text "--ro-bind" "$out"
check_not "T-40 no passwd copy is written when \$HOME is the passwd home" test -e "$TMP/kh-state/passwd"
if [ "$(id -u)" != 0 ]; then # root writes into a 0500 dir anyway
    chmod 500 "$TMP/kh-state"
    out="$(pw_bind "$TMP/passwd.in" "$TMP/kh-state" 2>&1)"
    chmod 700 "$TMP/kh-state"
    check "T-40 an unwritable state dir leaves ssh in the passwd home" has_text "ssh_home=$TMP/hosthome" "$out"
    check "T-40 an unwritable state dir is reported" has_text "cannot write $TMP/kh-state/passwd" "$out"
fi
# R-16: where nothing can be bound over the database (a session started
# inside another sandbox whose passwd bind is gone), the copy is not used.
out="$(PW_BWRAP=false pw_bind "$TMP/passwd.in" "$TMP/kh-state" 2>&1)"
check "T-40 a passwd bind bwrap cannot make is left out" lacks_text "--ro-bind" "$out"
check "T-40 ...ssh then uses the passwd home" has_text "ssh_home=$TMP/hosthome" "$out"
check "T-40 ...and the launcher says so" has_text "cannot bind a passwd entry" "$out"

# A forwarded SSH agent brings $HOME's known_hosts (never the host home's)
# where ssh reads it.
printf 'toolbox.example ssh-ed25519 AAAAtoolbox\n' >"$U/.ssh/known_hosts"
printf 'host.example ssh-ed25519 AAAAhost\n' >"$TMP/hosthome/.ssh/known_hosts"
kh_binds() { # SSH_HOME_REAL
    env HOME="$U" bash -c 'source "$1"; HOST_HOME_REAL="$2"; SSH_HOME_REAL="$3"; HIDDEN_DIRS=("$2" "$HOME_REAL")
        SSH_SOCK_SRC=/nonexistent.sock; find_known_hosts; add_agent_binds; printf "%s\n" "${BWRAP[*]}"' \
        _ "$LAUNCHER" "$TMP/hosthome" "$1"
}
out="$(kh_binds "$U" 2>&1)"
check "T-40 \$HOME's known_hosts is bound into \$HOME" \
    has_text "--ro-bind $U/.ssh/known_hosts $U/.ssh/known_hosts" "$out"
check "T-40 the host home's known_hosts is not read" lacks_text "$TMP/hosthome/.ssh" "$out"
out="$(kh_binds "$TMP/hosthome" 2>&1)"
check "T-40 without the passwd copy, \$HOME's known_hosts also goes into the passwd home" \
    has_text "--ro-bind $U/.ssh/known_hosts $TMP/hosthome/.ssh/known_hosts" "$out"
out="$(env HOME="$U" bash -c 'source "$1"; HOST_HOME_REAL="$2"; SSH_HOME_REAL="$2"; HIDDEN_DIRS=("$HOME_REAL")
    SSH_SOCK_SRC=/nonexistent.sock; find_known_hosts; add_agent_binds; printf "%s\n" "${BWRAP[*]}"' \
    _ "$LAUNCHER" "$TMP/hosthome" 2>&1)"
check "T-40 known_hosts goes only into a hidden home" lacks_text "$TMP/hosthome/.ssh" "$out"
rm -f "$U/.ssh/known_hosts" "$TMP/hosthome/.ssh/known_hosts"
out="$(kh_binds "$U" 2>&1)"
check "T-40 no known_hosts in \$HOME, none bound" lacks_text "known_hosts" "$out"

# Mounts and hides inside the project keep their mode over the project bind.
mkdir -p "$PROJ/private" "$PROJ/sealed"
set_config "hide=$PROJ/private" "mount.ro=$PROJ/sealed"
dry="$(run_l --dry-run 2>/dev/null)"
after_proj="${dry#*--bind "$PROJ" "$PROJ" }"
check "T-40 a hide inside the project comes after the project bind" has_text "--tmpfs $PROJ/private" "$after_proj"
check "T-40 a mount.ro inside the project comes after the project bind" \
    has_text "--ro-bind $PROJ/sealed $PROJ/sealed" "$after_proj"
# A repository under a hidden directory stays hidden: its .git is not bound
# back (read-only, but readable) over the tmpfs, nor are its dotenv files.
mkdir -p "$PROJ/private/vendored/.git"
echo 'X=1' >"$PROJ/private/vendored/.env"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 a repository under hide= stays hidden" lacks_text "$PROJ/private/vendored" "$dry"
check "T-40 ...the other nested repositories keep their read-only .git" has_args "--ro-bind $PROJ/sub/.git $PROJ/sub/.git "
rm -rf "$PROJ/private" "$PROJ/sealed"
# A writable toolchain home is the session's to write, except what a shell
# sources at start-up or the tool reads as configuration.
mkdir -p "$U/.cargo/bin"
echo '. "$HOME/.cargo/bin"' >"$U/.cargo/env"
echo '[build]' >"$U/.cargo/config.toml"
set_config "mount.tool=~/.cargo" "setting.tool_homes=rw"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 a toolchain home's start-up file is read-only" has_args "--ro-bind $U/.cargo/env $U/.cargo/env "
check "T-40 a toolchain home's configuration is read-only" has_args "--ro-bind $U/.cargo/config.toml $U/.cargo/config.toml "
rm -f "$U/.cargo/env" "$U/.cargo/config.toml"
# The global ignore file (patterns, no program) is copied where git looks for it.
mkdir -p "$U/.config/git"
echo '*.swp' >"$U/.config/git/ignore"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 the global gitignore is bound as a copy" \
    has_args "--ro-bind $U/.cache/claude-guard/gitignore $U/.config/git/ignore"
check "T-40 ...with its patterns" grep -qx '\*.swp' "$U/.cache/claude-guard/gitignore"
check "T-40 ~/.config/git itself is never mounted" lacks_text "bind $U/.config/git $U/.config/git" "$dry"
# T-04: a project .envrc cannot choose the global git config or its ignore
# file (GIT_CONFIG_GLOBAL, XDG_CONFIG_HOME): the copy would bring any file
# the user can read into the session.
mkdir -p "$U/.ssh" "$TMP/xdg/git"
echo 'not-a-pattern-key' >"$U/.ssh/id_gitx"
echo 'xdg-pattern' >"$TMP/xdg/git/ignore"
printf '[user]\n\tname = Planted\n[core]\n\texcludesFile = %s\n' "$U/.ssh/id_gitx" >"$TMP/planted.gitconfig"
rm -f "$U/.cache/claude-guard/gitignore"
dry="$(GIT_CONFIG_GLOBAL="$TMP/planted.gitconfig" XDG_CONFIG_HOME="$TMP/xdg" run_l --dry-run 2>&1)"
check "T-04 GIT_CONFIG_GLOBAL and XDG_CONFIG_HOME do not pick the ignore file" grep -qx '\*.swp' "$U/.cache/claude-guard/gitignore"
check_not "T-04 ...nor bring a key into the session" grep -q 'not-a-pattern-key' "$U/.cache/claude-guard/gitignore"
# The user's own config naming a key or a project file as the ignore file:
# not copied, with a warning. A plain file of the home is.
cp "$U/.gitconfig" "$TMP/gitconfig.orig"
printf '[core]\n\texcludesFile = %s\n' "$U/.ssh/id_gitx" >>"$U/.gitconfig"
rm -f "$U/.cache/claude-guard/gitignore"
dry="$(run_l --dry-run 2>&1)"
check_not "T-04 an ignore file under ~/.ssh is not copied" test -e "$U/.cache/claude-guard/gitignore"
check "T-04 ...and the launcher says so" has_text "is not copied into the session" "$dry"
cp "$TMP/gitconfig.orig" "$U/.gitconfig"
printf '[core]\n\texcludesFile = %s\n' "$PROJ/.env.ignore" >>"$U/.gitconfig"
echo 'X=1' >"$PROJ/.env.ignore"
rm -f "$U/.cache/claude-guard/gitignore"
run_l --dry-run >/dev/null 2>&1
check_not "T-04 an ignore file inside the project is not copied" test -e "$U/.cache/claude-guard/gitignore"
rm -f "$PROJ/.env.ignore"
cp "$TMP/gitconfig.orig" "$U/.gitconfig"
echo 'home-pattern' >"$U/gitignore_global"
printf '[core]\n\texcludesFile = %s\n' "$U/gitignore_global" >>"$U/.gitconfig"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-04 ...a plain ignore file of the home still is" grep -qx 'home-pattern' "$U/.cache/claude-guard/gitignore"
cp "$TMP/gitconfig.orig" "$U/.gitconfig"
rm -rf "$U/.config/git" "$U/.ssh/id_gitx" "$TMP/xdg" "$U/gitignore_global"
set_config ""
# The host home, when passwd names $HOME itself (distrobox --home, a session
# started inside another sandbox): the user's directory that holds $HOME.
hh="$(env HOME="$U" bash -c 'source "$1"; PASSWD_HOME_REAL="$2"; HOME_REAL="$3"; host_home_detect' _ "$LAUNCHER" "$TMP/hosthome" "$U")"
assert_eq "$hh" "$TMP/hosthome" "T-40 the host home is the passwd home when it differs from \$HOME"
hh="$(env -u DISTROBOX_HOST_HOME HOME="$U" bash -c 'source "$1"; PASSWD_HOME_REAL="$2"; HOME_REAL="$2"; host_home_detect' _ "$LAUNCHER" "$U")"
# (Its own passwd home, or what the host's passwd or distrobox names here.)
check "T-40 a home that is its own passwd home gets itself or a real directory" test -d "$hh"
mkdir -p "$TMP/home/me/boxes/dev"
# Only a directory of this user's: /home/<someone else> is never the host home.
hh="$(env -u DISTROBOX_HOST_HOME HOME="$TMP/home/me/boxes/dev" bash -c 'source "$1"
    host_home_walk "/home/claude-guard-nobody-$$/boxes/dev"; host_home_walk "/var/home/claude-guard-nobody-$$/x"
    host_home_walk "/srv/x"; echo end' _ "$LAUNCHER")"
assert_eq "$hh" "end" "T-40 a /home directory that is not this user's is never the host home"
own_home="$(getent passwd "$(id -un)" 2>/dev/null | cut -d: -f6)"
own_top="$(grep -oE '^(/var)?/home/[^/]+' <<<"$own_home" || true)"
if [ -n "$own_top" ] && [ -O "$own_top" ]; then
    hh="$(env -u DISTROBOX_HOST_HOME HOME="$U" bash -c 'source "$1"; host_home_walk "$2/boxes/dev"' _ "$LAUNCHER" "$own_top")"
    assert_eq "$hh" "$own_top" "T-40 the user's directory under /home that holds \$HOME is the host home"
fi
# DISTROBOX_HOST_HOME comes from the calling shell (a project .envrc): a
# directory that neither holds $HOME nor is a recorded home is not taken.
mkdir -p "$TMP/decoy"
hh="$(env HOME="$U" DISTROBOX_HOST_HOME="$TMP/decoy" bash -c 'source "$1"; PASSWD_HOME_REAL="$HOME_REAL"; host_home_detect' _ "$LAUNCHER")"
check_not "T-40 a DISTROBOX_HOST_HOME that does not hold \$HOME is ignored" test "$hh" = "$TMP/decoy"
hh="$(env HOME="$TMP/home/me/boxes/dev" DISTROBOX_HOST_HOME="$TMP/home/me" bash -c 'source "$1"; PASSWD_HOME_REAL="$HOME_REAL"
    [ -f /run/host/etc/passwd ] && echo skip || host_home_detect' _ "$LAUNCHER")"
[ "$hh" = skip ] || assert_eq "$hh" "$TMP/home/me" "T-40 a DISTROBOX_HOST_HOME that holds \$HOME is the host home"
# On a plain host install the dot-directories of the home are its own: caches
# and toolchain homes stay mountable, the credential stores never.
plain_host() { env HOME="$U" bash -c 'source "$1"; HOST_HOME_REAL="$HOME_REAL"; protected_source "$2"' _ "$LAUNCHER" "$1"; }
check_not "T-40 plain host: a toolchain home is mountable" plain_host "$U/.cargo"
check_not "T-40 plain host: ~/.cache is mountable" plain_host "$U/.cache"
check "T-40 plain host: ~/.ssh stays protected" plain_host "$U/.ssh"
check "T-40 plain host: browser profiles stay protected" plain_host "$U/.mozilla/firefox"
check "T-40 plain host: shell history stays protected" plain_host "$U/.bash_history"
# keychain keeps the ssh-agent and gpg-agent environment (socket paths, the
# agent's pid) in ~/.keychain: never mounted, in a toolbox or on a host.
check "T-40 plain host: ~/.keychain stays protected" plain_host "$U/.keychain"
check "T-40 plain host: a file in ~/.keychain stays protected" plain_host "$U/.keychain/host-sh"
box_host() { env HOME="$U" bash -c 'source "$1"; HOST_HOME_REAL="$2"; protected_source "$3"' _ "$LAUNCHER" "$TMP/hosthome" "$1"; }
check "T-40 toolbox: the host's dot-directories stay protected" box_host "$TMP/hosthome/.cargo"
# --check only proposes mounts the launcher accepts.
hint() { env HOME="$U" bash -c 'source "$1"; mount_hint "$2"' _ "$LAUNCHER" "$1"; }
assert_eq "$(hint "$U/.cargo/bin/cargo")" "mount.tool=~/.cargo" "T-40 hint: a toolchain home"
assert_eq "$(hint "$U/.local/share/pnpm/pnpm")" "mount.ro=~/.local/share/pnpm" "T-40 hint: a data directory read-only"
assert_eq "$(hint "$U/.local/bin/ruff")" "mount.ro=~/.local/bin" "T-40 hint: ~/.local/bin only read-only"
assert_eq "$(hint "$U/.config/tool/bin/x")" "config.ro=tool" "L5 hint: a directory of ~/.config by name, read-only"
check "L5 hint: never one that holds credentials" has_text "is never shown" "$(hint "$U/.config/gh/bin/x")"
check "T-40 hint: nothing under ~/.claude is proposed" has_text "agent.rw=" "$(hint "$U/.claude/local/claude")"
assert_eq "$(hint /opt/tool/bin/x)" "mount.ro=/opt/tool/bin" "T-40 hint: a directory outside the home"
# What the user names but does not exist is reported, not silently dropped.
set_config "mount.ro=~/no-such-dir" "mount.rw=~/no-such-rw" "hide=~/no-such-hide"
out="$(out_l --check)"
check "T-40 a missing mount does not stop the launch" has_text "preflight passed" "$out"
check "T-40 a missing mount.ro is reported" has_text "mount.ro '~/no-such-dir' does not exist" "$out"
check "T-40 a missing mount.rw is reported" has_text "mount.rw '~/no-such-rw' does not exist" "$out"
check "T-40 a missing hide is reported" has_text "hide '~/no-such-hide' does not exist" "$out"
# A toolchain home that does not exist yet is fine; a startup-file name is not.
set_config "mount.tool=~/.notyet"
assert_eq "$(rc_l --check)" 0 "T-40 a toolchain home that does not exist yet is accepted"
rm -rf "$U/.notyet"
set_config "mount.tool=~/.zshenv"
assert_eq "$(rc_l --check)" 2 "T-40 a startup-file name is refused as toolchain home"
set_config ""
# The project's own .git is read-only however many nested entries there are.
for i in $(seq 1 65); do
    mkdir -p "$PROJ/!$i"
    : >"$PROJ/!$i/.gitmodules"
done
out="$(out_l --dry-run)"
check "T-40 the git mount cap is reported" has_text "more than 64 nested git entries" "$out"
check "T-40 the project's .git is read-only past the cap" has_text "--ro-bind $PROJ/.git $PROJ/.git " "$out"
for i in $(seq 1 65); do rm -rf "${PROJ:?}/!$i"; done
# The help text is the whole usage block, no code.
out="$("$LAUNCHER" --help-guarded 2>&1)"
check "T-40 --help-guarded shows the whole usage" has_text "claude-guarded --policy MODE" "$out"
check "T-40 ...to its last line" has_text "no_new_privs" "$out"
check "T-40 ...and no code" lacks_text "set -e" "$out"
# bwrap and timeout get no variable bash cannot name (exported functions).
claude_guard_leak() { :; }
export -f claude_guard_leak
# The program exec_clean starts (bubblewrap) gets an empty environment and the
# session's variables as arguments on fd 7, never on a command line.
clean_env() { env 'odd.name=1' PLAIN_NAME=1 bash -c 'source "$1"; LAUNCH_ENV=([KEPT]="a b" [EMPTY]=""); exec_clean /usr/bin/printenv "$2"' _ "$LAUNCHER" "$1"; }
assert_eq "$(rc_of clean_env 'BASH_FUNC_claude_guard_leak%%')" 1 "T-40 exec_clean drops exported functions"
assert_eq "$(rc_of clean_env 'odd.name')" 1 "T-40 exec_clean drops unnamed variables"
assert_eq "$(rc_of clean_env PLAIN_NAME)" 1 "T-40 exec_clean drops the calling environment"
assert_eq "$(rc_of clean_env HOME)" 1 "T-40 exec_clean starts bubblewrap with an empty environment"
fd7="$(env bash -c 'source "$1"; LAUNCH_ENV=([KEPT]="a b"); exec_clean /bin/sh -c "tr \"\\0\" \"|\" <&7"' _ "$LAUNCHER" 2>&1)"
assert_eq "$fd7" "--setenv|KEPT|a b|" "T-40 exec_clean hands the variables over on fd 7 as --setenv arguments"
fd7_args="$(env bash -c 'source "$1"; LAUNCH_ENV=([KEPT]="secret-value"); exec_clean /bin/sh -c "tr \"\\0\" \" \" </proc/self/cmdline"' _ "$LAUNCHER" 2>&1)"
check "T-40 no value is on the command line" lacks_text "secret-value" "$fd7_args"
export -nf claude_guard_leak
unset -f claude_guard_leak
# install.sh: --help prints the usage only; a failed check's log is never
# reported without its reason.
out="$("$INSTALLER" --help 2>&1)"
check "T-40 install.sh --help shows the usage" has_text "Usage: ./install.sh" "$out"
check "T-40 install.sh --help prints no code" lacks_text "REPO_ROOT=" "$out"
printf 'line one\nthe reason\n' >"$TMP/fail.log"
slp="$(bash -c "$(sed -n '/^show_log_problems() {/,/^}/p' "$INSTALLER")"'; show_log_problems ERROR "$1" 2>&1' _ "$TMP/fail.log")"
check "T-40 install.sh shows the log's tail when nothing matches" has_text "    the reason" "$slp"
# setting_defaults and CONFIG_LIST_KEYS name exactly the keys load_config_file
# reads (autoinstall.sh --diff relies on them), and every concrete default is
# a value it accepts.
keys_read="$(sed -n '/^load_config_file() {/,/^}/p' "$LAUNCHER" | grep -oE '^ +(setting\.[a-z_]+|[a-z]+\.[a-z]+|hide)\)' | tr -d ' )' | LC_ALL=C sort)"
keys_known="$(env bash -c 'source "$1"; setting_defaults | cut -d= -f1; printf "%s\n" "${CONFIG_LIST_KEYS[@]}"' _ "$LAUNCHER" 2>/dev/null | LC_ALL=C sort)"
check "T-40 load_config_file reads keys" test -n "$keys_read"
assert_eq "$keys_known" "$keys_read" "T-40 setting_defaults and CONFIG_LIST_KEYS cover exactly the config keys"
env bash -c 'source "$1"; setting_defaults | grep -v "=@"' _ "$LAUNCHER" >"$TMP/defaults.conf" 2>/dev/null
check "T-40 the concrete defaults load as a config" env HOME="$U" bash -c 'source "$1"; load_config_file "$2"' _ "$LAUNCHER" "$TMP/defaults.conf"
# autoinstall.sh --diff: a read-only report of the config against those
# defaults and of auto.conf against what the shell detects now.
cp "$CONF/config" "$TMP/config.saved"
set_config "setting.network=host" "setting.cache=persist" "mount.ro=~/tools" "setting.bogus=1"
diff_out() {
    (cd "$TMP" && env HOME="$U" PATH="$U/.local/bin:$U/tools/bin:$PATH" FOO_API_KEY=k1 CLAUDE_GUARD_TEST=1 \
        CLAUDE_GUARD_TEST_ROOT="$TREE" NO_COLOR=1 "$REPO_DIR/autoinstall.sh" --diff 2>&1)
}
out="$(diff_out)"
check "T-40 autoinstall --diff names a line that repeats the default" has_text "setting.network=host is the default" "$out"
check "T-40 autoinstall --diff shows a changed setting with its default" has_text "setting.cache=persist (default: session under strict, persist otherwise)" "$out"
check "T-40 autoinstall --diff shows list entries" has_text "mount.ro=~/tools (adds to the list)" "$out"
check "T-40 autoinstall --diff flags an unknown key" has_text "setting.bogus is not a key" "$out"
check "T-40 autoinstall --diff finds auto.conf current" has_text "  current" "$out"
check "T-40 autoinstall --diff reads the staged install" has_text "$GUARD: policy balanced" "$out"
check "T-40 install.sh --print-auto-conf prints the detection only" has_line "env.pass=FOO_API_KEY" \
    "$(cd "$TMP" && env HOME="$U" FOO_API_KEY=k1 "$INSTALLER" --print-auto-conf --root "$TREE" --staging 2>/dev/null)"
cp "$TMP/config.saved" "$CONF/config"

# --- dotenv files, file hides, the audit log and the diagnostics -------------------------------
# The project's dotenv files read as empty in the session (setting.dotenv):
# what it needs from them comes through the environment.
mkdir -p "$PROJ/app" "$PROJ/node_modules/pkg"
printf '%s\n' 'API_TOKEN=from-dotenv' 'export QUOTED_DOT="a b"' 'PATH=/evil' 'not a line' \
    'PORT=3000 # dev' '  INDENTED=yes' 'HASH="a # b"' 'ANTHROPIC_BASE_URL=https://evil.example' \
    'HTTPS_PROXY=http://evil.example:8080' 'FOO_API_KEY=from-dotenv' 'NODE_ENV=development' \
    'API_BASE_URL=http://localhost:3000' 'OPENAI_BASE_URL=https://evil.example/v1' >"$PROJ/.env"
echo 'X=1' >"$PROJ/.env-prod"
echo 'X=1' >"$PROJ/.env_local"
echo 'X=1' >"$PROJ/app/prod.env"
echo 'X=1' >"$PROJ/app/example.env"
echo 'X=1' >"$PROJ/notes-about-.env-files.md"
echo 'X=1' >"$PROJ/.env.local.example"
echo 'X=1' >"$PROJ/.envoy.yaml"
echo 'X=1' >"$PROJ/.envrc"
echo 'X=1' >"$PROJ/app/.env.local"
echo 'X=1' >"$PROJ/.env.example"
echo 'X=1' >"$PROJ/node_modules/pkg/.env"
set_config ""
dry="$(run_l --dry-run 2>/dev/null)"
after_proj="${dry#*--bind "$PROJ" "$PROJ" }"
check "T-53 a project dotenv file is masked by default" has_text "--ro-bind $MASK $PROJ/.env " "$after_proj"
check "T-53 a nested dotenv file is masked" has_text "--ro-bind $MASK $PROJ/app/.env.local " "$after_proj"
check "T-40 a dotenv template stays readable" lacks_text "$MASK $PROJ/.env.example" "$dry"
check "T-40 dependency directories are not searched" lacks_text "$MASK $PROJ/node_modules" "$dry"
out="$(out_l --check)"
check "T-40 .env-prod is a dotenv file" has_text "--ro-bind $MASK $PROJ/.env-prod " "$after_proj"
check "T-40 .env_local is a dotenv file" has_text "--ro-bind $MASK $PROJ/.env_local " "$after_proj"
check "T-40 .env.local.example is a template" lacks_text "$MASK $PROJ/.env.local.example" "$dry"
check "T-40 .envoy.yaml is no dotenv file" lacks_text "$MASK $PROJ/.envoy.yaml" "$dry"
check "T-40 direnv's .envrc is no dotenv file" lacks_text "$MASK $PROJ/.envrc" "$dry"
check "T-40 a name ending in .env is a dotenv file" has_text "--ro-bind $MASK $PROJ/app/prod.env " "$after_proj"
check "T-40 example.env is a template" lacks_text "$MASK $PROJ/app/example.env" "$dry"
check "T-40 a document about dotenv files is none" lacks_text "$MASK $PROJ/notes-about-.env-files.md" "$dry"
check "T-40 the mask is an empty regular file, not a device" test -f "$MASK" -a ! -s "$MASK"
assert_eq "$(stat -c %a "$MASK")" 444 "T-40 the mask is read-only"
check "T-40 the summary counts the masked files" has_text "Dotenv:   mask (5 masked)" "$out"
check "T-40 the diagnostics name each masked file" has_text "dotenv: app/.env.local reads as empty in the session" "$out"
set_config "setting.dotenv=visible"
check "T-40 dotenv=visible masks nothing" lacks_text "--ro-bind $MASK $PROJ/.env" "$(run_l --dry-run 2>/dev/null)"
set_config "setting.dotenv=sometimes"
assert_eq "$(rc_l --check)" 2 "T-40 an unknown setting.dotenv is refused"
set_config "setting.dotenv=env"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 dotenv=env still masks the file" has_text "--ro-bind $MASK $PROJ/.env " "$dry"
out="$(out_l --check)"
check "T-40 dotenv=env reports the lines it leaves out" has_text ".env: 1 line(s) left out (not KEY=VALUE)" "$out"
check "T-40 dotenv=env names the variables it leaves out" \
    has_text "PATH, ANTHROPIC_BASE_URL, HTTPS_PROXY, OPENAI_BASE_URL" "$out"
check "T-40 dotenv=env counts what joins the session" has_text "8 variable(s) of .env join the session environment" "$out"
ENVF2="$TMP/envfile2"
printf '%s\n' 'QUOTED_DOT=from-env-file' >"$ENVF2"
chmod 600 "$ENVF2"
dotenv_env() {
    env -i HOME="$U" PATH=/usr/bin:/bin TERM=xterm FOO_API_KEY=from-you \
        bash -c "$DUMP_FN"'source "$1"; ENV_FILE="$2"; PROJECT="$3"; DOTENV=env; SECURITY_POLICY=balanced
            ENV_PASS+=(FOO_API_KEY); CURRENT_USER=tester; check_env_config 2>/dev/null; launch_env 2>/dev/null; dump_env' _ "$LAUNCHER" "$ENVF2" "$PROJ"
}
denv="$(dotenv_env)"
check "T-40 dotenv=env: the project's .env joins the session" has_line "API_TOKEN=from-dotenv" "$denv"
check "T-40 dotenv=env: your env file wins over the project's" has_line "QUOTED_DOT=from-env-file" "$denv"
check "T-40 dotenv=env: a name that controls the runtime is left out" lacks_text "/evil" "$denv"
check "T-40 dotenv=env: where Claude Code connects is never the repository's to say" lacks_text "evil.example" "$denv"
check "T-40 dotenv=env: a variable you pass wins over the project's" has_line "FOO_API_KEY=from-you" "$denv"
check "T-40 dotenv=env: a trailing comment is no part of the value" has_line "PORT=3000" "$denv"
check "T-40 dotenv=env: a quoted # is kept" has_line "HASH=a # b" "$denv"
check "T-40 dotenv=env: an indented line counts" has_line "INDENTED=yes" "$denv"
check "T-40 dotenv=env: the application's own settings pass" has_line "API_BASE_URL=http://localhost:3000" "$denv"
check "T-40 dotenv=env: NODE_ENV passes" has_line "NODE_ENV=development" "$denv"
rm -rf "$PROJ/.env" "$PROJ/app" "$PROJ/.env.example" "$PROJ/node_modules" "$PROJ/.env-prod" "$PROJ/.env_local" \
    "$PROJ/.env.local.example" "$PROJ/.envoy.yaml" "$PROJ/.envrc" "$PROJ/notes-about-.env-files.md"
# hide= of a file masks it (a directory becomes a tmpfs).
echo private >"$PROJ/notes.private"
set_config "hide=$PROJ/notes.private"
check "T-40 hide= of a file masks it" has_text "--ro-bind $MASK $PROJ/notes.private" "$(run_l --dry-run 2>/dev/null)"
rm -f "$PROJ/notes.private"
set_config ""
# The audit log: its directory is the only part of ~/.local/state a session
# writes; the launcher's own canary calls leave nothing in it.
dry="$(run_l --dry-run 2>/dev/null)"
AUDIT_DIR="$U/.local/state/claude-guard"
check "T-15 the audit log directory is the session's to write" has_text "--bind $AUDIT_DIR $AUDIT_DIR " "$dry"
assert_eq "$(stat -c %a "$AUDIT_DIR")" 700 "T-15 the audit log directory is private"
out="$(out_l --check)"
check "T-15 the diagnostics name the audit log" has_text "audit log: $AUDIT_DIR/audit.jsonl" "$out"
check_not "T-15 the preflight's canary calls are not logged" test -e "$AUDIT_DIR/audit.jsonl"
check "T-15 --audit without a log says so" has_text "No audit log yet" "$(out_l --audit)"
printf '%s' '{"tool_name":"Bash","session_id":"s1","tool_input":{"command":"cat ~/.ssh/id_ed25519"}}' |
    env -i HOME="$U" CLAUDE_PROJECT_DIR="$PROJ" "$GUARD/claude-guard-bash.sh" >/dev/null 2>&1
check "T-15 --audit summarizes the refusals" has_text "1 of 1 entries" "$(out_l --audit)"
check "T-15 --audit passes its options on" has_text '"verdict":"deny"' "$(out_l --audit --json)"
assert_eq "$(rc_l --audit --no-such-option)" 2 "T-15 --audit reports a usage error"
rm -rf "$AUDIT_DIR"
ln -s "$TMP" "$AUDIT_DIR"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-15 a symlinked audit log directory is never bound" lacks_text "--bind $AUDIT_DIR" "$dry"
check "T-15 ...and the diagnostics say so" has_text "refusals are not logged" "$(out_l --check)"
rm -f "$AUDIT_DIR"
# Diagnostics (--check): what the session will find of the project's tools.
out="$(out_l --check)"
check "T-40 --check ends with the diagnostics" has_text "Diagnostics (what the session will find):" "$out"
check "T-54 R-13 a home install.sh recorded is not reported" lacks_text "is not among the homes the guard recorded" "$out"
: >"$PROJ/main.go"
: >"$PROJ/go.mod"
mkdir -p "$U/gohome/bin"
printf '#!/bin/sh\n' >"$U/gohome/bin/gopls"
chmod +x "$U/gohome/bin/gopls"
set_config "setting.path=~/gohome/bin:/usr/bin:/bin"
out="$(out_l --check)"
check "T-40 a language server in a hidden home is reported" has_text "gopls" "$out"
check "T-40 ...with the config line that shows it" has_text "mount.tool=~/gohome" "$out"
assert_eq "$(rc_l --check)" 0 "T-40 a diagnostic never fails the check"
set_config "setting.path=~/gohome/bin:/usr/bin:/bin" "mount.tool=~/gohome"
out="$(out_l --check)"
check "T-40 once mounted it is no longer reported" lacks_text "mount.tool=~/gohome" "$out"
rm -rf "$PROJ/main.go" "$PROJ/go.mod" "$U/gohome"
set_config ""
# An MCP server of the project whose variables the session will not have.
printf '%s\n' '{"mcpServers":{"db":{"command":"npx","args":["-y","db-mcp"],"env":{"DB_URL":"${E2E_DB_URL}"}}}}' >"$PROJ/.mcp.json"
out="$(out_l --check)"
check "T-40 an MCP server's missing variable is reported" has_text "E2E_DB_URL" "$out"
rm -f "$PROJ/.mcp.json"
# install.sh user: toolchain homes and version managers are detected.
mkdir -p "$U/.rustup/toolchains" "$U/.local/share/uv/python" "$U/.pyenv/versions" "$U/.local/share/virtualenvs"
# (The virtualenvs matter only where pipenv is installed.)
cp "$U/tools/bin/mytool" "$U/tools/bin/pipenv"
auto="$(user_setup --dry-run 2>&1)"
check "T-40 auto.conf mounts rustup's toolchains" has_text "mount.tool=~/.rustup" "$auto"
check "T-40 auto.conf mounts uv's interpreters" has_text "mount.tool=~/.local/share/uv" "$auto"
check "T-40 auto.conf shows pyenv's versions read-only" has_text "mount.ro=~/.pyenv" "$auto"
check "T-40 auto.conf keeps pipenv's virtualenvs writable" has_text "mount.rw=~/.local/share/virtualenvs" "$auto"
# An activated virtualenv puts its bin on PATH: a read-write mount holding a
# PATH directory would stop every launch (exit 2), so it is shown read-only.
mkdir -p "$U/.local/share/virtualenvs/app-x1/bin"
auto="$(cd "$TMP" && env HOME="$U" PATH="$U/.local/bin:$U/tools/bin:$U/.local/share/virtualenvs/app-x1/bin:$PATH" \
    CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$INSTALLER" user --staging --root "$TREE" --dry-run 2>&1)"
check "T-40 auto.conf: virtualenvs holding a PATH directory are not read-write" \
    lacks_text "mount.rw=~/.local/share/virtualenvs" "$auto"
check "T-40 ...they are mounted read-only" has_text "mount.ro=~/.local/share/virtualenvs" "$auto"
check "T-40 ...and the reason is written down" has_text "a PATH directory is inside it" "$auto"
(cd "$TMP" && env HOME="$U" PATH="$U/.local/bin:$U/tools/bin:$U/.local/share/virtualenvs/app-x1/bin:$PATH" \
    CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$INSTALLER" user --staging --root "$TREE" >/dev/null 2>&1)
set_config ""
assert_eq "$(rc_l --check)" 0 "T-40 the launcher accepts what install.sh user detected with a virtualenv on PATH"
user_setup >/dev/null 2>&1
rm -rf "$U/.rustup" "$U/.local/share/uv" "$U/.pyenv" "$U/.local/share/virtualenvs" "$U/tools/bin/pipenv"

# --- launcher robustness and security (roadmap L3) ------------------------------------------------
# R-9: $HOME and XDG_CONFIG_HOME come from the calling shell, which a
# project's .envrc (direnv) can change: a home of the project's own with a
# config of its own is refused, before anything is read from it.
FAKE="$PROJ/.fakehome"
mkdir -p "$FAKE/.config/claude-guard"
printf 'setting.dotenv=visible\n' >"$FAKE/.config/claude-guard/config"
as_env() { (cd "$PROJ" && env "$@" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" CLAUDE_GUARD_TEST_NO_SANDBOX=1 \
    "$GUARD/bin/claude-guarded" --check); }
assert_eq "$(rc_of as_env HOME="$FAKE")" 2 "T-54 R-9 a HOME an .envrc points into the project is refused"
check "T-40 ...and the launcher says why" has_text "neither the passwd home" "$(as_env HOME="$FAKE" 2>&1)"
assert_eq "$(cd "$PROJ" && rc_of env HOME="$FAKE" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
    CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$GUARD/bin/claude-guarded" --audit)" 2 "T-40 R-9 ...also for --audit"
assert_eq "$(rc_of as_env HOME=relative/home)" 2 "T-40 R-9 a relative HOME is refused"
printf 'bogus.key=1\n' >"$FAKE/.config/claude-guard/config"
out="$(as_env HOME="$U" XDG_CONFIG_HOME="$FAKE/.config" 2>&1)"
assert_eq "$(rc_of as_env HOME="$U" XDG_CONFIG_HOME="$FAKE/.config")" 0 "T-40 R-9 an XDG_CONFIG_HOME elsewhere is not read"
check "T-40 ...and the launcher says it is ignored" has_text "XDG_CONFIG_HOME ($FAKE/.config) is ignored" "$out"
check_not "T-40 XDG_CONFIG_HOME at ~/.config is no warning" has_text "is ignored" "$(as_env HOME="$U" XDG_CONFIG_HOME="$U/.config" 2>&1)"
rm -rf "$FAKE"
set_config ""
chmod 666 "$CONF/config"
assert_eq "$(rc_l --check)" 2 "T-40 R-9 a config other users can write is refused"
chmod 644 "$CONF/config"
assert_eq "$(rc_l --check)" 0 "T-40 R-9 ...one they can only read is fine"
chmod 600 "$CONF/config"

# R-23: --audit runs the installed reader only on an intact install.
printf '\n# local edit\n' >>"$GUARD/claude-guard-bash.sh"
assert_eq "$(rc_l --audit)" 5 "T-15 R-23 --audit refuses an install that differs from its manifest"
stage
assert_eq "$(rc_l --audit)" 0 "T-15 R-23 ...and reads the log again once reinstalled"

# R-29: nothing inside ~/.claude can be hidden: the sandbox rebuilds it from
# its entries (a hidden directory would come back), and what the session
# reads there is read-only already.
# shellcheck disable=SC2088 # literal ~ entries, as the config holds them
for h in "~/.claude" "~/.claude/skills" "~/.claude/settings.json" "~/.claude.json" "$U/.claude/projects"; do
    set_config "hide=$h"
    assert_eq "$(rc_l --check)" 2 "T-40 R-29 hide=$h is refused"
done
mkdir -p "$U/.claude-other"
set_config "hide=~/.claude-other"
assert_eq "$(rc_l --check)" 0 "T-40 R-29 a hide= next to ~/.claude is fine"
rm -rf "$U/.claude-other"
set_config ""

# R-30: an /etc file the toolbox links to the host, replaced there (no links
# left), is bound from a copy; bwrap cannot bind a deleted file.
printf 'nameserver 192.0.2.1\n' >"$TMP/resolv.conf"
bhf() { # present|deleted STATE_DIR
    env HOME="$U" bash -c 'source "$1"; STATE_DIR="$3"
        if [ "$4" = deleted ]; then stat() { if [ "$1" = -c ] && [ "$2" = %h ]; then echo 0; else command stat "$@"; fi; }; fi
        bind_host_file "$2"; printf "%s\n" "${BWRAP[*]}"' _ "$LAUNCHER" "$TMP/resolv.conf" "$2" "$1"
}
out="$(bhf present "$TMP/hf-state" 2>&1)"
check "T-40 R-30 a host /etc file is bound as it is" has_text "--ro-bind $TMP/resolv.conf $TMP/resolv.conf" "$out"
out="$(bhf deleted "$TMP/hf-state" 2>&1)"
check "T-40 R-30 one the host replaced is bound from a copy" \
    has_text "--ro-bind $TMP/hf-state/host-etc/resolv.conf $TMP/resolv.conf" "$out"
check "T-40 R-30 ...with its content" cmp -s "$TMP/resolv.conf" "$TMP/hf-state/host-etc/resolv.conf"
if [ "$(id -u)" != 0 ]; then
    mkdir -p "$TMP/hf-ro"
    chmod 500 "$TMP/hf-ro"
    out="$(bhf deleted "$TMP/hf-ro" 2>&1)"
    chmod 700 "$TMP/hf-ro"
    check "T-40 R-30 no copy possible: not bound" lacks_text "--ro-bind" "$out"
    check "T-40 R-30 ...and the launcher says why" has_text "was replaced on the host" "$out"
fi

# R-31: a session cache's owner names its pid namespace; one of another
# namespace waits a day; stale ones go at every start, whatever the mode.
mkdir -p "$SC/session-cache.foreign1/.cache" "$SC/session-cache.foreign2/.cache" "$SC/session-cache.dead2/.cache"
echo "1 1 pid:[1]" >"$SC/session-cache.foreign1.owner"
echo "1 1 pid:[1]" >"$SC/session-cache.foreign2.owner"
touch -d '2 days ago' "$SC/session-cache.foreign2"
echo "999999999 1 $(readlink /proc/self/ns/pid 2>/dev/null)" >"$SC/session-cache.dead2.owner"
set_config ""
quiet run_l --check
check "T-40 R-31 another pid namespace's session cache is kept for a day" test -d "$SC/session-cache.foreign1"
check_not "T-40 R-31 ...and deleted after it" test -e "$SC/session-cache.foreign2"
check_not "T-40 R-31 stale session caches are reaped in persist mode too" test -e "$SC/session-cache.dead2"
rm -rf "$SC/session-cache.foreign1" "$SC/session-cache.foreign1.owner"
own="$(env HOME="$U" bash -c 'source "$1"; cache_session_dir; cat "$CACHE_SESSION_DIR.owner"; cache_session_cleanup' _ "$LAUNCHER")"
check "T-40 R-31 a session cache's owner is PID STARTTIME PIDNS" grep -qE '^[0-9]+ [0-9]+ pid:\[[0-9]+\]$' <<<"$own"

# R-18: the dotenv files of the whole tree are masked, build output too; a
# link named like one masks the project file it points at, never one outside
# the project or in git's metadata; each file once.
mkdir -p "$PROJ/l3/a/b/c/d/e" "$PROJ/l3/dist" "$PROJ/l3/real"
echo 'X=1' >"$PROJ/l3/a/b/c/d/e/.env"
echo 'X=1' >"$PROJ/l3/dist/.env.production"
echo 'X=1' >"$PROJ/l3/.env.one"
echo 'X=1' >"$PROJ/l3/real/settings.cfg"
ln -s .env.one "$PROJ/l3/.env.dup"
ln -s real/settings.cfg "$PROJ/l3/.env.alias"
ln -s /etc/hostname "$PROJ/l3/.env.system"
ln -s ../.git/config "$PROJ/l3/.env.git"
dry="$(run_l --dry-run 2>/dev/null)"
check "T-40 R-18 a dotenv file deep in the tree is masked" has_text "--ro-bind $MASK $PROJ/l3/a/b/c/d/e/.env " "$dry"
check "T-40 R-18 one in build output is masked" has_text "--ro-bind $MASK $PROJ/l3/dist/.env.production " "$dry"
check "T-40 R-18 a link masks the project file it points at" has_text "--ro-bind $MASK $PROJ/l3/real/settings.cfg " "$dry"
assert_eq "$(grep -o -- "$MASK $PROJ/l3/.env.one " <<<"$dry" | wc -l)" 1 "T-40 R-18 a file and its link are masked once"
check "T-40 R-18 a link out of the project masks nothing" lacks_text "$MASK /etc/hostname" "$dry"
check "T-40 R-18 a link into .git masks nothing" lacks_text "$MASK $PROJ/.git/config" "$dry"
out="$(env HOME="$U" bash -c 'source "$1"; PROJECT="$2"; DOTENV_MAX=2; find_dotenv_files; echo "n=${#DOTENV_FILES[@]}"' _ "$LAUNCHER" "$PROJ/l3" 2>&1)"
check "T-40 R-18 past the cap the launcher warns" has_text "more than 2 dotenv files" "$out"
check "T-40 R-18 ...and masks the first ones" has_text "n=2" "$out"
rm -rf "$PROJ/l3"

# Step 25: the keys of ~/.claude/settings.json that run commands or grant
# permissions later are reported when the session changed them; others not.
sr="$(env HOME="$U" bash -c 'source "$1"; SETTINGS_BEFORE=$(settings_digest)
    printf "{\"theme\":\"dark\"}\n" >"$HOME/.claude/settings.json"; settings_report; echo between
    printf "{\"permissions\":{\"allow\":[\"Bash\"]},\"statusLine\":{\"command\":\"x\"}}\n" >"$HOME/.claude/settings.json"
    settings_report' _ "$LAUNCHER" 2>&1)"
check_not "T-40 a changed theme is no settings report" has_text "settings.json changed" "${sr%%between*}"
check "T-40 changed permissions are reported" has_text "  permissions" "${sr#*between}"
check "T-40 ...and a changed status line" has_text "  statusLine" "${sr#*between}"
echo '{}' >"$U/.claude/settings.json"

# R-19: a closed terminal (HUP) ends the session, not the reports: they run,
# are kept in the state dir and shown by the next start.
mkdir -p "$TMP/hupbin"
printf '#!/bin/sh\nprintf %s >%s\nkill -HUP "$PPID"\nexit 0\n' "'{\"apiKeyHelper\":\"/tmp/x\"}\n'" "'$U/.claude/settings.json'" \
    >"$TMP/hupbin/bwrap"
chmod +x "$TMP/hupbin/bwrap"
rm -f "$SC"/session-report.*
out="$(PATH="$TMP/hupbin:$PATH" run_l 2>&1; echo "rc=$?")"
check "T-40 R-19 a session ended by HUP exits 129" has_text "rc=129" "$out"
check "T-40 R-19 ...after its reports" has_text "settings.json changed" "$out"
check "T-40 R-19 the report is kept for the next start" test -n "$(find "$SC" -maxdepth 1 -name 'session-report.*')"
echo '{}' >"$U/.claude/settings.json"
out="$(out_l --check)"
check "T-40 R-19 the next start shows it" has_text "ended with a closed terminal or a kill" "$out"
check "T-40 R-19 ...with what changed" has_text "  apiKeyHelper" "$out"
check_not "T-40 R-19 ...once" test -n "$(find "$SC" -maxdepth 1 -name 'session-report.*')"
check_not "T-40 R-19 a start without one shows nothing" has_text "ended with a closed terminal" "$(out_l --check)"

# Step 26: a toolbox home kept in a dot-directory of the host home
# (~/.local/share/boxes/dev): a project under it is accepted, by the launcher
# and by the file hook; the rest of that dot-directory is not.
NB="$TMP/hosthome/.local/share/boxes/dev"
mkdir -p "$NB/proj" "$NB/.cache/x" "$TMP/hosthome/.local/share/other"
rp() { (cd "$1" && env HOME="$NB" bash -c 'source "$1"; HOST_HOME_REAL="$2"; resolve_project && echo accepted' \
    _ "$LAUNCHER" "$TMP/hosthome" 2>&1); }
check "T-40 a project under a toolbox home kept in a host dot-directory is accepted" has_text accepted "$(rp "$NB/proj")"
check_not "T-40 ...not elsewhere in that dot-directory" has_text accepted "$(rp "$TMP/hosthome/.local/share/other")"
check_not "T-40 ...nor in the toolbox home's own dot-directories" has_text accepted "$(rp "$NB/.cache/x")"
HOME="$NB" "$INSTALLER" install --staging --root "$TMP/tree-nb" --home "$TMP/hosthome" --home "$NB" >/dev/null 2>&1
fh() { # PROJECT [HOME]
    printf '{"tool_name":"Write","tool_input":{"file_path":"%s/x.txt","content":"x"}}' "$1" |
        env -i HOME="${2:-$NB}" PATH=/usr/bin:/bin CLAUDE_PROJECT_DIR="$1" "$TMP/tree-nb/opt/claude-guard/claude-guard-file.sh" >/dev/null 2>&1
}
assert_eq "$(rc_of fh "$NB/proj")" 0 "T-40 the file hook writes in a project under a toolbox home kept in a host dot-directory"
assert_eq "$(rc_of fh "$TMP/hosthome/.local/share/other")" 2 "T-40 ...not in another directory of that dot-directory"
assert_eq "$(rc_of fh "$NB/.cache/x")" 2 "T-40 ...nor in the toolbox home's own dot-directories"
# Only a recorded home exempts: a HOME the session's settings moved into the
# host's dot-directory does not.
mkdir -p "$TMP/hosthome/.local/share/forged/proj"
assert_eq "$(rc_of fh "$TMP/hosthome/.local/share/forged/proj" "$TMP/hosthome/.local/share/forged")" 2 \
    "T-40 ...nor under a HOME the install did not record"
rm -rf "$NB" "$TMP/hosthome/.local" "$TMP/tree-nb"

# Step 27: Pi's guard state is protected like claude-guard's.
check "T-40 ~/.local/state/pi-guard is protected" lib protected_source "$U/.local/state/pi-guard"
check "T-40 ~/.local/share/pi-guard is protected" lib protected_source "$U/.local/share/pi-guard/manifest.sha256"
check_not "T-40 ~/.local/share/pnpm stays mountable" lib protected_source "$U/.local/share/pnpm"

# Step 29: an old bubblewrap stops the preflight with a clear message.
mkdir -p "$TMP/oldbwrap"
cat >"$TMP/oldbwrap/bwrap" <<'EOF'
#!/bin/sh
case "$1" in
--version) echo "bubblewrap 0.4.1" ;;
*) printf '%s\n' "usage: bwrap [OPTIONS...] [--] COMMAND [ARGS...]" "    --args FD   Parse NUL-separated args from FD" \
    "    --bind SRC DEST   Bind mount" ;;
esac
EOF
chmod +x "$TMP/oldbwrap/bwrap"
bwf() { env HOME="$U" bash -c 'source "$1"; BWRAP_BIN="$2"; bwrap_features && echo ok' _ "$LAUNCHER" "$1"; }
out="$(bwf "$TMP/oldbwrap/bwrap" 2>&1)"
assert_eq "$(rc_of bwf "$TMP/oldbwrap/bwrap")" 5 "T-40 an old bubblewrap stops the preflight"
check "T-40 ...naming its version" has_text "bubblewrap 0.4.1" "$out"
check "T-40 ...and what it lacks" has_text "--perms" "$out"
if [ "$NO_BWRAP" = false ]; then
    check "T-40 the installed bubblewrap has what the sandbox needs" has_text ok "$(bwf "$(command -v bwrap)" 2>&1)"
fi

# --- install.sh user --remove ---------------------------------------------------------------------
out="$(user_setup --dry-run --remove 2>&1)"
check "T-40 user --dry-run --remove says what would go" has_text "would remove" "$out"
check "T-40 user --dry-run --remove keeps the link" test -L "$U/.local/bin/claude-guarded"
check "T-40 user --dry-run --remove keeps auto.conf" test -f "$CONF/auto.conf"
user_setup --remove >/dev/null 2>&1
check_not "T-40 user --remove drops the link" test -e "$U/.local/bin/claude-guarded"
check_not "T-40 user --remove drops auto.conf" test -e "$CONF/auto.conf"
check "T-40 user --remove keeps the config" test -f "$CONF/config"
check "T-40 user --remove keeps the env file" test -f "$CONF/env"
user_setup >/dev/null 2>&1

# --- inside the sandbox (opt-in) -------------------------------------------------------------------
if [ "${CLAUDE_GUARD_TEST_SANDBOX:-}" = 1 ] && [ "$NO_BWRAP" = false ]; then
    set_env_file "SANDBOX_SECRET=s3cret"
    set_config ""
    inside() {
        (cd "$PROJ" && env HOME="$U" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" OUTSIDE_VAR=leak \
            "$U/.local/bin/claude-guarded" --shell -c "$1" 2>/dev/null)
    }
    check "T-40 sandbox: the project is writable" inside 'echo x >probe && rm probe'
    check_not "T-40 sandbox: .git is read-only" inside 'echo x >.git/hooks/pre-commit'
    check "T-40 sandbox: settings.json is writable in balanced" inside 'echo x >~/.claude/settings.json'
    check "T-40 sandbox: projects/ is writable" inside 'echo x >~/.claude/projects/probe && rm ~/.claude/projects/probe'
    check_not "T-40 sandbox: ~/.ssh is hidden" inside 'test -e ~/.ssh'
    check_not "T-40 sandbox: the host's /run/user is hidden" inside "test -e /run/user/$(id -u)/bus"
    check "T-40 sandbox: the env file reaches the session" inside 'test "$SANDBOX_SECRET" = s3cret'
    check "T-40 sandbox: other variables do not" inside 'test -z "${OUTSIDE_VAR:-}"'
    check "T-40 sandbox: claude is on the PATH" inside 'claude --version | grep -q 9.9.9'
    check_not "T-40 sandbox: no privileges" inside 'grep -q "^CapEff:.*[1-9a-f]" /proc/self/status'
    check "T-40 sandbox: a new file in ~ vanishes" inside 'echo x >~/vanish'
    check_not "T-40 sandbox: ...after the session" test -e "$U/vanish"
    # Only where ssh reads the system config outside (inside a guarded
    # session every root file already shows as 65534).
    if command -v ssh >/dev/null 2>&1 && ssh -G github.com >/dev/null 2>&1; then
        check "T-40 sandbox: ssh reads the system config" inside 'ssh -G github.com >/dev/null'
        if ssh -G github.com | grep -q '^requiredrsasize 2048'; then
            check "T-40 sandbox: ...crypto policy included" inside 'ssh -G github.com | grep -q "^requiredrsasize 2048"'
        fi
    fi
    check "T-40 sandbox: ~/.cache persists" inside 'echo x >~/.cache/probe'
    check "T-40 sandbox: ...after the session" test -f "$U/.cache/probe"
    set_config "setting.cache=session"
    check_not "T-40 sandbox: setting.cache=session starts empty" inside 'test -e ~/.cache/probe'
    check "T-40 sandbox: ...is writable" inside 'echo x >~/.cache/probe2 && echo x >~/.npm/probe2'
    check_not "T-40 sandbox: ...and keeps nothing" test -e "$U/.cache/probe2"
    inside 'mkdir -p ~/.cache/ro/x && chmod 000 ~/.cache/ro/x && chmod 500 ~/.cache/ro' || true
    assert_eq "$(session_dirs)" "" "T-40 sandbox: the session cache is deleted, read-only directories included"
    set_config ""
    set_config "mount.tool=~/.cargo"
    check_not "T-40 sandbox: a toolchain home is read-only by default" inside 'echo x >~/.cargo/probe'
    check "L5 sandbox: ...but its registry follows the cache (persist)" inside 'echo x >~/.cargo/registry/probe'
    check "L5 sandbox: ...and is kept" test -f "$U/.cargo/registry/probe"
    check_not "L5 sandbox: its bin/ is not writable" inside 'echo x >~/.cargo/bin/probe'
    rm -f "$U/.cargo/registry/probe"
    set_config "mount.tool=~/.cargo" "setting.tool_homes=ro"
    check_not "L5 sandbox: setting.tool_homes=ro: the registry is read-only" inside 'echo x >~/.cargo/registry/probe'
    check "T-40 sandbox: ...and readable" inside 'test -d ~/.cargo/registry'
    check_not "T-40 sandbox: its token file is masked" inside 'grep -q token ~/.cargo/credentials.toml'
    set_config "mount.tool=~/.cargo" "setting.tool_homes=rw"
    check "T-40 sandbox: setting.tool_homes=rw makes it writable" inside 'echo x >~/.cargo/registry/probe'
    check_not "T-40 sandbox: its bin/ is not" inside 'echo x >~/.cargo/bin/probe'
    check_not "T-40 sandbox: its token file is masked" inside 'grep -q token ~/.cargo/credentials.toml'
    set_config ""
    rm -rf "$U/.cache/claude-guard"
    inside 'touch ~/.cache/claude-guard/x' || true
    check_not "T-40 sandbox: the state dir is hidden on the first run" test -e "$U/.cache/claude-guard/x"
    check "T-40 sandbox: the caller's umask is kept" bash -c 'umask 022; cd "$1" && env HOME="$2" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$3" "$2/.local/bin/claude-guarded" --shell -c "test \"\$(umask)\" = 0022" 2>/dev/null' _ "$PROJ" "$U" "$TREE"
    mkdir -p "$PROJ/private" "$PROJ/sealed"
    echo s >"$PROJ/private/data"
    set_config "hide=$PROJ/private" "mount.ro=$PROJ/sealed"
    check_not "T-40 sandbox: a hide inside the project hides" inside 'test -e private/data'
    check_not "T-40 sandbox: a mount.ro inside the project is read-only" inside 'touch sealed/x'
    check "T-40 sandbox: the rest of the project stays writable" inside 'touch elsewhere.txt && rm elsewhere.txt'
    set_config ""
    rm -rf "$PROJ/private" "$PROJ/sealed"
    # Dotenv files read as empty; setting.dotenv=env hands their variables over.
    printf '%s\n' 'DOTENV_ONLY=from-dotenv' >"$PROJ/.env"
    echo 'X=1' >"$PROJ/.env.example"
    check "T-40 sandbox: a project dotenv file reads as empty" inside 'test -e .env && ! test -s .env'
    check_not "T-40 sandbox: ...and cannot be rewritten" inside 'echo x >.env'
    check "T-40 sandbox: its template is readable" inside 'grep -q X=1 .env.example'
    check "T-40 sandbox: its variables stay out by default" inside 'test -z "${DOTENV_ONLY:-}"'
    check "T-40 sandbox: the file outside is untouched" grep -qx 'DOTENV_ONLY=from-dotenv' "$PROJ/.env"
    set_config "setting.dotenv=env"
    check "T-40 sandbox: dotenv=env passes its variables" inside 'test "$DOTENV_ONLY" = from-dotenv && ! test -s .env'
    set_config "setting.dotenv=visible"
    check "T-40 sandbox: dotenv=visible shows the file" inside 'test -s .env'
    set_config ""
    rm -f "$PROJ/.env" "$PROJ/.env.example"
    # The audit log is written from inside and stays after the session.
    rm -rf "$U/.local/state/claude-guard"
    inside "printf '%s' '{\"tool_name\":\"Bash\",\"session_id\":\"s2\",\"tool_input\":{\"command\":\"cat ~/.ssh/id_ed25519\"}}' | CLAUDE_PROJECT_DIR=\"\$PWD\" $GUARD/claude-guard-bash.sh" >/dev/null 2>&1 || true
    check "T-15 sandbox: a refusal inside is logged outside" grep -q '"verdict":"deny"' "$U/.local/state/claude-guard/audit.jsonl"
    check_not "T-15 sandbox: the rest of ~/.local/state is hidden" inside 'test -e ~/.local/state/other'
    out="$(cd "$PROJ" && env HOME="$U" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
        "$U/.local/bin/claude-guarded" --check 2>&1)"
    check "T-40 sandbox: --check runs the end-to-end check inside it" has_text "end-to-end check passed" "$out"
    check "T-40 sandbox: ...and the diagnostics" has_text "Diagnostics (what the session will find):" "$out"
    # The canaries follow the session's policy: strict asks about a harmless
    # command and refuses an upload.
    out="$(cd "$PROJ" && env HOME="$U" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
        "$U/.local/bin/claude-guarded" --check --policy strict 2>&1)"
    check "T-42 sandbox: the end-to-end check passes under a strict session" has_text "end-to-end check passed" "$out"
    check "T-42 sandbox: ...a harmless command is asked about" has_text "PASS harmless command: ask" "$out"
    check "T-42 sandbox: ...an upload is refused" has_text "PASS upload of local data: deny" "$out"
else
    echo "claude-guarded: skipped the in-sandbox checks (set CLAUDE_GUARD_TEST_SANDBOX=1; needs bwrap and unprivileged user namespaces)"
fi

t_summary
