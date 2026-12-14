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
check "T-40 settings.json is read-only" has_args "--ro-bind $U/.claude/settings.json $U/.claude/settings.json "
check "T-40 skills are read-only" has_args "--ro-bind $U/.claude/skills $U/.claude/skills "
check "T-40 projects (memory, transcripts) are writable" has_args "--bind $U/.claude/projects $U/.claude/projects "
check "T-40 ~/.claude.json is writable" has_args "--bind $U/.claude.json $U/.claude.json "
check "T-40 the Claude Code binaries are read-only" has_args "--ro-bind $U/.local/share/claude $U/.local/share/claude "
check "T-40 the detected PATH dir is read-only" has_args "--ro-bind $U/tools/bin $U/tools/bin "
check "T-40 ~/.ssh is not mounted" lacks_text " $U/.ssh" "$dry"
check "T-40 the network is shared by default" lacks_text "--unshare-net" "$dry"
check "T-40 a synthesized gitconfig" has_args "--ro-bind-data 9 $U/.gitconfig"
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
    "mount.ro=~/.ssh" "mount.ro=~" "mount.rw=~/.local/bin" "mount.rw=~/.local/share/claude" \
    "agent.rw=settings.json" "agent.rw=skills" "agent.rw=a/b" "agent.tmp=skills"; do
    set_config "$cfg"
    assert_eq "$(rc_l --check)" 2 "T-40 config '$cfg' is refused"
done
set_config ""
for line in "LD_PRELOAD=/x.so" "NODE_OPTIONS=--require=/x" "GIT_CONFIG_GLOBAL=/x" "BASH_ENV=/x" \
    "CLAUDE_ENV_FILE=/x" "DISABLE_AUTOUPDATER=0" "not a pair" "1BAD=x"; do
    set_env_file "$line"
    assert_eq "$(rc_l --check)" 2 "T-40 env file line '$line' is refused"
done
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
        bash -c 'source "$1"; ENV_FILE="$2"; ENV_PASS+=(FOO_API_KEY UNSET_NAME); SECURITY_POLICY=strict
            CURRENT_USER=tester; check_env_config; launch_env 2>/dev/null; env' _ "$LAUNCHER" "$ENVF"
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
senv_git="$(env -i HOME="$U" PATH=/usr/bin:/bin bash -c 'source "$1"; GIT_HARDENING=false; CURRENT_USER=tester
    check_env_config; launch_env 2>/dev/null; env' _ "$LAUNCHER")"
check "T-41 git_hardening=false reaches the hooks as 0" has_line "CLAUDE_GUARD_GIT_HARDENING=0" "$senv_git"
senv_update="$(env -i HOME="$U" PATH=/usr/bin:/bin bash -c 'source "$1"; AUTOUPDATE=true; CURRENT_USER=tester
    check_env_config; launch_env 2>/dev/null; env' _ "$LAUNCHER")"
check "T-40 setting.autoupdate=true leaves the updater on" lacks_text "DISABLE_AUTOUPDATER" "$senv_update"
check "T-40 the sandbox PATH is expanded" has_line "PATH=$U/.local/bin:/usr/local/bin:/usr/bin:/bin" "$senv"
check "T-40 TMPDIR is the private /tmp" has_line "TMPDIR=/tmp" "$senv"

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

# --- install.sh user --remove ---------------------------------------------------------------------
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
    check_not "T-40 sandbox: settings.json is read-only" inside 'echo x >~/.claude/settings.json'
    check "T-40 sandbox: projects/ is writable" inside 'echo x >~/.claude/projects/probe && rm ~/.claude/projects/probe'
    check_not "T-40 sandbox: ~/.ssh is hidden" inside 'test -e ~/.ssh'
    check_not "T-40 sandbox: the host's /run/user is hidden" inside "test -e /run/user/$(id -u)/bus"
    check "T-40 sandbox: the env file reaches the session" inside 'test "$SANDBOX_SECRET" = s3cret'
    check "T-40 sandbox: other variables do not" inside 'test -z "${OUTSIDE_VAR:-}"'
    check "T-40 sandbox: claude is on the PATH" inside 'claude --version | grep -q 9.9.9'
    check_not "T-40 sandbox: no privileges" inside 'grep -q "^CapEff:.*[1-9a-f]" /proc/self/status'
    check "T-40 sandbox: a new file in ~ vanishes" inside 'echo x >~/vanish'
    check_not "T-40 sandbox: ...after the session" test -e "$U/vanish"
else
    echo "claude-guarded: skipped the in-sandbox checks (set CLAUDE_GUARD_TEST_SANDBOX=1; needs bwrap and unprivileged user namespaces)"
fi

t_summary
