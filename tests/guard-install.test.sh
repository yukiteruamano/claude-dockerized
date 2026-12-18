#!/bin/bash
# Guard install (install.sh, T-38): the guard is
# installed into a staging managed dir, wired to the installed hooks, pinned
# to the trusted tool path, policy mode and extra homes; `check` verifies it
# and reports drift; install refuses foreign managed files and non-root runs.
#
# Usage: bash tests/guard-install.test.sh
# shellcheck disable=SC2317  # helpers run via check

set -u

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
T_SUITE="guard-install"
# shellcheck source=tests/lib/assert.sh
source "$SCRIPT_DIR/lib/assert.sh"

INSTALLER="$REPO_DIR/install.sh"
TMP="$(t_tmpdir)"
trap 'rm -rf "$TMP"' EXIT
export NO_COLOR=1

for tool in node timeout; do
    if ! PATH=/usr/bin:/bin command -v "$tool" >/dev/null 2>&1; then
        echo "guard-install: skipped ($tool not in /usr/bin:/bin)"
        exit 0
    fi
done

ROOT="$TMP/root"
DEST="$ROOT/etc/claude-code"
GUARD="$ROOT/opt/claude-guard"
FAKE_HOME="$TMP/toolbox-home"
REAL_HOME="$TMP/real-home"
mkdir -p "$FAKE_HOME" "$REAL_HOME"

install_staged() { HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$ROOT" --home "$REAL_HOME" "$@" >/dev/null 2>&1; }
check_output() { HOME="$FAKE_HOME" "$INSTALLER" check --staging --root "$ROOT" 2>&1; }
check_staged() { check_output >/dev/null; }
quiet() { "$@" >/dev/null 2>&1; }
json() { node -e "const s=require(process.argv[1]);console.log($1)" "$DEST/managed-settings.json"; }

# --- install --------------------------------------------------------------
check "T-38 staged install succeeds" install_staged
for f in claude-guard-bash.sh claude-guard-file.sh guard-log.sh guard-eval.js guard-audit.js; do
    check "T-38 $f is installed byte for byte" cmp -s "$REPO_DIR/hooks/$f" "$GUARD/$f"
done
for f in unsafe-tool-patterns.json prompt-injection-patterns.json allow-patterns.json VERSION LICENSE.opencode-policy; do
    check "T-38 policies/$f is installed byte for byte" cmp -s "$REPO_DIR/policies/$f" "$GUARD/policies/$f"
done
check "T-38 hooks are executable" test -x "$GUARD/claude-guard-bash.sh"
assert_eq "$(cat "$GUARD/hook-path")" "/usr/bin:/bin" "T-38 hook-path pins the system tool path"
assert_eq "$(cat "$GUARD/policy-mode")" "balanced" "T-38 default policy mode"
homes="$(cat "$GUARD/homes")"
check "T-38 homes lists the toolbox home" has_line "$(realpath "$FAKE_HOME")" "$homes"
check "T-38 homes lists the --home directory" has_line "$(realpath "$REAL_HOME")" "$homes"
check "T-38 session rules installed" cmp -s "$REPO_DIR/config/session-rules.md" "$DEST/CLAUDE.md"

# --- managed policy -------------------------------------------------------
assert_eq "$(json 's.hooks.PreToolUse.map(h=>h.hooks[0].command).join(" ")')" \
    "$GUARD/claude-guard-bash.sh $GUARD/claude-guard-file.sh" \
    "T-38 managed hooks point at the installed copy"
assert_eq "$(json 's.hooks.PreToolUse.map(h=>h.matcher).join(" ")')" \
    "$(node -e 'const s=require(process.argv[1]);console.log(s.hooks.PreToolUse.map(h=>h.matcher).join(" "))' "$REPO_DIR/config/managed-settings.json")" \
    "T-38 matchers are the template's"
assert_eq "$(json 's.hooks.PreToolUse.map(h=>h.onFailure).join(" ")')" "block block" "T-11 a hook that fails blocks the call"
assert_eq "$(json 's.hooks.PreToolUse.filter(h=>new RegExp("^(?:"+h.matcher+")$").test("mcp__files__read")).map(h=>h.hooks[0].command).join(" ")')" \
    "$GUARD/claude-guard-file.sh" "T-09 MCP tools go through the file hook"
assert_eq "$(json '(s.permissions.ask||[]).length')" "0" "T-41 the hooks ask: no managed ask rule repeats them"
assert_eq "$(json 's.allowManagedHooksOnly')" "true" "T-38 only managed hooks run"
assert_eq "$(json 's.permissions.disableBypassPermissionsMode')" "disable" "T-38 bypass mode disabled"
assert_eq "$(json 's.env.BASH_ENV')" "" "T-38 BASH_ENV pinned empty"
assert_eq "$(json 's.env.CLAUDE_GUARD_POLICY')" "balanced" "T-38 env policy matches the pin"
assert_eq "$(json '"sandbox" in s')" "false" "T-38 the native sandbox is not forced off"
assert_eq "$(json '"DISABLE_AUTOUPDATER" in s.env')" "false" "T-38 native auto-updates stay on by default"
check "T-38 host deny rules added" has_text "Bash(flatpak-spawn *)" "$(cat "$DEST/managed-settings.json")"
check "T-38 the template's deny rules are kept" has_text "Read(//proc/*/environ)" "$(cat "$DEST/managed-settings.json")"
# Claude Code's own deny rules cannot make exceptions, so they name only what
# is always a secret: the hooks judge the rest (templates such as
# .env.example, a source file named credentials.ts, rm -rf of a path).
check "T-26 the Read deny rules name the dotenv files that hold secrets" has_text '"Read(./**/.env.local)"' "$(cat "$DEST/managed-settings.json")"
check_not "T-26 ...but no wildcard that takes .env.example from the Read tool" has_text '"Read(./**/.env.*)"' "$(cat "$DEST/managed-settings.json")"
check_not "T-26 ...nor src/credentials.ts" has_text '"Read(./**/credentials*)"' "$(cat "$DEST/managed-settings.json")"
check "T-41 rm -rf of the root stays a managed deny rule" has_text '"Bash(rm -rf /)"' "$(cat "$DEST/managed-settings.json")"
check_not "T-41 ...without refusing rm -rf of every absolute path" has_text '"Bash(rm -rf /*)"' "$(cat "$DEST/managed-settings.json")"

# --- check ----------------------------------------------------------------
check "T-38 check passes on a fresh install" check_staged
check "T-38 check names the release" has_text "claude-guard v$(cat "$REPO_DIR/VERSION") (bash v" "$(check_output 2>&1)"
check "T-38 the release number is installed" cmp -s "$REPO_DIR/VERSION" "$GUARD/VERSION"
check_not "T-38 the check's own canary calls leave no audit log" test -e "$FAKE_HOME/.local/state/claude-guard/audit.jsonl"
printf '\n# local edit\n' >>"$GUARD/claude-guard-bash.sh"
out="$(check_output)"
check_not "T-15 check fails on an edited hook" check_staged
check "T-38 check names the edited hook" has_text "claude-guard-bash.sh differs" "$out"
check "T-38 reinstall restores the hook" install_staged
check "T-38 check passes after reinstall" check_staged
node -e 'const f=process.argv[1];const s=require(f);s.permissions.deny=[];require("fs").writeFileSync(f,JSON.stringify(s,null,2)+"\n")' "$DEST/managed-settings.json"
check_not "T-15 check fails on an emptied deny list" check_staged
check "T-38 reinstall restores the policy" install_staged

# --- the installed hooks protect the extra home ---------------------------
PROJECT="$TMP/project"
mkdir -p "$PROJECT"
hook() {
    printf '%s' "$2" | env -i HOME="$FAKE_HOME" CLAUDE_PROJECT_DIR="$PROJECT" "$GUARD/$1" >/dev/null 2>&1
}
rc_hook() { local rc=0; hook "$@" || rc=$?; printf '%s' "$rc"; }
assert_eq "$(rc_hook claude-guard-file.sh "{\"tool_name\":\"Grep\",\"tool_input\":{\"pattern\":\"t\",\"path\":\"$REAL_HOME/.config\"}}")" 2 \
    "T-38 Grep over the real home's .config is refused"
assert_eq "$(rc_hook claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$PROJECT/a.txt\",\"content\":\"x\"}}")" 0 \
    "T-38 writes inside the project stay allowed"
assert_eq "$(rc_hook claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"flatpak-spawn --host sh"}}')" 2 \
    "T-38 leaving the toolbox is refused"
assert_eq "$(rc_hook claude-guard-file.sh "{\"tool_name\":\"mcp__files__read\",\"tool_input\":{\"path\":\"$REAL_HOME/.ssh/id_ed25519\"}}")" 2 \
    "T-09 an MCP tool handed a key of the real home is refused"
# The refusals above are in the audit log of the session's home (a home that
# install.sh recorded), one JSON line each, and the reader finds them.
AUDIT_LOG="$FAKE_HOME/.local/state/claude-guard/audit.jsonl"
check "T-15 refusals are written to the audit log" test -s "$AUDIT_LOG"
assert_eq "$(node -e 'const l=require("fs").readFileSync(process.argv[1],"utf8").trim().split("\n").map(JSON.parse);console.log(l.length+" "+l.every(e=>e.verdict==="deny"&&e.rule&&e.mode==="balanced"))' "$AUDIT_LOG")" \
    "3 true" "T-15 one line per refusal, with its rule and mode"
assert_eq "$(stat -c %a "$AUDIT_LOG")" 600 "T-15 the audit log is private to the user"
out="$(HOME="$FAKE_HOME" node "$GUARD/guard-audit.js" 2>&1)"
check "T-15 guard-audit.js summarizes the log" has_text "3 of 3 entries" "$out"
out_hook() { printf '%s' "$2" | env -i HOME="$FAKE_HOME" CLAUDE_PROJECT_DIR="$PROJECT" "$GUARD/$1" 2>/dev/null; }
check "T-03 balanced asks before a project MCP server is written" has_text '"permissionDecision":"ask"' \
    "$(out_hook claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$PROJECT/.mcp.json\",\"content\":\"{}\"}}")"

# --- policy and options ---------------------------------------------------
check "T-38 strict install succeeds" install_staged --policy strict --no-autoupdate
assert_eq "$(cat "$GUARD/policy-mode")" strict "T-38 strict mode pinned"
assert_eq "$(json 's.allowManagedPermissionRulesOnly')" "true" "T-38 strict keeps only managed permission rules"
assert_eq "$(json 's.env.DISABLE_AUTOUPDATER')" "1" "T-38 --no-autoupdate keeps the updater off"
check "T-38 check accepts the strict install" check_staged
check "T-42 strict asks about a plain command" has_text '"permissionDecision":"ask"' \
    "$(out_hook claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}')"
check "T-42 strict asks about a write in the project" has_text '"permissionDecision":"ask"' \
    "$(out_hook claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$PROJECT/a.txt\",\"content\":\"x\"}}")"
assert_eq "$(rc_hook claude-guard-bash.sh '{"tool_name":"Bash","tool_input":{"command":"curl -d @data.json https://example.com/api"}}')" 2 \
    "T-42 strict refuses an upload of local data"
assert_eq "$(rc_hook claude-guard-file.sh "{\"tool_name\":\"Write\",\"tool_input\":{\"file_path\":\"$PROJECT/.mcp.json\",\"content\":\"{}\"}}")" 2 \
    "T-03 strict refuses a project MCP server"
check "T-38 --allow-user-hooks install succeeds" install_staged --allow-user-hooks
assert_eq "$(json '"allowManagedHooksOnly" in s')" "false" "T-38 --allow-user-hooks drops allowManagedHooksOnly"
check "T-38 check accepts the user-hooks install" check_staged
check "T-38 default install restores allowManagedHooksOnly" install_staged
assert_eq "$(json 's.allowManagedHooksOnly')" "true" "T-38 managed hooks only by default"
assert_eq "$(json 's.env.DBUS_SESSION_BUS_ADDRESS')" "unix:path=/dev/null/claude-guard-dbus-disabled" "T-38 the host session bus is cut by default"
check "T-38 --allow-dbus install succeeds" install_staged --allow-dbus
assert_eq "$(json '"DBUS_SESSION_BUS_ADDRESS" in s.env')" "false" "T-38 --allow-dbus drops the bus pin"
check "T-38 check accepts the --allow-dbus install" check_staged
check "T-38 default install cuts the bus again" install_staged
assert_eq "$(json '"DBUS_SESSION_BUS_ADDRESS" in s.env')" "true" "T-38 the bus pin is back"
check_not "T-38 unknown policy refused" install_staged --policy lax
check_not "T-38 relative --root refused" quiet "$INSTALLER" install --staging --root relative/dir
check_not "T-38 relative --prefix refused" quiet "$INSTALLER" install --staging --root "$TMP/x" --prefix opt/guard
check_not "T-38 relative --home refused" install_staged --home relative

# --- layout and migration from /etc/claude-code/hooks-guard ---------------
assert_eq "$(json 's.hooks.PreToolUse[0].hooks[0].command')" "$GUARD/claude-guard-bash.sh" "T-15 the hooks live under /opt/claude-guard"
check_not "T-15 nothing is left in /etc/claude-code/hooks-guard" test -e "$DEST/hooks-guard"
check "T-15 the managed policy protects the guard dir" has_text "Edit(//opt/claude-guard/**)" "$(cat "$DEST/managed-settings.json")"
LROOT="$TMP/legacy"
mkdir -p "$LROOT/etc/claude-code/hooks-guard"
echo old >"$LROOT/etc/claude-code/hooks-guard/.installed-by-claude-guard"
echo '{"old":true}' >"$LROOT/etc/claude-code/managed-settings.json"
check "T-15 a pre-/opt install is upgraded without --force" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$LROOT"
check "T-15 ...its policy kept aside, never as the backup uninstall restores" \
    test -f "$LROOT/etc/claude-code/managed-settings.json.edited" -a ! -e "$LROOT/etc/claude-code/managed-settings.json.bak"
check_not "T-15 the old hooks-guard dir is removed" test -e "$LROOT/etc/claude-code/hooks-guard"
check "T-15 the upgraded install checks clean" quiet env HOME="$FAKE_HOME" "$INSTALLER" check --staging --root "$LROOT"
mkdir -p "$LROOT/etc/claude-code/hooks-guard"
check_not "T-15 check flags a leftover hooks-guard dir" quiet env HOME="$FAKE_HOME" "$INSTALLER" check --staging --root "$LROOT"
rmdir "$LROOT/etc/claude-code/hooks-guard"
check "T-38 --prefix moves the guard dir" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$LROOT" --prefix /usr/local/lib/claude-guard
assert_eq "$(node -e 'const s=require(process.argv[1]);console.log(s.hooks.PreToolUse[0].hooks[0].command)' "$LROOT/etc/claude-code/managed-settings.json")" \
    "$LROOT/usr/local/lib/claude-guard/claude-guard-bash.sh" "T-38 the policy follows --prefix"
check_not "T-38 the previous guard dir is removed" test -e "$LROOT/opt/claude-guard"
check "T-38 check finds a --prefix install by itself" quiet env HOME="$FAKE_HOME" "$INSTALLER" check --staging --root "$LROOT"
check "T-38 uninstall finds it too" quiet env HOME="$FAKE_HOME" "$INSTALLER" uninstall --staging --root "$LROOT"
check_not "T-38 uninstall removed the --prefix dir" test -e "$LROOT/usr/local/lib/claude-guard"

# --- refusals ---------------------------------------------------------------
FROOT="$TMP/foreign"
FOREIGN="$FROOT/etc/claude-code"
mkdir -p "$FOREIGN"
echo '{"permissions":{}}' >"$FOREIGN/managed-settings.json"
check_not "T-38 a foreign managed-settings.json is kept without --force" \
    quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$FROOT"
assert_eq "$(cat "$FOREIGN/managed-settings.json")" '{"permissions":{}}' "T-38 the foreign policy is untouched"
check "T-38 --force replaces it" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$FROOT" --force
check "T-38 --force keeps a backup" test -f "$FOREIGN/managed-settings.json.bak"
check "T-38 uninstall restores the backup" quiet env HOME="$FAKE_HOME" "$INSTALLER" uninstall --staging --root "$FROOT"
assert_eq "$(cat "$FOREIGN/managed-settings.json")" '{"permissions":{}}' "T-38 the previous policy is back"
check_not "T-38 the hooks are gone after uninstall" test -e "$FROOT/opt/claude-guard"

# uninstall removes only what the installer wrote
UROOT="$TMP/uninstall"
check "T-38 install for the uninstall test" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$UROOT"
echo '{"permissions":{"deny":["Bash(x)"]}}' >"$UROOT/etc/claude-code/managed-settings.json"
echo "# site rules" >"$UROOT/etc/claude-code/CLAUDE.md"
check "T-38 uninstall with replaced managed files" quiet env HOME="$FAKE_HOME" "$INSTALLER" uninstall --staging --root "$UROOT"
check "T-38 uninstall keeps a managed policy someone else wrote" test -f "$UROOT/etc/claude-code/managed-settings.json"
check "T-38 uninstall keeps rules someone else wrote" test -f "$UROOT/etc/claude-code/CLAUDE.md"
check_not "T-38 uninstall still removes the guard dir" test -e "$UROOT/opt/claude-guard"
# A managed policy edited since the install (its hash is no longer the
# recorded one, it still wires the guard) is repaired by an update, the edit
# kept aside as .edited; a policy that is not the guard's needs --force and
# is backed up as .bak.
EROOT="$TMP/edited"
EDEST="$EROOT/etc/claude-code"
check "T-38 install for the edited-policy test" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$EROOT"
check "T-38 an update over the unchanged policy needs no --force" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$EROOT"
check_not "T-38 ...and keeps no copy of it" test -e "$EDEST/managed-settings.json.edited"
sed -i 's/"deny": \[/"deny": [\n      "Bash(site-rule *)",/' "$EDEST/managed-settings.json"
check "T-38 an update over an edited guard policy needs no --force" \
    quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$EROOT"
check_not "T-38 ...it restores the policy" grep -q 'site-rule' "$EDEST/managed-settings.json"
check "T-38 ...keeping the edited copy aside" grep -q 'site-rule' "$EDEST/managed-settings.json.edited"
check_not "T-38 ...never as the backup uninstall restores" test -e "$EDEST/managed-settings.json.bak"
printf '{"permissions":{"deny":["Bash(site-rule *)"]}}\n' >"$EDEST/managed-settings.json"
check_not "T-38 an update over a policy that is not the guard's needs --force" \
    quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$EROOT"
check "T-38 ...the other policy is untouched" grep -q 'site-rule' "$EDEST/managed-settings.json"
check "T-38 ...and --force replaces it" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$EROOT" --force
check "T-38 ...keeping it as the backup" grep -q 'site-rule' "$EDEST/managed-settings.json.bak"
# uninstall never puts a backup over a file it kept.
echo "# site rules" >"$EDEST/CLAUDE.md"
echo "# older site rules" >"$EDEST/CLAUDE.md.bak"
check "T-38 uninstall with kept rules and a backup" quiet env HOME="$FAKE_HOME" "$INSTALLER" uninstall --staging --root "$EROOT"
assert_eq "$(cat "$EDEST/CLAUDE.md")" "# site rules" "T-38 uninstall keeps the rules it did not write"
check "T-38 ...and leaves their backup in place" test -f "$EDEST/CLAUDE.md.bak"
check "T-38 ...while the policy it wrote gives way to its backup" grep -q 'site-rule' "$EDEST/managed-settings.json"
check_not "T-38 ...which is the other policy, not the guard's edited one" grep -q 'claude-guard-bash' "$EDEST/managed-settings.json"
# A guard dir under a directory others can write is refused by the root step
# before anything is swapped in (only as root: the order is checked here).
check "T-15 the root step checks the --prefix ancestors first" \
    awk '/^do_install\(\)/ { f = 1 } f && /check_prefix/ { ok = 1 } f && /stage_reader/ { exit !ok } END { exit !ok }' "$REPO_DIR/install-system.sh"

# homes: every spelling of the same directory (ostree /home -> /var/home)
if [ -L /home ] && [ "$(readlink -f /home)" = /var/home ] && [ -d "/var/home/$(id -un)" ]; then
    HROOT="$TMP/homes"
    check "T-38 install with a /var/home home" quiet env HOME="/var/home/$(id -un)" "$INSTALLER" install --staging --root "$HROOT"
    check "T-38 homes lists the /home spelling too" grep -qx "/home/$(id -un)" "$HROOT/opt/claude-guard/homes"
fi

if [ "$(id -u)" -ne 0 ]; then
    # R-27: install runs as the user and calls the privilege tool for
    # install-system.sh alone (a stub here, which records and refuses).
    mkdir -p "$TMP/stubsudo"
    printf '#!/bin/sh\nprintf "%%s\\n" "$@" >"%s"\nexit 1\n' "$TMP/sudo-args" >"$TMP/stubsudo/sudo"
    chmod +x "$TMP/stubsudo/sudo"
    # (CLAUDE_GUARDED unset: this suite may run inside a claude-guarded session)
    out="$(env -u CLAUDE_GUARDED PATH="$TMP/stubsudo:$PATH" HOME="$FAKE_HOME" "$INSTALLER" install --root "$TMP/needs-root" 2>&1)"
    check_not "R-27 nothing is installed when the root step fails" test -e "$TMP/needs-root/opt/claude-guard"
    check "R-27 the privilege tool runs install-system.sh" has_line "$REPO_DIR/install-system.sh" "$(cat "$TMP/sudo-args" 2>/dev/null)"
    check "R-27 ...with the stage" has_line "--stage" "$(cat "$TMP/sudo-args" 2>/dev/null)"
    check "R-27 the failure is reported" has_text "root step failed" "$out"
    check_not "R-27 the stage is removed afterwards" compgen -G "$FAKE_HOME/.cache/claude-guard/stage.*"
    out="$(CLAUDE_GUARDED=1 HOME="$FAKE_HOME" "$INSTALLER" install --root "$TMP/needs-root" 2>&1)"
    check "R-27 a real install is refused inside a claude-guarded session" has_text "claude-guarded session" "$out"
    out="$(HOME="$FAKE_HOME" bash "$REPO_DIR/install-system.sh" install --stage "$TMP" --root "$TMP/needs-root" 2>&1)"
    check "R-27 install-system.sh needs root without --staging" has_text "needs root" "$out"
    out="$("$INSTALLER" check --root "$ROOT" 2>&1)"
    check "T-15 check flags a user-owned guard" has_text "is not owned by root" "$out"
fi

# --- install-system.sh: the root step copies a closed list (R-27) -----------
# A stage made by hand from the installed tree (what install.sh stages, minus
# the manifests the root step writes itself).
SROOT="$TMP/sys"
check "R-27 install for the root-step tests" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$SROOT"
SGUARD="$SROOT/opt/claude-guard"
make_stage() {
    rm -rf "$TMP/stage"
    mkdir -p "$TMP/stage/managed"
    cp -a "$SGUARD" "$TMP/stage/guard"
    rm -f "$TMP/stage/guard/manifest.sha256" "$TMP/stage/guard/managed.sha256"
    cp "$SROOT/etc/claude-code/managed-settings.json" "$SROOT/etc/claude-code/CLAUDE.md" "$TMP/stage/managed/"
}
root_step() { HOME="$FAKE_HOME" bash "$REPO_DIR/install-system.sh" install --stage "$TMP/stage" --root "$SROOT" --staging >/dev/null 2>&1; }
sys_check() { quiet env HOME="$FAKE_HOME" "$INSTALLER" check --staging --root "$SROOT"; }
make_stage
check "R-27 the root step takes the stage install.sh makes (the closed lists agree)" root_step
check "R-27 ...and the result checks clean" sys_check
make_stage
echo 'echo hi' >"$TMP/stage/guard/extra.sh"
check_not "R-27 a file outside the closed list is refused" root_step
check_not "R-27 ...and never reaches the guard dir" test -e "$SGUARD/extra.sh"
check "R-27 ...which still checks clean" sys_check
make_stage
ln -sf /etc/hostname "$TMP/stage/guard/hook-path"
check_not "R-27 a link in the stage is refused" root_step
make_stage
echo lax >"$TMP/stage/guard/policy-mode"
check_not "R-27 an unknown policy mode is refused" root_step
make_stage
echo "$TMP/bin:/usr/bin:/bin" >"$TMP/stage/guard/hook-path"
check_not "R-27 a hook-path other than /usr/bin:/bin is refused" root_step
make_stage
echo 'setting.network=host' >>"$TMP/stage/guard/system.conf"
check_not "R-27 system.conf with more than the floors is refused" root_step
make_stage
echo 'relative/home' >>"$TMP/stage/guard/homes"
check_not "R-27 a relative home is refused" root_step
make_stage
sed -i "s#$SGUARD/#$SROOT/elsewhere/#g" "$TMP/stage/managed/managed-settings.json"
check_not "R-27 a managed policy wired to another guard dir is refused" root_step
make_stage
sed -i 's/"onFailure": *"block"/"onFailure": "allow"/' "$TMP/stage/managed/managed-settings.json"
check_not "R-27 a managed policy whose hooks fail open is refused" root_step
make_stage
head -c 4194305 /dev/zero >"$TMP/stage/guard/config.example"
check_not "R-27 an oversized file is refused" root_step
check "R-27 the guard is unchanged after every refusal" sys_check
make_stage
echo "$TMP/another-home" >>"$TMP/stage/guard/homes"
check "R-27 a second root step swaps the tree in" root_step
check "R-27 ...with the new content" grep -qx "$TMP/another-home" "$SGUARD/homes"
check "R-27 ...and fresh manifests" sys_check
check_not "R-27 no temporary tree is left beside the guard dir" compgen -G "$SROOT/opt/.claude-guard.new.*"

# --- autoinstall.sh: options, floors, plan (--dry-run changes nothing) -------
AUTO="$REPO_DIR/autoinstall.sh"
auto() {
    env -u CLAUDE_GUARDED HOME="$FAKE_HOME" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$SROOT" NO_COLOR=1 \
        "$AUTO" --yes --dry-run "$@" </dev/null 2>&1
}
rc_auto() { local rc=0; auto "$@" >/dev/null || rc=$?; printf '%s' "$rc"; }
check "T-38 autoinstall.sh --help shows the usage" has_text "Usage: ./autoinstall.sh" "$("$AUTO" --help 2>&1)"
assert_eq "$(rc_of "$AUTO" --root /x)" 2 "T-38 autoinstall.sh refuses --root"
assert_eq "$(rc_of "$AUTO" uninstall)" 2 "T-38 autoinstall.sh refuses an action word"
check "T-38 autoinstall.sh refuses to run in a claude-guarded session" has_text "claude-guarded session" \
    "$(CLAUDE_GUARDED=1 "$AUTO" --yes --dry-run </dev/null 2>&1)"
if command -v bwrap >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 &&
    { command -v sudo >/dev/null 2>&1 || command -v doas >/dev/null 2>&1; } && [ "$(id -u)" -ne 0 ]; then
    out="$(auto)"
    check "T-38 autoinstall keeps the current install's choices" has_text "./install.sh install --policy balanced" "$out"
    check "T-38 ...and changes nothing on --dry-run" has_text "dry run: nothing changed" "$out"
    check "T-54 an update keeps the homes the install recorded" has_text "--home $FAKE_HOME" "$out"
    check_not "T-38 ...and the default guard dir needs no --prefix" has_text "--prefix" "$out"
    SROOT2="$TMP/sys-prefix"
    check "T-38 a staged install with --prefix" quiet env HOME="$FAKE_HOME" "$INSTALLER" install --staging --root "$SROOT2" --prefix /opt/cg-alt
    out="$(env -u CLAUDE_GUARDED HOME="$FAKE_HOME" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$SROOT2" NO_COLOR=1 \
        "$AUTO" --yes --dry-run </dev/null 2>&1)"
    check "T-38 an update keeps a --prefix install where it is" has_text "--prefix /opt/cg-alt" "$out"
    assert_eq "$(rc_auto --policy strict)" 0 "T-38 a stricter policy needs no confirmation"
    assert_eq "$(rc_auto --policy none)" 1 "T-38 a weaker policy is not applied without a confirmation"
    check "T-38 ...which names the floor" has_text "policy mode balanced -> none" "$(auto --policy none)"
    assert_eq "$(rc_auto --policy none --accept-weaker)" 0 "T-38 --accept-weaker confirms it"
    assert_eq "$(rc_auto --allow-user-hooks)" 1 "T-38 letting user hooks run is a lowered floor"
    assert_eq "$(rc_auto --git-writable)" 1 "T-38 a writable .git is a lowered floor"
    assert_eq "$(rc_auto --allow-dbus)" 1 "T-38 reaching D-Bus is a lowered floor"
    assert_eq "$(rc_auto --no-autoupdate --network-none)" 0 "T-38 freezing updates and cutting the network are not"
else
    echo "guard-install: autoinstall plan checks skipped (bwrap, setpriv or a privilege tool missing, or running as root)"
fi

t_summary
