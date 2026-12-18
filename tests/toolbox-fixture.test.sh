#!/bin/bash
# The reference image (roadmap L5, step 42): a copy of
# tests/fixtures/toolbox-fedora45/home, a staged install, `install.sh user`
# with the image's PATH, then what auto.conf detects, the mounts
# `claude-guarded --dry-run` builds (setting.tool_homes, config.ro) and the
# diagnostics of `--check` (downloads, toolchains, the qmd MCP server).
#
# No sandbox is started.
#
# Usage: bash tests/toolbox-fixture.test.sh
# shellcheck disable=SC2317  # helpers run via check

set -u

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
T_SUITE="toolbox-fixture"
# shellcheck source=tests/lib/assert.sh
source "$SCRIPT_DIR/lib/assert.sh"

INSTALLER="$REPO_DIR/install.sh"
FIXTURE="$SCRIPT_DIR/fixtures/toolbox-fedora45"
TMP="$(realpath "$(t_tmpdir)")"
trap 'chmod -R u+w "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT
export NO_COLOR=1
# What the image's shell would export is decided below, not inherited.
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME CLAUDE_CONFIG_DIR GOPATH GOMODCACHE GOTOOLCHAIN \
    PNPM_HOME CARGO_HOME RUSTUP_HOME BUN_INSTALL PYENV_ROOT NVM_DIR VOLTA_HOME MISE_DATA_DIR \
    ASDF_DATA_DIR SDKMAN_DIR WORKON_HOME UV_TOOL_DIR

for tool in node timeout sha256sum; do
    if ! PATH=/usr/bin:/bin command -v "$tool" >/dev/null 2>&1; then
        echo "toolbox-fixture: skipped ($tool not in /usr/bin:/bin)"
        exit 0
    fi
done
mkdir -p "$TMP/stubs"
if ! command -v bwrap >/dev/null 2>&1; then
    # install.sh user and the launcher refuse to work without bubblewrap.
    printf '#!/bin/sh\nexit 1\n' >"$TMP/stubs/bwrap"
    chmod +x "$TMP/stubs/bwrap"
fi

H="$TMP/home"
TREE="$TMP/tree"
PROJ="$TMP/proj"
CONF="$H/.config/claude-guard"

# --- the home ------------------------------------------------------------------
cp -a "$FIXTURE/home" "$H"
for f in .local/share/claude/versions/9.9.9 .local/share/uv/tools/ruff/bin/ruff .local/bin/marksman \
    .local/share/pnpm/bin/qmd .local/share/pnpm/global/v11/0f1e/node_modules/qmd/bin/qmd \
    .golang/bin/shfmt .config/composer/vendor/bin/phpstan .local/goroot/bin/go; do
    chmod 755 "$H/$f"
done
ln -s ../share/claude/versions/9.9.9 "$H/.local/bin/claude"
ln -s ../share/uv/tools/ruff/bin/ruff "$H/.local/bin/ruff"
sed -i "s|@HOME@|$H|" "$H/.local/share/pnpm/bin/qmd"
echo '{"github-oauth":{"github.com":"fixture-token"}}' >"$H/.config/composer/auth.json"
printf '%s\n' '{"mcpServers":{"qmd":{"command":"qmd","args":["mcp"]}}}' >"$H/.claude.json"
mkdir -p "$H/.claude" "$PROJ/.git"
echo '[core]' >"$PROJ/.git/config"

# What install.sh asks pnpm and python (outside the home, hidden in the
# sandbox: only the detection uses them).
printf '%s\n' '#!/bin/sh' \
    '[ "$1 $2" = "root -g" ] && echo "$HOME/.local/share/pnpm/global/v11" && exit 0' \
    'exit 1' >"$TMP/stubs/pnpm"
printf '%s\n' '#!/bin/sh' \
    'if [ "$*" = "-I -m site --user-site" ]; then echo "$HOME/.local/lib/python3.13/site-packages"; exit 0; fi' \
    'exec /usr/bin/python3 "$@"' >"$TMP/stubs/python3"
chmod +x "$TMP/stubs/pnpm" "$TMP/stubs/python3"

# The image's PATH (GOPATH and PNPM_HOME are not exported: the tools are
# asked).
IMAGE_PATH="$H/.local/bin:$H/.bun/bin:$H/.local/share/pnpm/bin:$H/.golang/bin:$H/.cargo/bin"
IMAGE_PATH="$IMAGE_PATH:$H/.config/composer/vendor/bin:$H/.local/goroot/bin:$TMP/stubs:/usr/local/bin:/usr/bin:/bin"

stage() { HOME="$H" "$INSTALLER" install --staging --root "$TREE" --home "$H" "$@" >/dev/null 2>&1; }
user_setup() {
    (cd "$TMP" && env HOME="$H" PATH="$IMAGE_PATH" CLAUDE_GUARD_TEST_NO_SANDBOX=1 \
        "$INSTALLER" user --staging --root "$TREE")
}
run_l() {
    (cd "$PROJ" && env HOME="$H" PATH="$IMAGE_PATH" CLAUDE_GUARD_TEST=1 CLAUDE_GUARD_TEST_ROOT="$TREE" \
        CLAUDE_GUARD_TEST_NO_SANDBOX=1 "$H/.local/bin/claude-guarded" "$@")
}
out_l() { run_l "$@" 2>&1; }
set_config() { printf '%s\n' "$@" >"$CONF/config"; }
has_args() { has_text "$1" "$dry"; }
MASK="$H/.cache/claude-guard/empty"

check "L5 fixture: staged install" stage
user_setup >/dev/null 2>&1
check "L5 fixture: install.sh user" test -L "$H/.local/bin/claude-guarded"

# --- auto.conf -----------------------------------------------------------------
auto="$(cat "$CONF/auto.conf")"
check "L5 auto.conf: Go is asked for GOPATH (~/.golang, no GOPATH exported)" has_line "mount.tool=~/.golang" "$auto"
check "L5 auto.conf: ...and says how the session gets that GOPATH" has_text "# GOPATH=$H/.golang to the env file" "$auto"
check "L5 auto.conf: Cargo's home" has_line "mount.tool=~/.cargo" "$auto"
check "L5 auto.conf: Bun's home" has_line "mount.tool=~/.bun" "$auto"
check "L5 auto.conf: the pnpm store" has_line "mount.tool=~/.local/share/pnpm/store" "$auto"
check "L5 auto.conf: uv's interpreters and tools" has_line "mount.tool=~/.local/share/uv" "$auto"
check "L5 auto.conf: pnpm's global packages (pnpm root -g)" has_line "mount.ro=~/.local/share/pnpm/global" "$auto"
check "L5 auto.conf: pnpm's bin" has_line "mount.ro=~/.local/share/pnpm/bin" "$auto"
check "L5 auto.conf: pip --user site-packages" has_line "mount.ro=~/.local/lib/python3.13/site-packages" "$auto"
check "L5 auto.conf: composer's global tools (config.ro)" has_line "config.ro=composer" "$auto"
check "L5 auto.conf: ...whose bin stays on the sandbox PATH" has_text ":~/.config/composer/vendor/bin:" "$auto"
check "L5 auto.conf: a uv tool linked from ~/.local/bin needs no mount of its own" \
    lacks_text "mount.ro=~/.local/share/uv" "$auto"
check "L5 auto.conf: a toolchain home's bin is not mounted again" lacks_text "mount.ro=~/.golang/bin" "$auto"
check "L5 auto.conf: the toolchain homes' comment names the cache mode" has_text "follows setting.cache" "$auto"
check "L5 auto.conf: the stub dir under /tmp is reported hidden" has_text "$TMP/stubs (hidden in the sandbox)" "$auto"
assert_eq "$(rc_of run_l --check)" 0 "L5 auto.conf: the whole launcher config loads"

# --- the mounts (setting.cache=persist, balanced) --------------------------------
dry="$(run_l --dry-run 2>/dev/null)"
check "L5 mounts: GOPATH is read-only" has_args "--ro-bind $H/.golang $H/.golang "
check "L5 mounts: ...its module cache is writable" has_args "--bind $H/.golang/pkg/mod $H/.golang/pkg/mod "
check "L5 mounts: Cargo's registry is writable" has_args "--bind $H/.cargo/registry $H/.cargo/registry "
check "L5 mounts: ...and its git checkouts" has_args "--bind $H/.cargo/git $H/.cargo/git "
check "L5 mounts: Cargo's home is not" has_args "--ro-bind $H/.cargo $H/.cargo "
check "L5 mounts: Bun's package cache is writable" has_args "--bind $H/.bun/install/cache $H/.bun/install/cache "
check "L5 mounts: the pnpm store is writable" \
    has_args "--bind $H/.local/share/pnpm/store $H/.local/share/pnpm/store "
check "L5 mounts: uv's interpreters and tools are read-only" has_args "--ro-bind $H/.local/share/uv $H/.local/share/uv "
check "L5 mounts: ...with nothing writable inside" lacks_text "--bind $H/.local/share/uv" "$dry"
check "L5 mounts: pnpm's global packages are read-only" \
    has_args "--ro-bind $H/.local/share/pnpm/global $H/.local/share/pnpm/global "
check "L5 mounts: pip --user packages are read-only" \
    has_args "--ro-bind $H/.local/lib/python3.13/site-packages $H/.local/lib/python3.13/site-packages "
check "L5 mounts: composer's directory of ~/.config is read-only" \
    has_args "--ro-bind $H/.config/composer $H/.config/composer "
check "L5 mounts: ...its auth.json masked" has_args "--ro-bind $MASK $H/.config/composer/auth.json"
check "L5 mounts: the launcher's own config stays hidden" lacks_text " $CONF" "$dry"

dry="$(run_l --dry-run --policy strict 2>/dev/null)"
check "L5 strict: the registry starts empty (session cache)" has_args "_registry $H/.cargo/registry "
check "L5 strict: ...not the toolbox's" lacks_text "--bind $H/.cargo/registry $H/.cargo/registry " "$dry"
check "L5 strict: the module cache too" has_args "_pkg_mod $H/.golang/pkg/mod "
check "L5 strict: the home stays read-only" has_args "--ro-bind $H/.golang $H/.golang "

# --- diagnostics -------------------------------------------------------------------
printf 'module example.com/x\n\ngo 1.99\n' >"$PROJ/go.mod"
: >"$PROJ/main.go"
printf '[package]\nname = "x"\n' >"$PROJ/Cargo.toml"
echo '{}' >"$PROJ/package.json"
: >"$PROJ/pnpm-lock.yaml"
echo '{}' >"$PROJ/composer.json"
echo '# x' >"$PROJ/README.md"
out="$(out_l --check)"
check "L5 doctor: Go modules download into the kept cache" has_text "Go: modules download into \$HOME/.golang/pkg/mod (kept)" "$out"
check "L5 doctor: a newer Go in go.mod is downloaded (GOTOOLCHAIN auto)" \
    has_text "go.mod asks for go1.99 (the sandbox has go1.27.5): go downloads it" "$out"
check "L5 doctor: Cargo's crates" has_text "Rust: crates download into \$HOME/.cargo/registry (kept)" "$out"
check "L5 doctor: pnpm's packages" has_text "pnpm: packages download into \$HOME/.local/share/pnpm/store (kept)" "$out"
check "L5 doctor: PHP tools are listed" has_text "PHP: php" "$out"
check "L5 doctor: marksman is found" has_text "marksman: ok" "$out"
check "L5 doctor: Go's linters are listed" has_text "golangci-lint" "$out"
check "L5 doctor: the qmd MCP server's command (a pnpm shim) and its package" has_text "MCP qmd (~/.claude.json): qmd ok" "$out"
check "L5 doctor: ...and its index" has_text "MCP qmd: its index (\$HOME/.cache/qmd) ok" "$out"
check "L5 doctor: nothing to look at in the image" lacks_text "WARNING" "$out"

printf 'GOTOOLCHAIN=local\n' >"$H/.local/goroot/go.env"
out="$(out_l --check)"
check "L5 doctor: GOTOOLCHAIN=local (Fedora's go.env) refuses a newer Go" \
    has_text "GOTOOLCHAIN=local: go refuses to build; install go1.99 outside the session" "$out"
rm -f "$H/.local/goroot/go.env"

set_config "setting.tool_homes=ro"
out="$(out_l --check)"
check "L5 doctor: tool_homes=ro stops module downloads" \
    has_text "Go: modules missing from \$HOME/.golang/pkg/mod cannot be downloaded" "$out"
check "L5 doctor: ...and a toolchain download" has_text "into the read-only module cache and fail" "$out"
check "L5 doctor: ...and crates" has_text "Rust: crates missing from \$HOME/.cargo/registry cannot be downloaded" "$out"

set_config ""
out="$(out_l --check --policy strict)"
check "L5 doctor: strict downloads again every session" \
    has_text "Go: modules missing from \$HOME/.golang/pkg/mod are downloaded again in every session" "$out"
check "L5 doctor: strict starts qmd's index empty" has_text "MCP qmd: its index (\$HOME/.cache/qmd) is not in the session's cache" "$out"

# A pnpm shim whose package is hidden: the target is reported, not the shim.
set_config "setting.autodetect=false" "setting.path=~/.local/bin:~/.local/share/pnpm/bin:/usr/bin:/bin" \
    "mount.ro=~/.local/share/pnpm/bin"
out="$(out_l --check)"
check "L5 doctor: a shim whose package is hidden is reported" \
    has_text "MCP qmd (~/.claude.json): its command $H/.local/share/pnpm/global/v11/0f1e/node_modules/qmd/bin/qmd is hidden" "$out"
check "L5 doctor: ...with the mount that shows it" has_text "mount.ro=~/.local/share/pnpm" "$out"
set_config ""

t_summary
