# toolbox-fedora45: a fake home with the reference image's layout

Used by `tests/toolbox-fixture.test.sh` (roadmap L5, step 42). The suite
copies `home/` to a temporary directory, replaces `@HOME@` in the pnpm shim
with that path, runs `install.sh user` there with the image's `PATH` and
checks `auto.conf`, the mounts `claude-guarded --dry-run` builds and the
diagnostics of `--check`. No sandbox is started.

| Path in `home/` | What it stands for |
|---|---|
| `.local/share/claude/versions/9.9.9` (linked as `.local/bin/claude`) | Claude Code, native installer |
| `.local/share/uv/tools/ruff/bin/ruff` (linked as `.local/bin/ruff`) | a uv tool linked from `~/.local/bin` |
| `.local/share/uv/python/` | uv's interpreters (programs: read-only) |
| `.local/bin/marksman` | a binary dropped in `~/.local/bin` |
| `.local/share/pnpm/bin/qmd` | a pnpm shell shim (`# cmd-shim-target=`) |
| `.local/share/pnpm/global/v11/…/qmd` | the pnpm global package the shim runs |
| `.local/share/pnpm/store/v11/` | the pnpm store (a download directory) |
| `.cargo/{bin,registry}/`, `.cargo/env` | Cargo's home and its start-up file |
| `.golang/bin/shfmt`, `.golang/pkg/mod/` | `GOPATH=~/.golang` (`go env -w`) |
| `.bun/{bin,install/cache}/` | Bun's home |
| `.local/lib/python3.13/site-packages/` | pip `--user` packages |
| `.config/composer/vendor/bin/phpstan` | composer's global tools |
| `.cache/qmd/index.sqlite` | the qmd MCP server's index |
| `.local/goroot/{bin/go,VERSION}` | a Go 1.27.5 (a stub that answers `go env GOPATH`) |

The fixture holds plain files only (empty directories keep a `.keep`).
The suite makes the rest in its copy: the program files executable, the
two links of `.local/bin` (`claude`, `ruff`), and what the guard would
refuse to see in a fixture: composer's `auth.json`, Go's `go.env` and
`~/.claude.json`.
