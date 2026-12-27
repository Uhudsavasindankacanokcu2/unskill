<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="unskill" src="assets/logo-light.svg" width="460">
</picture>

Pre-install security scanner, Unicode prompt-injection detector, archive inspector, and Ed25519-signed lockfile verifier for AI agent skills, MCP configs, and IDE workspace hooks. Single Go stdlib binary.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unskill/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unskill/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unskill?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unskill/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/unskill/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unskill/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Security advisories](https://github.com/Uhudsavasindankacanokcu2/unskill/security/advisories/new) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

<p align="center">
  <img src="assets/terminal.svg" alt="Verbatim unskill test and audit output" width="880">
</p>

## Why audit before opening or installing

Opening an unfamiliar repository in Cursor, VS Code, Claude Code, Codex, or Gemini CLI — or copying a third-party `SKILL.md` into `~/.claude` / `~/.agents` — pulls untrusted instructions, workspace tasks, and MCP definitions straight into your local environment:

1. **Hidden prompt injection (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.rules`, `.junie/guidelines.md`, `.aiassistant/rules/*.md`, `README.md`):** detects Unicode Plane-14 ASCII tag smuggling (`U+E0000..U+E007F`, decoding the hidden text into evidence), zero-width and Bidi override controls, concealed HTML/Markdown comment directives, OAST/webhook exfil domains, decoded shell payloads, and credential-store harvesting instructions. Strip hidden control runes cleanly with `unskill sanitize --write`.
2. **IDE, Zed, JetBrains Junie, DevContainer & agent auto-exec hooks:** catches `.vscode/tasks.json` `"runOn": "folderOpen"` auto-execution, `.vscode/settings.json` `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`NODE_OPTIONS` or `${workspaceFolder}` binary hijacks, `.zed/tasks.json` stealth shell/network tasks, `.zed/settings.json` `context_servers` and workspace LSP binary overrides, `.devcontainer/devcontainer.json` lifecycle commands and `--privileged` / `docker.sock` escapes, repo-local Claude `settings.json` and Cursor `hooks.json` shell/network hooks, and `.gitmodules` `ext::` / SSH option injection.
3. **MCP configs & skill scripts:** inspects `.mcp.json` / `mcp.json` / `claude_desktop_config.json` for `sh -c` / `curl` shell wrappers, unpinned `npx`/`uvx`/`pipx` packages, plaintext non-loopback HTTP endpoints, and inline credential tokens, plus companion `.py`/`.sh`/`.js`/`.ts` scripts bundled inside skill trees.
4. **Pre-clone archive & GitHub repo audit:** `unskill audit github.com/owner/repo` or `unskill audit bundle.zip` inspects archives strictly in memory (32 MiB cap, never writes to disk) and catches zip-slip / symlink-escape paths.
5. **Rug-pull drift lockfile (`unskill lock` / `unskill verify`):** hashes every tracked agent instruction file, hook, task, MCP config, and skill script into `.unskill.lock` with optional Ed25519 signing (`--keygen`, `--sign`, `--pubkey`) so a silent upstream change fails CI or pre-commit immediately.

<p align="center">
  <img src="assets/console.svg" alt="unskill audit surface and localhost dashboard preview" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/unskill
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unskill/main/scripts/install.sh | sh
```

```sh
go install github.com/Uhudsavasindankacanokcu2/unskill/cmd/unskill@latest
```

## Quick usage

```sh
# Audit the current workspace (auto-loads .unskill.toml if present)
unskill audit --fail-on high .
unskill audit --github --config .unskill.toml .
unskill audit --comment-body --fail-on high . > pr-comment.md

# Start stdio JSON-RPC 2.0 MCP server for AI coding agents
unskill mcp --dir .

# Inspect a remote GitHub repository tarball in memory before cloning
unskill audit github.com/owner/some-agent-skill

# Audit your local global agent configs (~/.claude, ~/.cursor, ~/.codex, ~/.agents)
unskill home --fail-on high

# Strip invisible Unicode Plane-14 tags, zero-width & Bidi controls from a skill
unskill sanitize --write SKILL.md

# Pin all agent rules, hooks, and MCP configs with optional Ed25519 signing
unskill lock --keygen ~/.config/unskill/signer
unskill lock --sign ~/.config/unskill/signer.key --out .unskill.lock .
unskill verify --lockfile .unskill.lock --pubkey ~/.config/unskill/signer.pub .

# Launch local zero-CDN audit dashboard
unskill ui --listen 127.0.0.1:7979 .

# Offline self-verification suite
unskill test
```

## GitHub Action & pre-commit

```yaml
- uses: Uhudsavasindankacanokcu2/unskill@v1.0.0
  with:
    path: .
    fail-on: high
    sarif-out: unskill.sarif
```

```yaml
repos:
  - repo: https://github.com/Uhudsavasindankacanokcu2/unskill
    rev: v1.0.0
    hooks:
      - id: unskill-audit
```

## Scope & non-goals

`unskill` is a fast deterministic static pre-install gate and provenance lockfile verifier. It does not invoke an LLM classifier or sandbox a running process. Pair it with [unleak](https://github.com/Uhudsavasindankacanokcu2/unleak) for runtime secret/MCP traffic firewalling and OS sandboxing when executing untrusted repositories.

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
