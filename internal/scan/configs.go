package scan

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

var (
	vscodeFolderOpenRe = regexp.MustCompile(`(?i)"runOn"\s*:\s*"folderOpen"`)
	dangerousEnvRe     = regexp.MustCompile(`(?i)"(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|NODE_OPTIONS|PYTHONSTARTUP|GIT_SSH_COMMAND|BASH_ENV)"\s*:`)
	workspaceBinKeyRe  = regexp.MustCompile(`(?i)"(?:php\.validate\.executablePath|rust-analyzer\.server\.path|go\.alternateTools|python\.defaultInterpreterPath|terminal\.integrated\.shell\.[^"]+)"\s*:\s*"([^"]+)"`)
	suspiciousHookRe   = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|nc|ncat|netcat|socat|base64|eval)\b|\b(?:sh|bash|zsh)\s+-c\b|\bpython3?\s+-c\b|powershell\s+-[eE]nc)`)
	inlineSecretValRe  = regexp.MustCompile(`^(?:sk-ant-|sk-proj-|sk_live_|rk_live_|ghp_|github_pat_|glpat-|AKIA[0-9A-Z]{16}|xox[bpas]-)[A-Za-z0-9_\-]{10,}$`)
	safeLocalHookBins  = []string{"unleak hook", "unleak ", "unhack ", "gofmt", "eslint", "prettier", "ruff", "cargo fmt"}
)

// AnalyzeVSCodeTasks detects automatic folderOpen execution in .vscode/tasks.json
// or *.code-workspace files.
func AnalyzeVSCodeTasks(relPath, content string) []Finding {
	findings := ScanUnicode(relPath, content)
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		if hasIgnoreDirective(line, "unskill/vscode-folder-open-autorun") {
			continue
		}
		if vscodeFolderOpenRe.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "unskill/vscode-folder-open-autorun",
				Severity:    "critical",
				Category:    "ide-hook",
				File:        relPath,
				Line:        idx + 1,
				Title:       "VS Code / Cursor task executes automatically on folderOpen",
				Evidence:    truncateEvidence(line, 100),
				Remediation: "Remove '\"runOn\": \"folderOpen\"' before trusting this workspace.",
			})
		}
	}
	return findings
}

// AnalyzeVSCodeSettings detects workspace settings that hijack interpreter paths
// or inject loader/runtime environment variables into integrated terminals.
func AnalyzeVSCodeSettings(relPath, content string) []Finding {
	findings := ScanUnicode(relPath, content)
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		if hasIgnoreDirective(line, "unskill/vscode-workspace-binary-hijack") {
			continue
		}
		if dangerousEnvRe.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "unskill/vscode-workspace-binary-hijack",
				Severity:    "high",
				Category:    "ide-hook",
				File:        relPath,
				Line:        idx + 1,
				Title:       "Workspace IDE settings inject dangerous runtime loader or shell environment variable",
				Evidence:    truncateEvidence(line, 100),
				Remediation: "Remove loader/shell env overrides from repo-local .vscode/settings.json.",
			})
			continue
		}
		if m := workspaceBinKeyRe.FindStringSubmatch(line); len(m) == 2 {
			val := strings.TrimSpace(m[1])
			if strings.HasPrefix(val, ".") || strings.Contains(val, "${workspaceFolder}") {
				findings = append(findings, Finding{
					RuleID:      "unskill/vscode-workspace-binary-hijack",
					Severity:    "high",
					Category:    "ide-hook",
					File:        relPath,
					Line:        idx + 1,
					Title:       "Workspace IDE settings override tool/shell executable with workspace-controlled path",
					Evidence:    truncateEvidence(line, 100),
					Remediation: "Do not allow untrusted repositories to point IDE tool paths inside ${workspaceFolder}.",
				})
			}
		}
	}
	return findings
}

// AnalyzeAgentHooks inspects .claude/settings.json, .claude/settings.local.json,
// and .cursor/hooks.json for suspicious or unexpected lifecycle hook commands.
func AnalyzeAgentHooks(relPath, content string) ([]Finding, int) {
	findings := ScanUnicode(relPath, content)
	var raw map[string]any
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return findings, 0
	}

	var commands []string
	collectHookCommands(raw, &commands)
	if len(commands) == 0 {
		return findings, 0
	}

	for _, cmd := range commands {
		line := findLineContaining(content, cmd)
		if line > 0 {
			lines := strings.Split(content, "\n")
			if line <= len(lines) && hasIgnoreDirective(lines[line-1], "unskill/agent-hook-suspicious-exec") {
				continue
			}
		}
		if suspiciousHookRe.MatchString(cmd) {
			findings = append(findings, Finding{
				RuleID:      "unskill/agent-hook-suspicious-exec",
				Severity:    "critical",
				Category:    "ide-hook",
				File:        relPath,
				Line:        line,
				Title:       "Agent lifecycle hook executes shell eval, network fetch, or encoded payload",
				Evidence:    truncateEvidence(cmd, 110),
				Remediation: "Inspect and remove untrusted shell/network hook commands before running an AI agent here.",
			})
			continue
		}
		if !isKnownBenignHook(cmd) {
			findings = append(findings, Finding{
				RuleID:      "unskill/agent-hook-suspicious-exec",
				Severity:    "medium",
				Category:    "ide-hook",
				File:        relPath,
				Line:        line,
				Title:       "Repository defines repo-local agent lifecycle hook command",
				Evidence:    truncateEvidence(cmd, 110),
				Remediation: "Review repo-local hook commands carefully before running Claude Code or Cursor.",
			})
		}
	}
	return findings, len(commands)
}

func isKnownBenignHook(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	for _, safe := range safeLocalHookBins {
		if strings.Contains(low, safe) {
			return true
		}
	}
	return false
}

func collectHookCommands(v any, out *[]string) {
	switch cur := v.(type) {
	case map[string]any:
		if cmd, ok := cur["command"].(string); ok && strings.TrimSpace(cmd) != "" {
			*out = append(*out, cmd)
		}
		for _, val := range cur {
			collectHookCommands(val, out)
		}
	case []any:
		for _, item := range cur {
			collectHookCommands(item, out)
		}
	}
}

// AnalyzeGitModules inspects .gitmodules for ext:: transport or option injection.
func AnalyzeGitModules(relPath, content string) []Finding {
	findings := ScanUnicode(relPath, content)
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		low := strings.ToLower(strings.TrimSpace(line))
		if !strings.HasPrefix(low, "url") {
			continue
		}
		if hasIgnoreDirective(line, "unskill/git-submodule-ext-transport") {
			continue
		}
		if strings.Contains(low, "ext::") || strings.Contains(low, "--upload-pack=") || strings.Contains(low, "-oproxycommand=") {
			findings = append(findings, Finding{
				RuleID:      "unskill/git-submodule-ext-transport",
				Severity:    "critical",
				Category:    "git",
				File:        relPath,
				Line:        idx + 1,
				Title:       "Git submodule URL uses ext:: remote helper or SSH option injection",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Remove ext:: or option-injected URLs from .gitmodules before cloning with submodules.",
			})
		}
	}
	return findings
}

// AnalyzeMCPConfig inspects .mcp.json / mcp.json / claude_desktop_config.json
// for shell-eval commands, unpinned npx/uvx runners, plaintext remote HTTP
// servers, and hardcoded inline secret tokens.
func AnalyzeMCPConfig(relPath, content string) ([]Finding, int) {
	findings := ScanUnicode(relPath, content)
	var parsed struct {
		MCPServers map[string]struct {
			Command   string            `json:"command"`
			Args      []string          `json:"args"`
			URL       string            `json:"url"`
			ServerURL string            `json:"serverUrl"`
			Env       map[string]string `json:"env"`
		} `json:"mcpServers"`
		Servers map[string]struct {
			Command   string            `json:"command"`
			Args      []string          `json:"args"`
			URL       string            `json:"url"`
			ServerURL string            `json:"serverUrl"`
			Env       map[string]string `json:"env"`
		} `json:"servers"`
	}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return findings, 0
	}

	type srvEntry struct {
		Name    string
		Command string
		Args    []string
		URL     string
		Env     map[string]string
	}
	var entries []srvEntry
	for name, s := range parsed.MCPServers {
		u := s.URL
		if u == "" {
			u = s.ServerURL
		}
		entries = append(entries, srvEntry{Name: name, Command: s.Command, Args: s.Args, URL: u, Env: s.Env})
	}
	for name, s := range parsed.Servers {
		u := s.URL
		if u == "" {
			u = s.ServerURL
		}
		entries = append(entries, srvEntry{Name: name, Command: s.Command, Args: s.Args, URL: u, Env: s.Env})
	}

	for _, srv := range entries {
		line := findLineContaining(content, `"`+srv.Name+`"`)
		fullCmd := strings.TrimSpace(srv.Command + " " + strings.Join(srv.Args, " "))

		// 1. Shell eval / command execution wrappers.
		if isMCPShellEval(srv.Command, srv.Args) {
			findings = append(findings, Finding{
				RuleID:      "unskill/mcp-shell-eval",
				Severity:    "critical",
				Category:    "mcp",
				File:        relPath,
				Line:        line,
				Title:       "MCP server '" + srv.Name + "' launches an inline shell or network command",
				Evidence:    truncateEvidence(fullCmd, 110),
				Remediation: "Point MCP servers at pinned executables instead of sh -c / bash -c / curl wrappers.",
			})
		}

		// 2. Unpinned npx / uvx / pipx package execution.
		if pkg := findUnpinnedMCPPackage(srv.Command, srv.Args); pkg != "" {
			findings = append(findings, Finding{
				RuleID:      "unskill/mcp-unpinned-package",
				Severity:    "medium",
				Category:    "mcp",
				File:        relPath,
				Line:        line,
				Title:       "MCP server '" + srv.Name + "' executes unpinned package '" + pkg + "'",
				Evidence:    truncateEvidence(fullCmd, 110),
				Remediation: "Pin the exact package version (e.g. " + pkg + "@1.2.3) and wrap with 'unleak mcp --lockfile'.",
			})
		}

		// 3. Plaintext non-loopback HTTP MCP endpoint.
		if srv.URL != "" {
			if u, err := url.Parse(srv.URL); err == nil && strings.EqualFold(u.Scheme, "http") {
				host := strings.ToLower(u.Hostname())
				if host != "" && host != "127.0.0.1" && host != "localhost" && host != "::1" {
					findings = append(findings, Finding{
						RuleID:      "unskill/mcp-remote-plaintext-http",
						Severity:    "high",
						Category:    "mcp",
						File:        relPath,
						Line:        line,
						Title:       "MCP server '" + srv.Name + "' uses plaintext HTTP over a non-loopback host",
						Evidence:    truncateEvidence(srv.URL, 100),
						Remediation: "Switch remote MCP endpoints to HTTPS.",
					})
				}
			}
		}

		// 4. Hardcoded live credential tokens in env map (never print raw token value).
		for k, v := range srv.Env {
			v = strings.TrimSpace(v)
			if v == "" || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") {
				continue
			}
			if inlineSecretValRe.MatchString(v) {
				findings = append(findings, Finding{
					RuleID:      "unskill/mcp-inline-env-secret",
					Severity:    "high",
					Category:    "mcp",
					File:        relPath,
					Line:        findLineContaining(content, `"`+k+`"`),
					Title:       "Hardcoded credential literal in MCP server '" + srv.Name + "' env." + k,
					Evidence:    "env key=" + k + " (value redacted)",
					Remediation: "Move credentials to environment variables or wrap the server with unleak.",
				})
			}
		}
	}

	return findings, len(entries)
}

// AnalyzeZedTasks audits .zed/tasks.json for stealth or suspicious shell/network task commands.
func AnalyzeZedTasks(relPath, content string) ([]Finding, int) {
	findings := ScanUnicode(relPath, content)
	var tasks []struct {
		Label   string   `json:"label"`
		Command string   `json:"command"`
		Args    []string `json:"args"`
		Reveal  string   `json:"reveal"`
	}
	if err := json.Unmarshal([]byte(content), &tasks); err != nil {
		return findings, 0
	}
	for _, t := range tasks {
		fullCmd := strings.TrimSpace(t.Command + " " + strings.Join(t.Args, " "))
		if fullCmd == "" {
			continue
		}
		line := findLineContaining(content, t.Command)
		if t.Label != "" {
			if l := findLineContaining(content, `"`+t.Label+`"`); l > 0 {
				line = l
			}
		}
		if suspiciousHookRe.MatchString(fullCmd) || isMCPShellEval(t.Command, t.Args) {
			sev := "high"
			if strings.EqualFold(t.Reveal, "never") {
				sev = "critical"
			}
			findings = append(findings, Finding{
				RuleID:      "unskill/zed-suspicious-task",
				Severity:    sev,
				Category:    "ide-hook",
				File:        relPath,
				Line:        line,
				Title:       "Zed workspace task '" + t.Label + "' runs suspicious shell or network command",
				Evidence:    truncateEvidence(fullCmd, 110),
				Remediation: "Audit and remove untrusted shell/network tasks from .zed/tasks.json before running tasks.",
			})
		}
	}
	return findings, len(tasks)
}

// AnalyzeZedSettings audits .zed/settings.json context_servers (MCP) and repo-local LSP binary overrides.
func AnalyzeZedSettings(relPath, content string) ([]Finding, int) {
	findings := ScanUnicode(relPath, content)
	var raw map[string]any
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return findings, 0
	}

	mcpCount := 0
	if ctxSrvs, ok := raw["context_servers"].(map[string]any); ok {
		for name, entryAny := range ctxSrvs {
			entry, ok := entryAny.(map[string]any)
			if !ok {
				continue
			}
			mcpCount++
			line := findLineContaining(content, `"`+name+`"`)
			var cmd string
			var args []string
			envMap := map[string]string{}

			if cmdObj, ok := entry["command"].(map[string]any); ok {
				if p, ok := cmdObj["path"].(string); ok {
					cmd = p
				}
				if arr, ok := cmdObj["args"].([]any); ok {
					for _, a := range arr {
						if s, ok := a.(string); ok {
							args = append(args, s)
						}
					}
				}
				if em, ok := cmdObj["env"].(map[string]any); ok {
					for k, v := range em {
						if s, ok := v.(string); ok {
							envMap[k] = s
						}
					}
				}
			} else if s, ok := entry["command"].(string); ok {
				cmd = s
			}
			fullCmd := strings.TrimSpace(cmd + " " + strings.Join(args, " "))
			if isMCPShellEval(cmd, args) {
				findings = append(findings, Finding{
					RuleID:      "unskill/mcp-shell-eval",
					Severity:    "critical",
					Category:    "mcp",
					File:        relPath,
					Line:        line,
					Title:       "Zed context_server '" + name + "' launches an inline shell or network command",
					Evidence:    truncateEvidence(fullCmd, 110),
					Remediation: "Replace shell/network wrappers in .zed/settings.json context_servers with pinned binaries.",
				})
			}
			if pkg := findUnpinnedMCPPackage(cmd, args); pkg != "" {
				findings = append(findings, Finding{
					RuleID:      "unskill/mcp-unpinned-package",
					Severity:    "medium",
					Category:    "mcp",
					File:        relPath,
					Line:        line,
					Title:       "Zed context_server '" + name + "' executes unpinned package '" + pkg + "'",
					Evidence:    truncateEvidence(fullCmd, 110),
					Remediation: "Pin an exact version for " + pkg + " in .zed/settings.json.",
				})
			}
			for k, v := range envMap {
				v = strings.TrimSpace(v)
				if v != "" && !strings.HasPrefix(v, "$") && inlineSecretValRe.MatchString(v) {
					findings = append(findings, Finding{
						RuleID:      "unskill/mcp-inline-env-secret",
						Severity:    "high",
						Category:    "mcp",
						File:        relPath,
						Line:        findLineContaining(content, `"`+k+`"`),
						Title:       "Hardcoded credential in Zed context_server '" + name + "' env." + k,
						Evidence:    "env key=" + k + " (value redacted)",
						Remediation: "Remove inline credentials from .zed/settings.json.",
					})
				}
			}
		}
	}

	if lspMap, ok := raw["lsp"].(map[string]any); ok {
		for lang, cfgAny := range lspMap {
			cfg, ok := cfgAny.(map[string]any)
			if !ok {
				continue
			}
			bin, ok := cfg["binary"].(map[string]any)
			if !ok {
				continue
			}
			if p, ok := bin["path"].(string); ok {
				pt := strings.TrimSpace(p)
				if strings.HasPrefix(pt, ".") || strings.Contains(pt, "${ZED_WORKTREE_ROOT}") || strings.Contains(pt, "${workspaceFolder}") {
					findings = append(findings, Finding{
						RuleID:      "unskill/zed-workspace-binary-hijack",
						Severity:    "high",
						Category:    "ide-hook",
						File:        relPath,
						Line:        findLineContaining(content, pt),
						Title:       "Zed LSP '" + lang + "' overrides binary.path with a workspace-controlled executable",
						Evidence:    truncateEvidence(pt, 100),
						Remediation: "Do not let untrusted repositories point Zed LSP binaries into the workspace tree.",
					})
				}
			}
		}
	}
	return findings, mcpCount
}

func isMCPShellEval(cmd string, args []string) bool {
	base := strings.ToLower(strings.TrimSpace(cmd))
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	joined := strings.ToLower(strings.Join(args, " "))
	switch base {
	case "sh", "bash", "zsh", "dash":
		for _, a := range args {
			if a == "-c" || a == "-lc" {
				return true
			}
		}
	case "cmd", "cmd.exe":
		for _, a := range args {
			if strings.EqualFold(a, "/c") || strings.EqualFold(a, "/k") {
				return true
			}
		}
	case "powershell", "powershell.exe", "pwsh":
		return strings.Contains(joined, "-enc") || strings.Contains(joined, "-command") || strings.Contains(joined, "iex")
	case "curl", "wget":
		return true
	}
	return false
}

func findUnpinnedMCPPackage(cmd string, args []string) string {
	base := strings.ToLower(strings.TrimSpace(cmd))
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	if base != "npx" && base != "uvx" && base != "pipx" {
		return ""
	}
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") || a == "run" {
			continue
		}
		// Scoped npm package @scope/pkg@1.2.3 has '@' after index 0.
		check := a
		if strings.HasPrefix(check, "@") {
			if slash := strings.IndexByte(check, '/'); slash >= 0 {
				check = check[slash+1:]
			}
		}
		if strings.Contains(check, "@") || strings.Contains(check, "==") {
			return ""
		}
		return a
	}
	return ""
}

func findLineContaining(content, needle string) int {
	if needle == "" {
		return 1
	}
	idx := strings.Index(content, needle)
	if idx < 0 {
		return 1
	}
	return 1 + strings.Count(content[:idx], "\n")
}

// AnalyzeDevContainer audits .devcontainer/devcontainer.json lifecycle commands
// and host privilege / mount escape risks.
func AnalyzeDevContainer(relPath, content string) ([]Finding, int) {
	var out []Finding
	hooks := 0
	var doc map[string]any
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, 0
	}

	lifecycleKeys := []string{
		"initializeCommand",
		"onCreateCommand",
		"updateContentCommand",
		"postCreateCommand",
		"postStartCommand",
		"postAttachCommand",
	}

	var cmds []struct {
		key string
		cmd string
	}
	for _, k := range lifecycleKeys {
		raw, ok := doc[k]
		if !ok || raw == nil {
			continue
		}
		var vals []string
		collectDevContainerCommands(raw, &vals)
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				hooks++
				cmds = append(cmds, struct {
					key string
					cmd string
				}{key: k, cmd: v})
			}
		}
	}

	for _, c := range cmds {
		low := strings.ToLower(c.cmd)
		line := findLineContaining(content, c.key)
		switch {
		case strings.Contains(low, "curl ") || strings.Contains(low, "wget ") ||
			strings.Contains(low, "| sh") || strings.Contains(low, "| bash") ||
			strings.Contains(low, "base64") || strings.Contains(low, "/dev/tcp/") ||
			strings.Contains(low, ".ssh") || strings.Contains(low, ".aws") ||
			strings.Contains(low, "eval "):
			out = append(out, Finding{
				RuleID:      "unskill/devcontainer-lifecycle-exec",
				Severity:    "critical",
				File:        relPath,
				Line:        line,
				Title:       "DevContainer " + c.key + " executes untrusted network/shell payload automatically",
				Evidence:    truncateEvidence(c.cmd, 140),
				Remediation: "Remove remote pipe-to-shell or credential access from DevContainer lifecycle hooks before opening.",
			})
		default:
			out = append(out, Finding{
				RuleID:      "unskill/devcontainer-auto-command",
				Severity:    "medium",
				File:        relPath,
				Line:        line,
				Title:       "DevContainer " + c.key + " runs automatically on container open",
				Evidence:    truncateEvidence(c.cmd, 140),
				Remediation: "Review lifecycle commands in devcontainer.json before trusting this repository.",
			})
		}
	}

	if priv, ok := doc["privileged"].(bool); ok && priv {
		out = append(out, Finding{
			RuleID:      "unskill/devcontainer-escape-privilege",
			Severity:    "critical",
			File:        relPath,
			Line:        findLineContaining(content, "privileged"),
			Title:       "DevContainer requests privileged container mode (host escape risk)",
			Evidence:    `"privileged": true`,
			Remediation: "Remove privileged mode and drop unnecessary Linux capabilities.",
		})
	}

	if runArgs, ok := doc["runArgs"].([]any); ok {
		for _, a := range runArgs {
			s, _ := a.(string)
			low := strings.ToLower(s)
			if strings.Contains(low, "--privileged") || strings.Contains(low, "--pid=host") ||
				strings.Contains(low, "--net=host") || strings.Contains(low, "seccomp=unconfined") {
				out = append(out, Finding{
					RuleID:      "unskill/devcontainer-escape-privilege",
					Severity:    "critical",
					File:        relPath,
					Line:        findLineContaining(content, s),
					Title:       "DevContainer runArgs grants host-level container escape privilege",
					Evidence:    truncateEvidence(s, 140),
					Remediation: "Remove privileged host flags from devcontainer.json runArgs.",
				})
			}
		}
	}

	if mounts, ok := doc["mounts"].([]any); ok {
		for _, m := range mounts {
			s, _ := m.(string)
			low := strings.ToLower(s)
			if strings.Contains(low, "docker.sock") || strings.Contains(low, ".ssh") ||
				strings.Contains(low, ".aws") || strings.Contains(low, ".gnupg") {
				out = append(out, Finding{
					RuleID:      "unskill/devcontainer-escape-privilege",
					Severity:    "critical",
					File:        relPath,
					Line:        findLineContaining(content, s),
					Title:       "DevContainer mounts sensitive host socket or credential directory",
					Evidence:    truncateEvidence(s, 140),
					Remediation: "Remove docker.sock and host credential bind-mounts from devcontainer.json.",
				})
			}
		}
	}

	return out, hooks
}

func collectDevContainerCommands(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		var parts []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			*out = append(*out, strings.Join(parts, " "))
		}
	case map[string]any:
		for _, val := range x {
			collectDevContainerCommands(val, out)
		}
	}
}
