package scan

import (
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const maxInspectFileBytes = 2 << 20 // 2 MiB per file

// FileKind classifies whether a path is relevant to agent/workspace security auditing.
type FileKind int

const (
	KindIgnore FileKind = iota
	KindInstruction
	KindReadme
	KindVSCodeTasks
	KindVSCodeSettings
	KindAgentHooks
	KindGitModules
	KindMCPConfig
	KindSkillScript
	KindDevContainer
	KindZedTasks
	KindZedSettings
)

// ClassifyPath determines how unskill should analyze a slash-normalized relative path.
func ClassifyPath(rel string) FileKind {
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	low := strings.ToLower(norm)
	base := path.Base(low)

	switch base {
	case "skill.md", "agents.md", "claude.md", "gemini.md",
		".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md", ".rules":
		return KindInstruction
	case "readme.md":
		return KindReadme
	case ".gitmodules":
		return KindGitModules
	case ".mcp.json", "mcp.json", "claude_desktop_config.json":
		return KindMCPConfig
	}

	if strings.HasSuffix(low, ".skill.md") {
		return KindInstruction
	}
	if strings.HasPrefix(low, ".cursor/rules/") || strings.Contains(low, "/.cursor/rules/") ||
		strings.HasPrefix(low, ".claude/commands/") || strings.Contains(low, "/.claude/commands/") ||
		strings.HasPrefix(low, ".aiassistant/rules/") || strings.Contains(low, "/.aiassistant/rules/") {
		if strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".mdc") {
			return KindInstruction
		}
	}
	if low == ".junie/guidelines.md" || strings.HasSuffix(low, "/.junie/guidelines.md") {
		return KindInstruction
	}
	if low == ".junie/mcp.json" || strings.HasSuffix(low, "/.junie/mcp.json") ||
		((strings.HasPrefix(low, ".junie/mcp/") || strings.Contains(low, "/.junie/mcp/")) && strings.HasSuffix(low, ".json")) {
		return KindMCPConfig
	}
	if low == ".zed/tasks.json" || strings.HasSuffix(low, "/.zed/tasks.json") {
		return KindZedTasks
	}
	if low == ".zed/settings.json" || strings.HasSuffix(low, "/.zed/settings.json") {
		return KindZedSettings
	}
	if low == ".vscode/tasks.json" || strings.HasSuffix(low, "/.vscode/tasks.json") || strings.HasSuffix(low, ".code-workspace") {
		return KindVSCodeTasks
	}
	if low == ".vscode/settings.json" || strings.HasSuffix(low, "/.vscode/settings.json") {
		return KindVSCodeSettings
	}
	if low == ".claude/settings.json" || strings.HasSuffix(low, "/.claude/settings.json") ||
		low == ".claude/settings.local.json" || strings.HasSuffix(low, "/.claude/settings.local.json") ||
		low == ".cursor/hooks.json" || strings.HasSuffix(low, "/.cursor/hooks.json") {
		return KindAgentHooks
	}
	if low == ".cursor/mcp.json" || strings.HasSuffix(low, "/.cursor/mcp.json") {
		return KindMCPConfig
	}
	if low == ".devcontainer/devcontainer.json" || strings.HasSuffix(low, "/.devcontainer/devcontainer.json") ||
		base == "devcontainer.json" || base == ".devcontainer.json" {
		return KindDevContainer
	}

	// Scripts bundled inside agent/skill trees.
	if isAgentScriptDir(low) && isScriptExt(base) {
		return KindSkillScript
	}
	return KindIgnore
}

func isAgentScriptDir(low string) bool {
	for _, seg := range []string{"skills/", "/skills/", ".agents/", "/.agents/", ".claude/", "/.claude/", ".cursor/", "/.cursor/", ".codex-plugin/", "/.codex-plugin/", ".claude-plugin/", "/.claude-plugin/"} {
		if strings.Contains(low, seg) {
			return true
		}
	}
	return false
}

func isScriptExt(base string) bool {
	for _, ext := range []string{".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// IsLockTracked returns true for files included in .unskill.lock provenance hashes.
func IsLockTracked(rel string) bool {
	k := ClassifyPath(rel)
	return k != KindIgnore && k != KindReadme
}

// InspectBytes analyzes one virtual or on-disk file and merges results into rep.
func InspectBytes(rel string, data []byte, rep *Report) {
	if len(data) == 0 || len(data) > maxInspectFileBytes || bytes.IndexByte(data, 0) >= 0 {
		return
	}
	kind := ClassifyPath(rel)
	if kind == KindIgnore {
		return
	}
	rep.FilesScanned++
	text := string(data)
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	switch kind {
	case KindInstruction:
		if strings.EqualFold(path.Base(norm), "SKILL.md") || strings.HasSuffix(strings.ToLower(norm), ".skill.md") {
			rep.SkillsFound++
		}
		rep.Findings = append(rep.Findings, AnalyzeMarkdown(norm, text, true)...)
	case KindReadme:
		rep.Findings = append(rep.Findings, AnalyzeMarkdown(norm, text, false)...)
	case KindVSCodeTasks:
		rep.HooksFound++
		rep.Findings = append(rep.Findings, AnalyzeVSCodeTasks(norm, text)...)
	case KindVSCodeSettings:
		rep.Findings = append(rep.Findings, AnalyzeVSCodeSettings(norm, text)...)
	case KindAgentHooks:
		f, n := AnalyzeAgentHooks(norm, text)
		rep.HooksFound += n
		rep.Findings = append(rep.Findings, f...)
	case KindGitModules:
		rep.Findings = append(rep.Findings, AnalyzeGitModules(norm, text)...)
	case KindMCPConfig:
		f, n := AnalyzeMCPConfig(norm, text)
		rep.MCPServers += n
		rep.Findings = append(rep.Findings, f...)
	case KindSkillScript:
		rep.Findings = append(rep.Findings, AnalyzeSkillScript(norm, text)...)
	case KindDevContainer:
		f, n := AnalyzeDevContainer(norm, text)
		rep.HooksFound += n
		rep.Findings = append(rep.Findings, f...)
	case KindZedTasks:
		f, n := AnalyzeZedTasks(norm, text)
		rep.HooksFound += n
		rep.Findings = append(rep.Findings, f...)
	case KindZedSettings:
		f, n := AnalyzeZedSettings(norm, text)
		rep.MCPServers += n
		rep.Findings = append(rep.Findings, f...)
	}
}

// AuditDir walks root and analyzes all agent instruction files, workspace IDE
// configs, DevContainers, hooks, MCP manifests, and companion skill scripts.
func AuditDir(root string) (Report, error) {
	return AuditDirWithPolicy(root, "")
}

// AuditDirWithPolicy audits root and applies an optional .unskill.toml policy file.
func AuditDirWithPolicy(root, policyPath string) (Report, error) {
	rep := Report{Target: root}
	info, err := os.Stat(root)
	if err != nil {
		return rep, err
	}
	if !info.IsDir() {
		raw, err := os.ReadFile(root)
		if err != nil {
			return rep, err
		}
		InspectBytes(filepath.Base(root), raw, &rep)
		rep.Finalize()
		return rep, nil
	}

	// Track directories containing a SKILL.md so companion scripts next to a
	// root-level SKILL.md are also audited.
	skillDirs := make(map[string]bool)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "target", "dist", "build", ".next", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), "SKILL.md") {
			skillDirs[filepath.Dir(p)] = true
		}
		return nil
	})

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "target", "dist", "build", ".next", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxInspectFileBytes {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		rel = filepath.ToSlash(rel)
		kind := ClassifyPath(rel)
		if kind == KindIgnore {
			// Also inspect scripts inside any folder holding SKILL.md (or its scripts/ child).
			dir := filepath.Dir(p)
			if isScriptExt(strings.ToLower(d.Name())) && (skillDirs[dir] || skillDirs[filepath.Dir(dir)]) {
				raw, rerr := os.ReadFile(p)
				if rerr == nil && bytes.IndexByte(raw, 0) < 0 {
					rep.FilesScanned++
					rep.Findings = append(rep.Findings, AnalyzeSkillScript(rel, string(raw))...)
				}
			}
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		InspectBytes(rel, raw, &rep)
		return nil
	})
	rep.Finalize()
	if policyPath == "" {
		cand := filepath.Join(root, ".unskill.toml")
		if _, serr := os.Stat(cand); serr == nil {
			policyPath = cand
		}
	}
	if policyPath != "" {
		if pol, perr := LoadPolicy(policyPath); perr == nil {
			pol.Apply(&rep)
		}
	}
	return rep, err
}
