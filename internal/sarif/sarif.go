package sarif

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

// RenderSARIF formats rep as a SARIF 2.1.0 document for GitHub Code Scanning.
func RenderSARIF(rep scan.Report, version string) (string, error) {
	if version == "" {
		version = "dev"
	}
	results := make([]map[string]any, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		level := "note"
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			level = "error"
		case "medium":
			level = "warning"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId": f.RuleID,
			"level":  level,
			"message": map[string]any{
				"text": fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(f.Severity), f.Title, f.Evidence),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.File},
						"region":           map[string]any{"startLine": line},
					},
				},
			},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "unskill",
						"version":        version,
						"informationUri": "https://github.com/Uhudsavasindankacanokcu2/unskill",
					},
				},
				"results": results,
			},
		},
	}
	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(buf) + "\n", nil
}

// RenderMarkdown renders a concise Markdown findings summary table.
func RenderMarkdown(rep scan.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# unskill audit report\n\n")
	fmt.Fprintf(&b, "- Target: `%s`\n- Files scanned: %d (skills: %d, mcp servers: %d, hooks: %d)\n",
		rep.Target, rep.FilesScanned, rep.SkillsFound, rep.MCPServers, rep.HooksFound)
	fmt.Fprintf(&b, "- Findings: %d critical, %d high, %d medium, %d low\n\n",
		rep.Summary["critical"], rep.Summary["high"], rep.Summary["medium"], rep.Summary["low"])
	if len(rep.Findings) == 0 {
		b.WriteString("No findings detected.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Location | Title |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, f := range rep.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s |\n", strings.ToUpper(f.Severity), f.RuleID, loc, f.Title)
	}
	return b.String()
}

// RenderPRComment formats an idempotent GitHub Actions PR review comment body.
func RenderPRComment(rep scan.Report, failOn string) string {
	var b strings.Builder
	verdict := "PASS"
	if failOn != "" && rep.ExceedsThreshold(failOn) {
		verdict = "FAIL"
	} else if failOn == "" && (rep.Summary["critical"] > 0 || rep.Summary["high"] > 0) {
		verdict = "FAIL"
	}
	b.WriteString("<!-- unskill-pr-comment -->\n")
	fmt.Fprintf(&b, "### unskill Security Audit: `%s`\n\n", verdict)
	fmt.Fprintf(&b, "Scanned **%d** agent/IDE files (%d skills, %d MCP servers, %d hooks) in `%s`.\n\n",
		rep.FilesScanned, rep.SkillsFound, rep.MCPServers, rep.HooksFound, rep.Target)
	fmt.Fprintf(&b, "| Critical | High | Medium | Low |\n| ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d |\n\n",
		rep.Summary["critical"], rep.Summary["high"], rep.Summary["medium"], rep.Summary["low"])
	if len(rep.Findings) == 0 {
		b.WriteString("No agent skill, MCP, or IDE workspace security hazards detected.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Location | Summary |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, f := range rep.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "| **%s** | `%s` | `%s` | %s |\n", strings.ToUpper(f.Severity), f.RuleID, loc, f.Title)
	}
	b.WriteString("\n<details>\n<summary>Remediation guidance</summary>\n\n")
	for _, f := range rep.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "- **`%s`** (`%s`): %s\n", f.RuleID, loc, f.Remediation)
	}
	b.WriteString("\n</details>\n")
	return b.String()
}
