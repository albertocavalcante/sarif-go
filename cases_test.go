package sarif

import "slices"

// oracleCase is one deterministic Build input. The same table generated the
// outputs of v0.1.0 (see testdata/README.md) and drives the golden tests.
type oracleCase struct {
	name     string
	tool     Tool
	findings []Finding
	failures []string
}

func reg(line, col, endLine, endCol int) Region { return Region{line, col, endLine, endCol} }

func oracleCases() []oracleCase {
	root := "file:///checkout/"
	base := func(name string) Tool { return Tool{Name: name, RootURI: root} }
	full := Tool{
		Name: "full-linter", Version: "1.2.3", InformationURI: "https://example.com/linter?a=1&b=2", RootURI: root,
		Rules: []Rule{
			{ID: "r.alpha", Name: "Alpha", Description: "Short alpha", Help: "Long help for alpha", HelpURI: "https://example.com/rules/alpha"},
			{ID: "r.beta", Name: "Beta", Description: "Short beta", Help: "Help beta", HelpURI: "https://example.com/rules/beta"},
			{ID: "r.unused", Name: "Unused", Description: "Never fires", Help: "x", HelpURI: "https://example.com/u"},
			{ID: "r.nameonly", Name: "NameOnly"},
			{ID: "r.helpuri", HelpURI: "https://example.com/h"},
		},
	}
	two := []Finding{
		{RuleID: "z", Path: `src\space #%.star`, Message: "second", Level: "note", Line: 3, Column: 5, EndLine: 3, EndColumn: 6},
		{RuleID: "a", Path: "a.star", Message: "first", Level: "warning", Line: 1},
	}
	multiFix := Finding{RuleID: "fixer", Path: "a.go", Message: "fix me", Level: "warning", Line: 1, Column: 1, Fixes: []Fix{{
		Description: "insert twice and replace",
		Edits: []Edit{
			{Path: "a.go", Text: "// second\n", Region: reg(1, 1, 1, 1)},
			{Path: "a.go", Text: "// first\n", Region: reg(1, 1, 1, 1)},
			{Path: "a.go", Text: "// third\n", Region: reg(1, 1, 1, 1)},
			{Path: "a.go", Text: "renamed", Region: reg(4, 6, 4, 9)},
			{Path: "a.go", Text: "", Region: reg(2, 1, 3, 1)},
		},
	}}}
	return []oracleCase{
		{name: "zero-findings", tool: base("lint")},
		{name: "zero-findings-failures", tool: base("lint"), failures: []string{"cannot read source", "b: timeout", "a: crashed"}},
		{name: "contract-two-findings", tool: Tool{Name: "test-linter", Version: "dev", RootURI: root}, findings: two},
		{name: "contract-two-findings-reversed", tool: Tool{Name: "test-linter", Version: "dev", RootURI: root}, findings: slices.Clone([]Finding{two[1], two[0]})},
		{name: "failures-only-metadata", tool: full, failures: []string{"load failed: ünï"}},
		{name: "findings-and-failures", tool: base("lint"), findings: two, failures: []string{"x failed"}},
		{name: "all-levels", tool: base("lint"), findings: []Finding{
			{RuleID: "e", Path: "a", Message: "e", Level: "error", Line: 1},
			{RuleID: "w", Path: "a", Message: "w", Level: "warning", Line: 2},
			{RuleID: "n", Path: "a", Message: "n", Level: "note", Line: 3},
			{RuleID: "o", Path: "a", Message: "o", Level: "none", Line: 4},
		}},
		{name: "rules-all-metadata", tool: full, findings: []Finding{
			{RuleID: "r.beta", Path: "b.go", Message: "beta hit", Level: "error", Line: 10, Column: 2, EndLine: 10, EndColumn: 9},
			{RuleID: "r.alpha", Path: "a.go", Message: "alpha hit", Level: "warning", Line: 1},
			{RuleID: "r.helpuri", Path: "a.go", Message: "help uri only", Level: "note", Line: 2},
			{RuleID: "undeclared", Path: "a.go", Message: "no metadata", Level: "note", Line: 3},
			{RuleID: "r.nameonly", Path: "c.go", Message: "name only", Level: "none", Line: 7, Column: 1},
		}},
		{name: "regions", tool: base("lint"), findings: []Finding{
			{RuleID: "r", Path: "a", Message: "line only", Level: "note", Line: 1},
			{RuleID: "r", Path: "a", Message: "line and column", Level: "note", Line: 2, Column: 4},
			{RuleID: "r", Path: "a", Message: "end line only", Level: "note", Line: 3, EndLine: 5},
			{RuleID: "r", Path: "a", Message: "end line and column", Level: "note", Line: 6, Column: 2, EndLine: 7, EndColumn: 1},
			{RuleID: "r", Path: "a", Message: "same line span", Level: "note", Line: 8, Column: 2, EndLine: 8, EndColumn: 3},
			{RuleID: "r", Path: "a", Message: "end line with column start", Level: "note", Line: 9, Column: 5, EndLine: 9},
			{RuleID: "r", Path: "a", Message: "large", Level: "note", Line: 1 << 20, Column: 1 << 10},
		}},
		{name: "related-locations", tool: base("lint"), findings: []Finding{{
			RuleID: "dup", Path: "pkg/a.go", Message: "duplicate", Level: "warning", Line: 5, Column: 1, EndLine: 5, EndColumn: 8,
			Related: []RelatedLocation{
				{Path: "pkg/b.go", Message: "first declared here", Region: reg(2, 3, 2, 9)},
				{Path: "pkg/c.go", Message: "and here", Region: reg(7, 0, 0, 0)},
				{Path: "pkg/a.go", Message: "", Region: reg(1, 1, 2, 1)},
			},
		}}},
		{name: "fix-multi-edit-merged", tool: base("lint"), findings: []Finding{multiFix}},
		{name: "fix-multiple-artifacts", tool: base("lint"), findings: []Finding{{
			RuleID: "rename", Path: "a.go", Message: "rename", Level: "warning", Line: 1, Column: 1,
			Fixes: []Fix{{Description: "rename across files", Edits: []Edit{
				{Path: "z/b.go", Text: "New", Region: reg(3, 1, 3, 4)},
				{Path: "a.go", Text: "New", Region: reg(1, 1, 1, 4)},
				{Path: "z/b.go", Text: "New", Region: reg(1, 5, 1, 8)},
				{Path: "m/c.go", Text: "ins", Region: reg(2, 2, 2, 2)},
			}}},
		}}},
		{name: "fix-multiple-and-empty-description", tool: base("lint"), findings: []Finding{{
			RuleID: "f", Path: "a.go", Message: "m", Level: "note", Line: 1,
			Fixes: []Fix{
				{Description: "one", Edits: []Edit{{Path: "a.go", Text: "x", Region: reg(1, 1, 1, 2)}}},
				{Description: "", Edits: []Edit{{Path: "a.go", Text: "y", Region: reg(2, 1, 2, 1)}}},
			},
		}}},
		{name: "fix-text-escapes", tool: base("lint"), findings: []Finding{{
			RuleID: "f", Path: "a.go", Message: "m", Level: "note", Line: 1,
			Fixes: []Fix{{Description: "escapes", Edits: []Edit{{Path: "a.go", Text: "\"q\" \\ \t\r\n <b> & é😀", Region: reg(1, 1, 1, 2)}}}},
		}}},
		{name: "properties-nested", tool: base("lint"), findings: []Finding{
			{RuleID: "p", Path: "a", Message: "m", Level: "note", Line: 1, Properties: map[string]any{
				"tags": []any{"security", "perf"}, "score": 0.5, "count": 3, "flag": false, "none": nil,
				"nested": map[string]any{"b": []any{1, map[string]any{"z": "y", "a": "b"}}, "a": "x", "empty": []any{}},
				"index":  -1, "rank": -1, "kind": "fail", "language": "en-US", "id": -1, "byteOffset": -1,
			}},
			{RuleID: "p", Path: "a", Message: "empty props", Level: "note", Line: 2, Properties: map[string]any{}},
			{RuleID: "p", Path: "a", Message: "nil props", Level: "note", Line: 3},
		}},
		{name: "non-ascii", tool: Tool{Name: "lïnt ✓", Version: "ß", RootURI: "file:///chéckout/"}, findings: []Finding{
			{RuleID: "règle", Path: "src/café/日本語.go", Message: "Unbenutzte Variable «x» — 😀 é", Level: "warning", Line: 3, Column: 7, EndLine: 3, EndColumn: 9},
			{RuleID: "règle", Path: "dir/ё ж.go", Message: "тест", Level: "note", Line: 1},
		}},
		{name: "percent-encoded", tool: Tool{Name: "lint", RootURI: "file:///check%20out/sub/"}, findings: []Finding{
			{RuleID: "r", Path: "a b/c#d/e%f/g?h/i[j]/k{l}.go", Message: "specials", Level: "note", Line: 1},
			{RuleID: "r", Path: "100%/x.go", Message: "pct", Level: "note", Line: 1},
			{RuleID: "r", Path: `back\slash\p.go`, Message: "backslashes", Level: "note", Line: 1},
			{RuleID: "r", Path: "./x/../y//z.go", Message: "cleaned", Level: "note", Line: 1},
			{RuleID: "r", Path: "semi;colon,comma=eq+plus@at$d&amp!.go", Message: "reserved", Level: "note", Line: 1},
		}},
		{name: "message-escapes", tool: base("lint"), findings: []Finding{
			{RuleID: "r", Path: "a", Message: "a < b && c > d \"quoted\" \\ back\nnew\ttab", Level: "note", Line: 1},
		}},
		{name: "duplicates-and-ties", tool: base("lint"), findings: []Finding{
			{RuleID: "r", Path: "a", Message: "same", Level: "note", Line: 1, Column: 1},
			{RuleID: "r", Path: "a", Message: "same", Level: "note", Line: 1, Column: 1},
			{RuleID: "r", Path: "a", Message: "same", Level: "warning", Line: 1, Column: 1},
			{RuleID: "r", Path: "a", Message: "same", Level: "note", Line: 1, Column: 1, EndLine: 2, EndColumn: 1},
			{RuleID: "r", Path: "a", Message: "same", Level: "note", Line: 1, Column: 1, Properties: map[string]any{"k": 1}},
		}},
		{name: "metadata-and-fixes", tool: Tool{Name: "lint", RootURI: root, Rules: []Rule{{ID: "rule", Description: "A stable description", Help: "How to fix", HelpURI: "https://example.com/rule"}}}, findings: []Finding{{
			RuleID: "rule", Path: "a.go", Message: "message", Level: "warning", Line: 1,
			Related:    []RelatedLocation{{Path: "b.go", Message: "defined here", Region: Region{Line: 2, Column: 1}}},
			Properties: map[string]any{"required_version": "3.20"},
			Fixes:      []Fix{{Description: "add import and replace", Edits: []Edit{{Path: "a.go", Region: Region{1, 1, 1, 1}, Text: "import x\n"}, {Path: "a.go", Region: Region{2, 1, 2, 4}, Text: "new"}}}},
		}}},
		{name: "native-diagnostic", tool: base("test"), findings: []Finding{{
			RuleID: "rule", Path: "a.go", Message: "replace", Level: "warning", Line: 2, Column: 6,
			Related: []RelatedLocation{{Path: "a.go", Message: "context", Region: reg(1, 1, 1, 1)}},
			Fixes:   []Fix{{Description: "insert", Edits: []Edit{{Path: "a.go", Text: "// inserted\n", Region: reg(1, 1, 1, 1)}}}},
		}}},
		{name: "native-ordered-insertions", tool: base("test"), findings: []Finding{{
			RuleID: "rule", Path: "a.go", Message: "add comments", Level: "warning", Line: 1, Column: 1,
			Fixes: []Fix{{Description: "insert", Edits: []Edit{
				{Path: "a.go", Text: "// first\n", Region: reg(1, 1, 1, 1)},
				{Path: "a.go", Text: "// second\n", Region: reg(1, 1, 1, 1)},
			}}},
		}}},
	}
}
