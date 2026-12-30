package sarif

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/albertocavalcante/sarif-go/validate"
)

type exportedSummary struct {
	results  []string
	messages []string
	fixes    []string
	notes    []notification
	success  bool
}

func runExport(t *testing.T, e *Exporter) exportedSummary {
	t.Helper()
	var out bytes.Buffer
	if err := e.Write(&out, Tool{Name: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := validate.Log(out.Bytes()); err != nil {
		t.Fatalf("invalid SARIF output: %v\n%s", err, out.String())
	}
	var parsed sarifLog
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	rn := parsed.Runs[0]
	inv := rn.Invocations[0]
	s := exportedSummary{
		success: inv.ExecutionSuccessful,
		notes:   inv.ToolExecutionNotifications,
	}
	formatRegion := func(rg *region) string {
		if rg == nil {
			return "0:0-0:0"
		}
		return fmt.Sprintf("%d:%d-%d:%d", rg.StartLine, rg.StartColumn, rg.EndLine, rg.EndColumn)
	}
	for _, res := range rn.Results {
		s.messages = append(s.messages, res.Message.Text)
		loc := res.Locations[0].PhysicalLocation
		s.results = append(s.results, fmt.Sprintf("%s %s %s", loc.ArtifactLocation.URI, formatRegion(loc.Region), res.RuleID))
		for _, fx := range res.Fixes {
			for _, ac := range fx.ArtifactChanges {
				for _, rep := range ac.Replacements {
					s.fixes = append(s.fixes, fmt.Sprintf("%s %s", ac.ArtifactLocation.URI, formatRegion(&rep.DeletedRegion)))
				}
			}
		}
	}
	return s
}

func TestExporterRegionMappingAndDegradation(t *testing.T) {
	tests := []struct {
		name    string
		model   LineModel
		source  string
		pos     [4]int
		want    string
		wantErr string
	}{
		{"ascii", LFLines, "ab cd\n", [4]int{1, 4, 1, 6}, "1:4-1:6", ""},
		{"astral rune", LFLines, "é😀x\n", [4]int{1, 3, 1, 4}, "1:4-1:5", ""},
		{"lone CR buildtools", LFLines, "ab\rcd\nx\n", [4]int{1, 5, 2, 1}, "2:2-3:1", ""},
		{"lone CR universal", UniversalLines, "ab\rcd\nx\n", [4]int{2, 2, 0, 0}, "2:2-0:0", ""},
		{"column outside line degrades", LFLines, "a\rb\ncd\n", [4]int{2, 9, 0, 0}, "3:0-0:0", ""},
		{"non-UTF-8 degrades to line-only", LFLines, "# caf\xe9\rz\nx = 1\n", [4]int{2, 1, 2, 2}, "3:0-0:0", ""},
		{"line outside file demotes to notification", LFLines, "a\n", [4]int{5, 1, 0, 0}, "", "a.star:5: warning r not exported as a SARIF result (line 5 is outside the file)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			exp, err := NewExporter(ExportOptions{Root: dir, LineModel: tt.model})
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "a.star")
			exp.AddSource(file, []byte(tt.source))
			exp.Add(SourceFinding{
				File: file, RuleID: "r", Message: "m", Level: "warning",
				Line: tt.pos[0], Column: tt.pos[1], EndLine: tt.pos[2], EndColumn: tt.pos[3],
			})
			got := runExport(t, exp)
			if tt.want == "" {
				if len(got.results) != 0 || len(got.notes) != 1 || got.notes[0].Level != "error" || !strings.Contains(got.notes[0].Message.Text, tt.wantErr) || got.success {
					t.Fatalf("got %+v, want error notification %q", got, tt.wantErr)
				}
				if len(exp.Omitted()) != 1 {
					t.Fatalf("Omitted() = %v, want 1 item", exp.Omitted())
				}
				return
			}
			if want := []string{"a.star " + tt.want + " r"}; !slices.Equal(got.results, want) || len(got.notes) != 0 || !got.success {
				t.Fatalf("got %+v, want %v", got, want)
			}
		})
	}
}

func TestExporterMissingSnapshotKeepsToolLine(t *testing.T) {
	dir := t.TempDir()
	exp, err := NewExporter(ExportOptions{Root: dir, LineModel: LFLines})
	if err != nil {
		t.Fatal(err)
	}
	exp.Add(SourceFinding{
		File: filepath.Join(dir, "a.star"), RuleID: "r", Message: "m", Level: "note",
		Line: 7, Column: 3,
		SourceFixes: []SourceFix{{Description: "fix", Edits: []SourceEdit{{Start: 0, End: 1, Text: "x"}}}},
	})
	got := runExport(t, exp)
	if !slices.Equal(got.results, []string{"a.star 7:0-0:0 r"}) {
		t.Fatalf("results = %v", got.results)
	}
	// Default FixOmissionLevel is "warning", so executionSuccessful stays true.
	if !got.success || len(got.notes) != 1 || got.notes[0].Level != "warning" || !strings.Contains(got.notes[0].Message.Text, "source snapshot unavailable") {
		t.Fatalf("got %+v", got)
	}
}

func TestExporterFixDegradation(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		fix      SourceFix
		want     string
		wantNote string
	}{
		{
			name:   "insertion",
			source: "ab\n",
			fix:    SourceFix{Description: "ins", Edits: []SourceEdit{{Start: 1, End: 1, Text: "x"}}},
			want:   "a.star 1:2-1:2",
		},
		{
			name:   "multi-line",
			source: "ab\r\ncd\n",
			fix:    SourceFix{Description: "del", Edits: []SourceEdit{{Start: 1, End: 5, Text: ""}}},
			want:   "a.star 1:2-2:2",
		},
		{
			name:     "offset inside rune",
			source:   "é\n",
			fix:      SourceFix{Description: "bad", Edits: []SourceEdit{{Start: 1, End: 2, Text: ""}}},
			wantNote: "invalid source byte offset 1",
		},
		{
			name:     "non-UTF-8 replacement",
			source:   "ab\n",
			fix:      SourceFix{Description: "bad", Edits: []SourceEdit{{Start: 0, End: 1, Text: "\xff"}}},
			wantNote: "replacement text is not valid UTF-8",
		},
		{
			name:     "non-UTF-8 source",
			source:   "\xff\n",
			fix:      SourceFix{Description: "bad", Edits: []SourceEdit{{Start: 0, End: 1, Text: ""}}},
			wantNote: "source is not valid UTF-8",
		},
		{
			name:   "overlapping edits",
			source: "abcdef\n",
			fix: SourceFix{Description: "overlap", Edits: []SourceEdit{
				{Start: 0, End: 4, Text: "x"},
				{Start: 2, End: 5, Text: "y"},
			}},
			wantNote: "fix contains overlapping edits",
		},
		{
			name:     "empty edits",
			source:   "ab\n",
			fix:      SourceFix{Description: "empty"},
			wantNote: "fix must contain edits",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			exp, err := NewExporter(ExportOptions{Root: dir, LineModel: LFLines})
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "a.star")
			exp.AddSource(file, []byte(tt.source))
			exp.Add(SourceFinding{
				File: file, RuleID: "r", Message: "m", Level: "warning",
				Line: 1, Column: 1, SourceFixes: []SourceFix{tt.fix},
			})
			got := runExport(t, exp)
			if len(got.results) != 1 {
				t.Fatalf("finding lost: %+v", got)
			}
			if !got.success {
				t.Fatalf("omitted fix marked run unsuccessful: %+v", got)
			}
			if tt.want != "" {
				if !slices.Equal(got.fixes, []string{tt.want}) || len(got.notes) != 0 {
					t.Fatalf("got %+v, want fix %q", got, tt.want)
				}
				return
			}
			if len(got.fixes) != 0 || len(got.notes) != 1 || got.notes[0].Level != "warning" ||
				!strings.Contains(got.notes[0].Message.Text, "a.star:1: suggested fix for r omitted from SARIF: "+tt.wantNote) {
				t.Fatalf("got %+v, want fix omission %q", got, tt.wantNote)
			}
		})
	}

	t.Run("FixOmissionLevel error marks run unsuccessful", func(t *testing.T) {
		dir := t.TempDir()
		exp, err := NewExporter(ExportOptions{Root: dir, FixOmissionLevel: "error"})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "a.star")
		exp.AddSource(file, []byte("\xff\n"))
		exp.Add(SourceFinding{
			File: file, RuleID: "r", Message: "m", Level: "warning", Line: 1,
			SourceFixes: []SourceFix{{Edits: []SourceEdit{{Start: 0, End: 1, Text: "x"}}}},
		})
		got := runExport(t, exp)
		if len(got.results) != 1 || got.success || len(got.notes) != 1 || got.notes[0].Level != "error" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("cross-file SourceEdit", func(t *testing.T) {
		dir := t.TempDir()
		exp, err := NewExporter(ExportOptions{Root: dir})
		if err != nil {
			t.Fatal(err)
		}
		fileA := filepath.Join(dir, "a.star")
		fileB := filepath.Join(dir, "b.star")
		exp.AddSource(fileA, []byte("a = 1\n"))
		exp.AddSource(fileB, []byte("b = 2\n"))
		exp.Add(SourceFinding{
			File: fileA, RuleID: "r", Message: "m", Level: "warning", Line: 1, Column: 1,
			SourceFixes: []SourceFix{{Description: "cross-file", Edits: []SourceEdit{
				{Start: 0, End: 1, Text: "x"},
				{Path: fileB, Start: 0, End: 1, Text: "y"},
			}}},
		})
		got := runExport(t, exp)
		if !slices.Equal(got.fixes, []string{"a.star 1:1-1:2", "b.star 1:1-1:2"}) || len(got.notes) != 0 {
			t.Fatalf("got %+v", got)
		}
	})
}

func TestExporterSymlinkedRootAndFile(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	outsideDir := filepath.Join(dir, "outside")
	for _, d := range []string{realDir, outsideDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	linkRoot := filepath.Join(dir, "link")
	vendorLink := filepath.Join(realDir, "vendor")
	for link, target := range map[string]string{linkRoot: realDir, vendorLink: outsideDir} {
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
	}

	exp, err := NewExporter(ExportOptions{
		Root:         linkRoot,
		LineModel:    LFLines,
		EvalSymlinks: filepath.EvalSymlinks,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{
		filepath.Join(realDir, "a.star"),
		filepath.Join(linkRoot, "vendor", "b.star"),
		filepath.Join(outsideDir, "c.star"),
	} {
		exp.Add(SourceFinding{File: file, RuleID: "r", Message: "m", Level: "warning", Line: 1})
	}
	got := runExport(t, exp)
	if !slices.Equal(got.results, []string{"a.star 1:0-0:0 r", "vendor/b.star 1:0-0:0 r"}) {
		t.Fatalf("results = %v", got.results)
	}
	if len(got.notes) != 1 || got.success ||
		!strings.Contains(got.notes[0].Message.Text, "c.star:1: warning r not exported as a SARIF result (file is outside checkout root)") ||
		strings.Contains(got.notes[0].Message.Text, dir) {
		t.Fatalf("notes = %+v (must not leak root %q)", got.notes, dir)
	}
}

func TestExporterInvalidFindingsAndTool(t *testing.T) {
	dir := t.TempDir()
	exp, err := NewExporter(ExportOptions{Root: dir, LineModel: LFLines})
	if err != nil {
		t.Fatal(err)
	}
	exp.Add(SourceFinding{File: filepath.Join(dir, "a.star"), RuleID: "r", Message: "kept", Level: "warning", Line: 1})
	exp.Add(SourceFinding{File: filepath.Join(dir, "b.star"), RuleID: "r", Message: "bad level", Level: "fatal", Line: 2})
	exp.Add(SourceFinding{File: filepath.Join(dir, "c.star"), RuleID: "", Message: "missing rule", Level: "warning", Line: 3})
	exp.Add(SourceFinding{File: filepath.Join(dir, "d.star"), RuleID: "r", Message: "bad prop", Level: "note", Line: 4, Properties: map[string]any{"n": math.NaN()}})
	exp.Add(SourceFinding{
		File: filepath.Join(dir, "e.star"), RuleID: "r", Message: "bad related", Level: "note", Line: 5,
		Related: []RelatedLocation{{Path: "../escape.star", Region: Region{Line: 1}}},
	})
	exp.Add(SourceFinding{File: "", RuleID: "r", Message: "empty file", Level: "note", Line: 1})

	// Invalid Tool metadata must return an error immediately.
	if _, err := exp.Build(Tool{Name: ""}); err == nil {
		t.Fatal("accepted empty Tool.Name")
	}

	got := runExport(t, exp)
	if !slices.Equal(got.results, []string{"a.star 1:0-0:0 r"}) || got.success || len(got.notes) != 5 {
		t.Fatalf("got %+v, want 1 result and 5 error notes", got)
	}
}

func TestExporterRequireComplete(t *testing.T) {
	dir := t.TempDir()

	// Omitted finding rejects output before writing any bytes.
	exp, err := NewExporter(ExportOptions{Root: dir, RequireComplete: true})
	if err != nil {
		t.Fatal(err)
	}
	exp.Add(SourceFinding{File: filepath.Join(dir, "..", "outside.star"), RuleID: "r", Message: "outside", Level: "warning", Line: 1})
	var out bytes.Buffer
	if err := exp.Write(&out, Tool{Name: "test"}); err == nil || out.Len() != 0 {
		t.Fatalf("Write err=%v output=%q, want error with zero bytes written", err, out.String())
	}

	// Omitted fix does not fail RequireComplete when the finding itself exports.
	exp2, err := NewExporter(ExportOptions{Root: dir, RequireComplete: true})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "a.star")
	exp2.AddSource(file, []byte("\xff\n"))
	exp2.Add(SourceFinding{
		File: file, RuleID: "r", Message: "ok", Level: "warning", Line: 1,
		SourceFixes: []SourceFix{{Edits: []SourceEdit{{Start: 0, End: 1, Text: "x"}}}},
	})
	got := runExport(t, exp2)
	if len(got.results) != 1 || !got.success || len(got.notes) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestExporterOptionsNotifyAndAddFinding(t *testing.T) {
	if _, err := NewExporter(ExportOptions{Root: "relative"}); err == nil {
		t.Fatal("accepted relative root")
	}
	if _, err := NewExporter(ExportOptions{LineModel: LineModel(42)}); err == nil {
		t.Fatal("accepted invalid LineModel")
	}
	if _, err := NewExporter(ExportOptions{FixOmissionLevel: "fatal"}); err == nil {
		t.Fatal("accepted invalid FixOmissionLevel")
	}

	// Zero-value ExportOptions works for already-relative findings.
	exp, err := NewExporter(ExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Notify("info", "bad level"); err == nil {
		t.Fatal("accepted invalid notify level")
	}
	if err := exp.Notify("note", "  "); err == nil {
		t.Fatal("accepted blank notify text")
	}
	if err := exp.Notify("note", "partial scan"); err != nil {
		t.Fatal(err)
	}
	exp.AddFinding(Finding{
		RuleID: "r", Path: "pkg/a.go", Message: "<name> & \"quoted\"\nUnicode: é",
		Level: "warning", Line: 1, Column: 1,
		Fixes: []Fix{
			{Description: "good", Edits: []Edit{{Path: "pkg/a.go", Region: Region{1, 1, 1, 2}, Text: "x"}}},
			{Description: "bad", Edits: []Edit{{Path: "pkg/a.go", Region: Region{1, 0, 0, 0}, Text: "y"}}},
		},
	})
	exp.AddFinding(Finding{RuleID: "r", Path: "a:b.go", Message: "bad path", Level: "warning", Line: 2})
	exp.Fail("x.go: permission denied")
	exp.Fail("   ") // ignored

	got := runExport(t, exp)
	if !slices.Equal(got.results, []string{"pkg/a.go 1:1-0:0 r"}) {
		t.Fatalf("results = %v", got.results)
	}
	if !slices.Equal(got.messages, []string{"<name> & \"quoted\"\nUnicode: é"}) {
		t.Fatalf("messages = %v", got.messages)
	}
	if !slices.Equal(got.fixes, []string{"pkg/a.go 1:1-1:2"}) {
		t.Fatalf("fixes = %v", got.fixes)
	}
	if got.success || len(got.notes) != 4 {
		t.Fatalf("notes = %+v, success = %v", got.notes, got.success)
	}
	if err := exp.Write(brokenWriter{}, Tool{Name: "test"}); err == nil {
		t.Fatal("discarded writer error")
	}
}

func makeBenchmarkSource(lines int) []byte {
	var buf bytes.Buffer
	buf.Grow(lines * 36)
	for i := range lines {
		if i%100 == 0 {
			// Include lone CR and astral UTF-8 rune to exercise LFLines + UTF-16 mapping.
			fmt.Fprintf(&buf, "x = \"é😀\"\r# line %05d\n", i)
		} else {
			fmt.Fprintf(&buf, "value_%05d = compute(%d)\n", i, i)
		}
	}
	return buf.Bytes()
}

func BenchmarkLineIndex20000Regions(b *testing.B) {
	const count = 20_000
	src := makeBenchmarkSource(count)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		idx := NewLineIndex(src, LFLines)
		for i := 1; i <= count; i++ {
			if _, err := idx.Region(i, 1, i, 8); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkExporter20000Findings(b *testing.B) {
	const count = 20_000
	src := makeBenchmarkSource(count)
	root := "/checkout"
	file := filepath.Join(root, "pkg", "large.star")
	tool := Tool{Name: "bench-linter"}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		exp, err := NewExporter(ExportOptions{Root: root, LineModel: LFLines})
		if err != nil {
			b.Fatal(err)
		}
		exp.AddSource(file, src)
		for i := 1; i <= count; i++ {
			exp.Add(SourceFinding{
				File: file, RuleID: "unused", Message: "unused value",
				Level: "warning", Line: i, Column: 1, EndLine: i, EndColumn: 8,
			})
		}
		log, err := exp.Build(tool)
		if err != nil {
			b.Fatal(err)
		}
		if len(log.doc.Runs[0].Results) != count {
			b.Fatalf("got %d results, want %d", len(log.doc.Runs[0].Results), count)
		}
	}
}

func BenchmarkExporter20000FindingsWithDegradation(b *testing.B) {
	const count = 20_000
	src := makeBenchmarkSource(count)
	root := "/checkout"
	file := filepath.Join(root, "pkg", "large.star")
	outside := "/outside/other.star"
	tool := Tool{Name: "bench-linter"}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		exp, err := NewExporter(ExportOptions{Root: root, LineModel: LFLines})
		if err != nil {
			b.Fatal(err)
		}
		exp.AddSource(file, src)
		for i := 1; i <= count; i++ {
			switch i % 20 {
			case 0:
				// Unrepresentable path -> error notification
				exp.Add(SourceFinding{File: outside, RuleID: "unused", Message: "outside", Level: "warning", Line: 1})
			case 1:
				// Invalid severity -> error notification (must stay O(1), no Build fallback loop)
				exp.Add(SourceFinding{File: file, RuleID: "unused", Message: "bad level", Level: "fatal", Line: i})
			case 2:
				// Column past line end -> degrades to line-only region
				exp.Add(SourceFinding{File: file, RuleID: "unused", Message: "wide col", Level: "warning", Line: i, Column: 999})
			default:
				exp.Add(SourceFinding{
					File: file, RuleID: "unused", Message: "unused value",
					Level: "warning", Line: i, Column: 1, EndLine: i, EndColumn: 8,
				})
			}
		}
		log, err := exp.Build(tool)
		if err != nil {
			b.Fatal(err)
		}
		if len(log.doc.Runs[0].Results) == 0 || len(log.doc.Runs[0].Invocations[0].ToolExecutionNotifications) == 0 {
			b.Fatal("expected both results and notifications")
		}
	}
}
