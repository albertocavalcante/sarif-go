package sarif

import (
	"slices"
	"strings"
	"testing"
)

func TestLineModelString(t *testing.T) {
	if got := UniversalLines.String(); got != "universal" {
		t.Errorf("UniversalLines.String() = %q, want %q", got, "universal")
	}
	if got := LFLines.String(); got != "lf" {
		t.Errorf("LFLines.String() = %q, want %q", got, "lf")
	}
	if got := LineModel(99).String(); got != "LineModel(99)" {
		t.Errorf("LineModel(99).String() = %q, want %q", got, "LineModel(99)")
	}
}

func TestLineStarts(t *testing.T) {
	tests := []struct {
		name    string
		content string
		model   LineModel
		want    []int
	}{
		{"empty universal", "", UniversalLines, []int{0}},
		{"empty lf", "", LFLines, []int{0}},
		{"lf", "a\nb\nc", LFLines, []int{0, 2, 4}},
		{"trailing lf", "a\n", LFLines, []int{0, 2}},
		{"crlf universal", "a\r\nb\r\n", UniversalLines, []int{0, 3, 6}},
		{"crlf lf", "a\r\nb\r\n", LFLines, []int{0, 3, 6}},
		{"lone cr universal", "a\rb\nc\r", UniversalLines, []int{0, 2, 4, 6}},
		{"lone cr lf", "a\rb\nc\r", LFLines, []int{0, 4}},
		{"non-utf8 with lone cr", "\xff\ra\nb\n", LFLines, []int{0, 4, 6}},
		{"non-utf8 universal", "\xff\ra\nb\n", UniversalLines, []int{0, 2, 4, 6}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LineStarts([]byte(tt.content), tt.model)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("LineStarts(%q, %v) = %v, want %v", tt.content, tt.model, got, tt.want)
			}
		})
	}
}

func TestLineIndexRegionMapping(t *testing.T) {
	tests := []struct {
		name    string
		model   LineModel
		source  string
		pos     [4]int // line, column, endLine, endColumn
		want    Region
		wantErr string
	}{
		{"ascii", LFLines, "ab cd\n", [4]int{1, 4, 1, 6}, Region{1, 4, 1, 6}, ""},
		{"astral rune is two UTF-16 units", LFLines, "é😀x\n", [4]int{1, 3, 1, 4}, Region{1, 4, 1, 5}, ""},
		{"tab is one column", UniversalLines, "\tx\n", [4]int{1, 2, 0, 0}, Region{1, 2, 0, 0}, ""},
		{"CRLF line endings", LFLines, "a\r\nbc\r\n", [4]int{2, 2, 2, 3}, Region{2, 2, 2, 3}, ""},
		{"lone CR, LF model", LFLines, "ab\rcd\nx\n", [4]int{1, 5, 2, 1}, Region{2, 2, 3, 1}, ""},
		{"lone CR, universal model", UniversalLines, "ab\rcd\nx\n", [4]int{2, 2, 0, 0}, Region{2, 2, 0, 0}, ""},
		{"end of line position", LFLines, "ab\n", [4]int{1, 3, 0, 0}, Region{1, 3, 0, 0}, ""},
		{"column outside line is line-only", LFLines, "ab\ncd\n", [4]int{2, 9, 0, 0}, Region{2, 0, 0, 0}, ""},
		{"zero column is line-only", LFLines, "ab\ncd\n", [4]int{2, 0, 0, 0}, Region{2, 0, 0, 0}, ""},
		{"line-only span preserves end line", LFLines, "a\rb\ncd\nef\n", [4]int{2, 0, 3, 0}, Region{3, 0, 4, 0}, ""},
		{"line-only keeps SARIF line numbering", LFLines, "a\rb\ncd\n", [4]int{2, 9, 0, 0}, Region{3, 0, 0, 0}, ""},
		{"empty range drops the end", LFLines, "abc\n", [4]int{1, 2, 1, 2}, Region{1, 2, 0, 0}, ""},
		{"end outside the file drops the end", LFLines, "abc\n", [4]int{1, 2, 9, 1}, Region{1, 2, 0, 0}, ""},
		{"end before start drops the end", LFLines, "abc\ndef\n", [4]int{2, 2, 1, 1}, Region{2, 2, 0, 0}, ""},
		{"start col with end line only", LFLines, "abc\ndef\n", [4]int{1, 2, 2, 0}, Region{1, 2, 2, 0}, ""},
		{"non-UTF-8 source is line-only", LFLines, "# caf\xe9\rz\nx = 1\n", [4]int{2, 1, 2, 2}, Region{3, 0, 0, 0}, ""},
		{"non-UTF-8 universal line-only", UniversalLines, "# caf\xe9\rz\nx = 1\n", [4]int{3, 1, 3, 2}, Region{3, 0, 0, 0}, ""},
		{"empty file line 1 col 1", UniversalLines, "", [4]int{1, 1, 0, 0}, Region{1, 1, 0, 0}, ""},
		{"empty file line 1 col 2 degrades", UniversalLines, "", [4]int{1, 2, 0, 0}, Region{1, 0, 0, 0}, ""},
		{"line zero is outside file", LFLines, "a\n", [4]int{0, 1, 0, 0}, Region{}, "line 0 is outside the file"},
		{"line outside the file", LFLines, "a\n", [4]int{5, 1, 0, 0}, Region{}, "line 5 is outside the file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := []byte(tt.source)
			idx := NewLineIndex(raw, tt.model)
			// Mutate caller slice to verify immutability.
			for i := range raw {
				raw[i] = 'Z'
			}
			if idx.Model() != tt.model {
				t.Fatalf("Model() = %v, want %v", idx.Model(), tt.model)
			}
			got, err := idx.Region(tt.pos[0], tt.pos[1], tt.pos[2], tt.pos[3])
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Region() err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Region() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("Region() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestLineIndexSARIFLineMatchesScan checks the indexed SARIFLine lookup against
// a direct universal-newline scan and against Source.At for every offset of
// every short mix of '\r', '\n', and ordinary bytes.
func TestLineIndexSARIFLineMatchesScan(t *testing.T) {
	scan := func(content []byte, offset int) int {
		line := 1
		for i := 0; i < offset && i < len(content); i++ {
			switch content[i] {
			case '\r':
				if i+1 < len(content) && content[i+1] == '\n' {
					if i+1 < offset {
						line++
					}
					i++
				} else {
					line++
				}
			case '\n':
				line++
			}
		}
		return line
	}
	alphabet := []byte("\r\na")
	for size := 0; size <= 6; size++ {
		total := 1
		for range size {
			total *= len(alphabet)
		}
		for n := range total {
			content := make([]byte, size)
			for i, v := 0, n; i < size; i, v = i+1, v/len(alphabet) {
				content[i] = alphabet[v%len(alphabet)]
			}
			idx := NewLineIndex(content, LFLines)
			src := idx.Source()
			if src == nil || !idx.ValidUTF8() {
				t.Fatalf("ASCII content %q reported invalid UTF-8", content)
			}
			for offset := 0; offset <= size; offset++ {
				got, err := idx.SARIFLine(offset)
				if err != nil {
					t.Fatalf("SARIFLine(%q, %d) error: %v", content, offset, err)
				}
				if want := scan(content, offset); got != want {
					t.Fatalf("SARIFLine(%q, %d) = %d, want %d", content, offset, got, want)
				}
				if sl, _, serr := src.At(offset); serr == nil && got != sl {
					t.Fatalf("SARIFLine(%q, %d) = %d, Source.At = %d", content, offset, got, sl)
				}
			}
			if _, err := idx.SARIFLine(-1); err == nil {
				t.Fatalf("SARIFLine accepted -1 for %q", content)
			}
			if _, err := idx.SARIFLine(size + 1); err == nil {
				t.Fatalf("SARIFLine accepted %d for %q", size+1, content)
			}
		}
	}
}

func TestLineIndexOffsetAndEdit(t *testing.T) {
	idx := NewLineIndex([]byte("é😀\r\ncd\n"), LFLines)
	if idx.LineCount() != 3 {
		t.Fatalf("LineCount = %d, want 3", idx.LineCount())
	}
	if off, err := idx.Offset(1, 3); err != nil || off != 6 {
		t.Fatalf("Offset(1, 3) = %d, %v; want 6, nil", off, err)
	}
	if _, err := idx.Offset(1, 0); err == nil {
		t.Fatal("Offset accepted column 0")
	}
	if _, err := idx.Offset(1, 4); err == nil {
		t.Fatal("Offset accepted column past CRLF line end")
	}
	if _, err := idx.Offset(4, 1); err == nil {
		t.Fatal("Offset accepted line past EOF")
	}

	edit, err := idx.Edit("a.star", 2, 6, "x")
	if err != nil {
		t.Fatalf("Edit failed: %v", err)
	}
	want := Edit{Path: "a.star", Text: "x", Region: Region{1, 2, 1, 4}}
	if edit != want {
		t.Fatalf("Edit = %+v, want %+v", edit, want)
	}
	if _, err := idx.Edit("a.star", 1, 2, "x"); err == nil {
		t.Fatal("Edit accepted mid-rune offset")
	}
	if _, err := idx.Edit("a.star", 0, 2, "\xff"); err == nil {
		t.Fatal("Edit accepted non-UTF-8 text")
	}
	if _, err := idx.Edit("../a.star", 0, 2, "x"); err == nil {
		t.Fatal("Edit accepted unrepresentable path")
	}

	nonUTF8 := NewLineIndex([]byte("\xff\n"), LFLines)
	if nonUTF8.ValidUTF8() || nonUTF8.Source() != nil {
		t.Fatal("non-UTF-8 index reported valid UTF-8")
	}
	if _, err := nonUTF8.Edit("a.star", 0, 1, "x"); err == nil || !strings.Contains(err.Error(), "not valid UTF-8") {
		t.Fatalf("non-UTF-8 Edit err = %v", err)
	}
}
