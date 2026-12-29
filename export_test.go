package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/albertocavalcante/sarif-go/validate"
)

func TestReportContract(t *testing.T) {
	tool := Tool{Name: "test-linter", Version: "dev", RootURI: "file:///checkout/"}
	input := []Finding{
		{RuleID: "z", Path: `src\space #%.star`, Message: "second", Level: "note", Line: 3, Column: 5, EndLine: 3, EndColumn: 6},
		{RuleID: "a", Path: "a.star", Message: "first", Level: "warning", Line: 1},
	}
	original := slices.Clone(input)
	report, err := Build(tool, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(input, original) {
		t.Fatal("mutated caller input")
	}
	var out bytes.Buffer
	if err := Write(&out, report); err != nil {
		t.Fatal(err)
	}
	// Validate the serialized output against the official schema.
	if err := validate.Log(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	var parsed sarifLog
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	run := parsed.Runs[0]
	if run.ColumnKind != "utf16CodeUnits" {
		t.Fatal("column encoding absent")
	}
	if run.Tool.Driver.Rules[0].ID != "a" || run.Tool.Driver.Rules[1].ID != "z" {
		t.Fatal("rules not sorted")
	}
	for _, r := range run.Results {
		if r.RuleIndex == nil || r.RuleID != run.Tool.Driver.Rules[*r.RuleIndex].ID {
			t.Fatal("invalid rule index")
		}
	}
	location := run.Results[1].Locations[0].PhysicalLocation.ArtifactLocation
	if location.URI != "src/space%20%23%25.star" {
		t.Fatalf("URI: %s", location.URI)
	}
	if location.URIBaseID != "%SRCROOT%" {
		t.Fatal("missing URI base")
	}
	slices.Reverse(input)
	again, err := Build(tool, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	var reversed bytes.Buffer
	if err := Write(&reversed, again); err != nil {
		t.Fatal(err)
	}
	if out.String() != reversed.String() {
		t.Fatal("output depends on input order")
	}
}

func TestEmptyAndIncompleteRuns(t *testing.T) {
	for _, failures := range [][]string{nil, {"cannot read source"}} {
		r, err := Build(Tool{Name: "lint", RootURI: "file:///checkout/"}, nil, failures)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := Write(&buf, r); err != nil {
			t.Fatal(err)
		}
		if err := validate.Log(buf.Bytes()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"results": []`) {
			t.Fatalf("empty scan must serialize an array: %s", buf.Bytes())
		}
		if r.doc.Runs[0].Invocations[0].ExecutionSuccessful != (len(failures) == 0) {
			t.Fatal("failure reported as success")
		}
	}
}

func TestNotify(t *testing.T) {
	const failed = "cannot read source"
	for _, failures := range [][]string{nil, {failed}} {
		for _, level := range []string{"none", "note", "warning", "error"} {
			log, err := Build(Tool{Name: "lint", RootURI: "file:///checkout/"}, nil, failures)
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{"second", "first"} {
				if err := log.Notify(level, text); err != nil {
					t.Fatal(err)
				}
			}
			var buf bytes.Buffer
			if err := Write(&buf, log); err != nil {
				t.Fatal(err)
			}
			if err := validate.Log(buf.Bytes()); err != nil {
				t.Fatal(err)
			}
			got := log.doc.Runs[0].Invocations[0]
			if want := failures == nil && level != "error"; got.ExecutionSuccessful != want {
				t.Errorf("%s after failures %q: executionSuccessful is %v", level, failures, got.ExecutionSuccessful)
			}
			var want []notification
			if failures != nil {
				want = append(want, notification{Level: "error", Message: message{Text: failed}})
			}
			want = append(want, notification{level, message{"second"}}, notification{level, message{"first"}})
			if !slices.Equal(got.ToolExecutionNotifications, want) {
				t.Errorf("%s: got %v, want %v", level, got.ToolExecutionNotifications, want)
			}
		}
	}
}

func TestNotifyRejectsInvalidInput(t *testing.T) {
	log, err := Build(Tool{Name: "lint", RootURI: "file:///checkout/"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"info", "text"}, {"Error", "text"}, {"", "text"}, {"note", " "}} {
		if err := log.Notify(c[0], c[1]); err == nil {
			t.Errorf("Notify(%q, %q) succeeded", c[0], c[1])
		}
	}
	if inv := log.doc.Runs[0].Invocations[0]; !inv.ExecutionSuccessful || len(inv.ToolExecutionNotifications) != 0 {
		t.Errorf("rejected notifications changed the log: %+v", inv)
	}
	if err := (&Log{}).Notify("note", "text"); err == nil {
		t.Error("a log that Build did not make was accepted")
	}
	if err := (*Log)(nil).Notify("note", "text"); err == nil {
		t.Error("a nil log was accepted")
	}
}

func TestInvalidFindings(t *testing.T) {
	base := Finding{RuleID: "rule", Path: "src/main.go", Message: "message", Level: "warning", Line: 1}
	cases := []struct {
		name   string
		change func(*Finding)
	}{
		{"empty rule", func(f *Finding) { f.RuleID = "" }},
		{"empty message", func(f *Finding) { f.Message = "" }},
		{"severity", func(f *Finding) { f.Level = "high" }},
		{"absolute", func(f *Finding) { f.Path = "/tmp/main.go" }},
		{"windows absolute", func(f *Finding) { f.Path = `C:\src\main.go` }},
		{"escape", func(f *Finding) { f.Path = "../main.go" }},
		{"empty path", func(f *Finding) { f.Path = "" }},
		{"nul", func(f *Finding) { f.Path = "src/\x00.go" }},
		{"line zero", func(f *Finding) { f.Line = 0 }},
		{"column negative", func(f *Finding) { f.Column = -1 }},
		{"backwards lines", func(f *Finding) { f.Line = 2; f.EndLine = 1 }},
		{"backwards columns", func(f *Finding) { f.Column = 4; f.EndLine = 1; f.EndColumn = 3 }},
		{"end without start", func(f *Finding) { f.EndLine = 1; f.EndColumn = 3 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			tc.change(&f)
			if _, err := Build(Tool{Name: "lint", RootURI: "file:///checkout/"}, []Finding{f}, nil); err == nil {
				t.Fatal("accepted invalid finding")
			}
		})
	}
	for _, root := range []string{" ", "checkout/", "file:///checkout", "https://example.com/", "file:///checkout/?x=1"} {
		if _, err := Build(Tool{Name: "lint", RootURI: root}, nil, nil); err == nil {
			t.Fatalf("accepted invalid root %q", root)
		}
	}
}

func TestReportWithoutRoot(t *testing.T) {
	findings := []Finding{{RuleID: "r", Path: "src/a.go", Message: "m", Level: "note", Line: 1}}
	var out [2]string
	for i, root := range []string{"file:///home/me/checkout/", ""} {
		log, err := Build(Tool{Name: "lint", RootURI: root}, findings, nil)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := Write(&b, log); err != nil {
			t.Fatal(err)
		}
		if err := validate.Log(b.Bytes()); err != nil {
			t.Fatal(err)
		}
		out[i] = b.String()
	}
	const uri = "\n          \"uri\": \"file:///home/me/checkout/\"\n        "
	if !strings.Contains(out[0], uri) {
		t.Fatalf("the root is missing: %s", out[0])
	}
	if want := strings.Replace(out[0], uri, "", 1); out[1] != want {
		t.Errorf("without a root: %s\nwant: %s", out[1], want)
	}
}

func TestPosition(t *testing.T) {
	src := []byte("é😀\tX\r\nY\rZ\n")
	cases := []struct{ offset, line, col int }{{0, 1, 1}, {2, 1, 2}, {6, 1, 4}, {7, 1, 5}, {8, 1, 6}, {10, 2, 1}, {11, 2, 2}, {12, 3, 1}, {14, 4, 1}}
	for _, tc := range cases {
		line, col, err := Position(src, tc.offset)
		if err != nil || line != tc.line || col != tc.col {
			t.Errorf("offset %d: (%d,%d,%v), want (%d,%d)", tc.offset, line, col, err, tc.line, tc.col)
		}
	}
	for _, offset := range []int{-1, 1, 3, 4, 5, 9, 15} {
		if _, _, err := Position(src, offset); err == nil {
			t.Errorf("accepted offset %d", offset)
		}
	}
	if _, _, err := Position([]byte{0xff}, 0); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("output unavailable") }
func TestWriteFailure(t *testing.T) {
	r, _ := Build(Tool{Name: "lint", RootURI: "file:///checkout/"}, nil, nil)
	if err := Write(brokenWriter{}, r); err == nil {
		t.Fatal("discarded writer failure")
	}
}

func TestWriteNilLog(t *testing.T) {
	if err := Write(&bytes.Buffer{}, nil); err == nil {
		t.Fatal("accepted nil log")
	}
}

func TestLogMarshalJSON(t *testing.T) {
	r, err := Build(Tool{Name: "lint", RootURI: "file:///checkout/"}, []Finding{{RuleID: "r", Path: "a", Message: "a < b", Level: "note", Line: 1}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := Write(&indented, r); err != nil {
		t.Fatal(err)
	}
	// json.Marshal always escapes HTML in a Marshaler's output; the documents
	// must still be semantically equal.
	var viaMarshal, viaWrite any
	if err := json.Unmarshal(b, &viaMarshal); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(indented.Bytes(), &viaWrite); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(viaMarshal, viaWrite) {
		t.Fatalf("Marshal and Write disagree: %s", b)
	}
}

func TestPropertyTags(t *testing.T) {
	tool := Tool{Name: "lint", RootURI: "file:///checkout/"}
	for _, tc := range []struct {
		name  string
		tags  any
		want  []string
		valid bool
	}{
		{"strings", []string{"security", "perf", "security"}, []string{"perf", "security"}, true},
		{"interfaces", []any{"security", "perf", "security"}, []string{"perf", "security"}, true},
		{"empty strings", []string{}, []string{}, true},
		{"nil strings", []string(nil), []string{}, true},
		{"empty interfaces", []any{}, []string{}, true},
		{"nil interfaces", []any(nil), []string{}, true},
		{"single string", "oops", nil, false},
		{"non-string entry", []any{"security", 3}, nil, false},
		{"null entry", []any{"security", nil}, nil, false},
		{"null value", nil, nil, false},
		{"object", map[string]any{"tag": "security"}, nil, false},
		{"invalid UTF-8", []string{"\xff", "\xfe"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := json.Marshal(tc.tags)
			if err != nil {
				t.Fatal(err)
			}
			f := Finding{
				RuleID: "r", Path: "a.go", Message: "m", Level: "note", Line: 1,
				Properties: map[string]any{"tags": tc.tags, "other": map[string]any{"tags": "custom"}},
			}
			log, err := Build(tool, []Finding{f}, nil)
			if !tc.valid {
				if err == nil || !strings.Contains(err.Error(), "finding 0: properties.tags") {
					t.Fatalf("Build error = %v, want invalid properties.tags", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			after, err := json.Marshal(f.Properties["tags"])
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("Build changed caller tags: before %s, after %s (%v)", before, after, err)
			}
			var out bytes.Buffer
			if err := Write(&out, log); err != nil {
				t.Fatal(err)
			}
			if err := validate.Log(out.Bytes()); err != nil {
				t.Fatal(err)
			}
			var parsed sarifLog
			if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
				t.Fatal(err)
			}
			props := parsed.Runs[0].Results[0].Properties
			got, err := json.Marshal(props["tags"])
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("tags = %s, want %s", got, want)
			}
			if !reflect.DeepEqual(props["other"], f.Properties["other"]) {
				t.Errorf("non-reserved property changed: %#v", props["other"])
			}
		})
	}
}
