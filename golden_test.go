package sarif

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/albertocavalcante/sarif-go/validate"
)

func render(t *testing.T, c oracleCase) []byte {
	t.Helper()
	log, err := Build(c.tool, c.findings, c.failures)
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	var out bytes.Buffer
	if err := Write(&out, log); err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	return out.Bytes()
}

// TestGolden pins Write's exact bytes. The goldens are the v0.1.0 output with
// SARIF-default properties removed and reserved tags normalized by
// testdata/normalize.jq.
func TestGolden(t *testing.T) {
	cases := oracleCases()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := render(t, c)
			want, err := os.ReadFile(filepath.Join("testdata", "golden", c.name+".sarif.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("output differs from golden\n got: %s\nwant: %s", got, want)
			}
			if err := validate.Log(want); err != nil {
				t.Fatalf("golden fails the SARIF 2.1.0 schema: %v", err)
			}
		})
	}
	for _, dir := range []string{"golden", "v0.1.0"} {
		files, err := filepath.Glob(filepath.Join("testdata", dir, "*.sarif.json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != len(cases) {
			t.Errorf("testdata/%s has %d files for %d cases", dir, len(files), len(cases))
		}
	}
}

// defaultValue reports whether key:value equals a SARIF 2.1.0 default that
// v0.1.0 wrote explicitly. It is an independent Go implementation of the rules
// in testdata/normalize.jq.
func defaultValue(key string, value any) bool {
	switch key {
	case "index", "byteOffset", "charOffset", "id", "rank":
		if n, ok := value.(float64); ok && n == -1 {
			return true
		}
	case "kind":
		if value == "fail" {
			return true
		}
	case "language":
		if value == "en-US" {
			return true
		}
	case "isComprehensive":
		if value == false {
			return true
		}
	case "contents":
		if reflect.DeepEqual(value, []any{"localizedData", "nonLocalizedData"}) {
			return true
		}
	case "properties":
		if m, ok := value.(map[string]any); ok && len(m) == 0 {
			return true
		}
	}
	// Like jq, a named key that is not at its default still drops an empty
	// array, except for the always-serialized results and rules.
	a, ok := value.([]any)
	return ok && len(a) == 0 && key != "results" && key != "rules"
}

func normalize(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			if defaultValue(key, item) {
				continue
			}
			if key == "properties" {
				// Only the reserved SARIF tag set is canonicalized; other
				// property data, including nested "tags" keys, stays as is.
				bag := maps.Clone(item.(map[string]any))
				if tags, ok := bag["tags"].([]any); ok {
					sorted := slices.Clone(tags)
					slices.SortFunc(sorted, func(a, b any) int {
						return strings.Compare(a.(string), b.(string))
					})
					bag["tags"] = slices.Compact(sorted)
				}
				out[key] = bag
				continue
			}
			out[key] = normalize(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalize(item)
		}
		return out
	}
	return value
}

// TestSemanticEquivalenceWithV010 compares the raw v0.1.0 output, normalized in
// Go, with the new output decoded, for every case.
func TestSemanticEquivalenceWithV010(t *testing.T) {
	for _, c := range oracleCases() {
		t.Run(c.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "v0.1.0", c.name+".sarif.json"))
			if err != nil {
				t.Fatal(err)
			}
			var old, now any
			if err := json.Unmarshal(raw, &old); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(render(t, c), &now); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(normalize(old), now) {
				t.Fatal("new output is not semantically equal to normalized v0.1.0 output")
			}
		})
	}
}

// TestNoDefaultNoise asserts that no schema object outside property bags carries
// a SARIF default, for every case.
func TestNoDefaultNoise(t *testing.T) {
	for _, c := range oracleCases() {
		var doc any
		if err := json.Unmarshal(render(t, c), &doc); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(normalize(doc), doc) {
			t.Errorf("%s: output contains default-valued properties", c.name)
		}
	}
}

func TestRequiredPropertiesSurvive(t *testing.T) {
	out := string(render(t, oracleCase{tool: Tool{Name: "t", RootURI: "file:///r/"}, failures: []string{"x"}}))
	for _, want := range []string{`"executionSuccessful": false`, `"results": []`, `"rules": []`, `"version": "2.1.0"`, `"name": "t"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
	out = string(render(t, oracleCase{tool: Tool{Name: "t", RootURI: "file:///r/"}, findings: []Finding{{RuleID: "r", Path: "a", Message: "m", Level: "note", Line: 1}}}))
	if !strings.Contains(out, `"ruleIndex": 0`) {
		t.Errorf("ruleIndex 0 missing: %s", out)
	}
}

func TestCaseNamesUnique(t *testing.T) {
	var names []string
	for _, c := range oracleCases() {
		names = append(names, c.name)
	}
	slices.Sort(names)
	if len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Fatal("duplicate case name")
	}
}
