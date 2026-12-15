// Package sarif is a producer for SARIF 2.1.0 reports.
// Tool-specific analyzers and filesystem operations stay outside this package.
package sarif

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

type Tool struct {
	Name, Version  string
	InformationURI string
	Rules          []Rule
	// RootURI is an absolute file URI ending in '/', identifying the checkout.
	RootURI string
}

// Finding uses repository-relative paths and one-based positions. Columns are
// UTF-16 code units; zero means unknown. End positions are exclusive.
// RuleID is the analyzer's stable identifier, never its diagnostic message.
type Finding struct {
	RuleID, Path, Message, Level     string
	Line, Column, EndLine, EndColumn int
	Related                          []RelatedLocation
	Fixes                            []Fix
	Properties                       map[string]any
}

// Rule carries stable metadata shared by all results of an analyzer.
type Rule struct{ ID, Name, Description, Help, HelpURI string }

// Region uses one-based lines and UTF-16 columns, with exclusive ends.
// Equal start and end positions represent an insertion in a suggested edit.
type Region struct{ Line, Column, EndLine, EndColumn int }
type RelatedLocation struct {
	Path, Message string
	Region        Region
}
type Fix struct {
	Description string
	Edits       []Edit
}
type Edit struct {
	Path, Text string
	Region     Region
}

// Build constructs one run without IO or mutating the caller's findings.
// Failures are tool execution failures, distinct from source findings.
func Build(tool Tool, findings []Finding, failures []string) (*Log, error) {
	if strings.TrimSpace(tool.Name) == "" {
		return nil, fmt.Errorf("tool name is required")
	}
	root, err := url.Parse(tool.RootURI)
	if err != nil || root.Scheme != "file" || !strings.HasPrefix(root.Path, "/") || !strings.HasSuffix(root.Path, "/") || root.RawQuery != "" || root.Fragment != "" || root.User != nil {
		return nil, fmt.Errorf("root must be an absolute file URI ending in /")
	}
	items := slices.Clone(findings)
	ruleIDs := make(map[string]bool)
	rules := make(map[string]Rule)
	for _, rule := range tool.Rules {
		if strings.TrimSpace(rule.ID) == "" {
			return nil, fmt.Errorf("rule ID is required")
		}
		if _, ok := rules[rule.ID]; ok {
			return nil, fmt.Errorf("duplicate rule %q", rule.ID)
		}
		rules[rule.ID] = rule
		ruleIDs[rule.ID] = true
	}
	for i := range items {
		f := &items[i]
		if _, err := json.Marshal(f); err != nil {
			return nil, fmt.Errorf("finding %d: invalid properties: %w", i, err)
		}
		if strings.TrimSpace(f.RuleID) == "" || strings.TrimSpace(f.Message) == "" {
			return nil, fmt.Errorf("finding %d: rule and message are required", i)
		}
		if f.Level != "error" && f.Level != "warning" && f.Level != "note" && f.Level != "none" {
			return nil, fmt.Errorf("finding %d: unsupported severity %q", i, f.Level)
		}
		f.Path = strings.ReplaceAll(f.Path, "\\", "/")
		f.Path = path.Clean(f.Path)
		if f.Path == "." || f.Path == ".." || strings.HasPrefix(f.Path, "../") || strings.HasPrefix(f.Path, "/") || strings.Contains(f.Path, ":") || strings.ContainsRune(f.Path, 0) || !utf8.ValidString(f.Path) {
			return nil, fmt.Errorf("finding %d: path must be repository-relative", i)
		}
		if f.Line < 1 || f.Column < 0 || f.EndLine < 0 || f.EndColumn < 0 || (f.EndColumn > 0 && (f.EndLine == 0 || f.Column == 0)) || (f.EndLine > 0 && f.EndLine < f.Line) || (f.EndLine == f.Line && f.EndColumn > 0 && f.EndColumn <= f.Column) {
			return nil, fmt.Errorf("finding %d: invalid source region", i)
		}
		ruleIDs[f.RuleID] = true
	}
	slices.SortFunc(items, func(a, b Finding) int {
		order := cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Message, b.Message), cmp.Compare(a.Level, b.Level), cmp.Compare(a.EndLine, b.EndLine), cmp.Compare(a.EndColumn, b.EndColumn))
		if order != 0 {
			return order
		}
		left, _ := json.Marshal(a)
		right, _ := json.Marshal(b)
		return bytes.Compare(left, right)
	})
	run := Run{
		OriginalURIBaseIDs: map[string]ArtifactLocation{"%SRCROOT%": {URI: tool.RootURI}},
		ColumnKind:         "utf16CodeUnits",
		NewlineSequences:   []string{"\r\n", "\r", "\n"},
		Results:            []Result{},
		Tool: RunTool{Driver: ToolComponent{
			Name: tool.Name, Version: tool.Version, InformationURI: tool.InformationURI,
		}},
	}
	invocation := Invocation{ExecutionSuccessful: len(failures) == 0}
	for _, failure := range slices.Sorted(slices.Values(failures)) {
		invocation.ToolExecutionNotifications = append(invocation.ToolExecutionNotifications, Notification{Level: "error", Message: Message{Text: failure}})
	}
	run.Invocations = []Invocation{invocation}
	ids := make([]string, 0, len(ruleIDs))
	for id := range ruleIDs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	ruleIndex := make(map[string]int, len(ids))
	for i, id := range ids {
		ruleIndex[id] = i
		metadata := rules[id]
		r := ReportingDescriptor{ID: id, Name: metadata.Name, HelpURI: metadata.HelpURI}
		if metadata.Description != "" {
			r.ShortDescription = &MultiformatMessageString{Text: metadata.Description}
		}
		if metadata.Help != "" {
			r.Help = &MultiformatMessageString{Text: metadata.Help}
		}
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, r)
	}
	for _, f := range items {
		uri := (&url.URL{Path: f.Path}).EscapedPath()
		index := ruleIndex[f.RuleID]
		result := Result{
			Level:     f.Level,
			Locations: []Location{{PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: uri, URIBaseID: "%SRCROOT%"}, Region: sourceRegion(Region{f.Line, f.Column, f.EndLine, f.EndColumn})}}},
			Message:   Message{Text: f.Message},
			RuleID:    f.RuleID,
			RuleIndex: &index,
		}
		for i, related := range f.Related {
			loc, err := makeLocation(related.Path, related.Region)
			if err != nil {
				return nil, fmt.Errorf("related location: %w", err)
			}
			id := i + 1
			loc.ID = &id
			loc.Message = &Message{Text: related.Message}
			result.RelatedLocations = append(result.RelatedLocations, loc)
		}
		for _, fix := range f.Fixes {
			if len(fix.Edits) == 0 {
				return nil, fmt.Errorf("fix must contain edits")
			}
			changes := map[string]*ArtifactChange{}
			for _, edit := range fix.Edits {
				if !utf8.ValidString(edit.Text) {
					return nil, fmt.Errorf("replacement text must be valid UTF-8")
				}
				loc, err := makeLocation(edit.Path, edit.Region)
				if err != nil {
					return nil, fmt.Errorf("fix location: %w", err)
				}
				if edit.Region.Column < 1 || edit.Region.EndLine < 1 || edit.Region.EndColumn < 1 {
					return nil, fmt.Errorf("edit requires complete source region")
				}
				key := loc.PhysicalLocation.ArtifactLocation.URI
				if changes[key] == nil {
					changes[key] = &ArtifactChange{ArtifactLocation: loc.PhysicalLocation.ArtifactLocation}
				}
				changes[key].Replacements = append(changes[key].Replacements, Replacement{DeletedRegion: *loc.PhysicalLocation.Region, InsertedContent: &ArtifactContent{Text: edit.Text}})
			}
			value := ResultFix{Description: Message{Text: fix.Description}, ArtifactChanges: []ArtifactChange{}}
			keys := make([]string, 0, len(changes))
			for key := range changes {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				replacements := changes[key].Replacements
				slices.SortStableFunc(replacements, func(a, b Replacement) int {
					return cmp.Or(cmp.Compare(a.DeletedRegion.StartLine, b.DeletedRegion.StartLine), cmp.Compare(a.DeletedRegion.StartColumn, b.DeletedRegion.StartColumn), cmp.Compare(a.DeletedRegion.EndLine, b.DeletedRegion.EndLine), cmp.Compare(a.DeletedRegion.EndColumn, b.DeletedRegion.EndColumn))
				})
				merged := make([]Replacement, 0, len(replacements))
				for _, current := range replacements {
					if len(merged) > 0 {
						previous := merged[len(merged)-1]
						a, b := previous.DeletedRegion, current.DeletedRegion
						if a.StartLine == b.StartLine && a.StartColumn == b.StartColumn && a.EndLine == a.StartLine && a.EndColumn == a.StartColumn {
							current.InsertedContent = &ArtifactContent{Text: previous.InsertedContent.Text + current.InsertedContent.Text}
							merged[len(merged)-1] = current
							continue
						}
						if a.EndLine > b.StartLine || (a.EndLine == b.StartLine && a.EndColumn > b.StartColumn) {
							return nil, fmt.Errorf("fix contains overlapping edits")
						}
					}
					merged = append(merged, current)
				}
				changes[key].Replacements = merged
				value.ArtifactChanges = append(value.ArtifactChanges, *changes[key])
			}
			result.Fixes = append(result.Fixes, value)
		}
		if len(f.Properties) > 0 {
			result.Properties = maps.Clone(f.Properties)
		}
		run.Results = append(run.Results, result)
	}
	return &Log{Schema: SchemaURI, Version: Version, Runs: []Run{run}}, nil
}

func sourceRegion(r Region) *SourceRegion {
	return &SourceRegion{StartLine: r.Line, StartColumn: r.Column, EndLine: r.EndLine, EndColumn: r.EndColumn}
}

func makeLocation(file string, r Region) (Location, error) {
	file = strings.ReplaceAll(file, "\\", "/")
	file = path.Clean(file)
	if file == "." || file == ".." || strings.HasPrefix(file, "../") || strings.HasPrefix(file, "/") || strings.Contains(file, ":") || strings.ContainsRune(file, 0) || !utf8.ValidString(file) {
		return Location{}, fmt.Errorf("path must be repository-relative: %q", file)
	}
	if r.Line < 1 || r.Column < 0 || r.EndLine < 0 || r.EndColumn < 0 || (r.EndLine > 0 && r.EndLine < r.Line) || (r.EndColumn > 0 && (r.Column == 0 || r.EndLine == 0)) || (r.EndLine == r.Line && r.EndColumn > 0 && r.EndColumn < r.Column) {
		return Location{}, fmt.Errorf("invalid source region")
	}
	uri := (&url.URL{Path: file}).EscapedPath()
	return Location{PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: uri, URIBaseID: "%SRCROOT%"}, Region: sourceRegion(r)}}, nil
}

// Write propagates output failures. Schema validation is explicit, in the
// separate validate package, so consumers choose when to pay its cost.
// Text is written as UTF-8 without HTML escaping.
func Write(w io.Writer, log *Log) error {
	if log == nil {
		return errors.New("nil log")
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}

// Position converts a byte offset to one-based SARIF UTF-16 coordinates.
// It rejects offsets inside UTF-8 characters and CRLF terminators.
func Position(source []byte, offset int) (line, column int, err error) {
	index, err := NewSource(source)
	if err != nil {
		return 0, 0, err
	}
	return index.At(offset)
}
