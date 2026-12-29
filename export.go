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
	// It is optional: it tells every reader of the report where the checkout was,
	// often with a user name. Without it, paths stay relative to "%SRCROOT%" and the
	// reader has to know the directory.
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
// Failures are tool execution failures, distinct from source findings. Use
// [Log.Notify] for a message that does not make the run a failure.
func Build(meta Tool, findings []Finding, failures []string) (*Log, error) {
	if strings.TrimSpace(meta.Name) == "" {
		return nil, fmt.Errorf("tool name is required")
	}
	root, err := url.Parse(meta.RootURI)
	if meta.RootURI != "" && (err != nil || root.Scheme != "file" || !strings.HasPrefix(root.Path, "/") || !strings.HasSuffix(root.Path, "/") || root.RawQuery != "" || root.Fragment != "" || root.User != nil) {
		return nil, fmt.Errorf("root must be an absolute file URI ending in /")
	}
	items := slices.Clone(findings)
	ruleIDs := make(map[string]bool)
	rules := make(map[string]Rule)
	for _, rule := range meta.Rules {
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
		if value, ok := f.Properties["tags"]; ok {
			tags, err := propertyTags(value)
			if err != nil {
				return nil, fmt.Errorf("finding %d: %w", i, err)
			}
			f.Properties = maps.Clone(f.Properties)
			f.Properties["tags"] = tags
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
	rn := run{
		OriginalURIBaseIDs: map[string]artifactLocation{"%SRCROOT%": {URI: meta.RootURI}},
		ColumnKind:         "utf16CodeUnits",
		NewlineSequences:   []string{"\r\n", "\r", "\n"},
		Results:            []result{},
		Tool: tool{Driver: toolComponent{
			Name: meta.Name, Version: meta.Version, InformationURI: meta.InformationURI,
			Rules: []reportingDescriptor{},
		}},
	}
	inv := invocation{ExecutionSuccessful: len(failures) == 0}
	for _, failure := range slices.Sorted(slices.Values(failures)) {
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, notification{Level: "error", Message: message{Text: failure}})
	}
	rn.Invocations = []invocation{inv}
	ids := make([]string, 0, len(ruleIDs))
	for id := range ruleIDs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	ruleIndex := make(map[string]int, len(ids))
	for i, id := range ids {
		ruleIndex[id] = i
		metadata := rules[id]
		r := reportingDescriptor{ID: id, Name: metadata.Name, HelpURI: metadata.HelpURI}
		if metadata.Description != "" {
			r.ShortDescription = &multiformatMessageString{Text: metadata.Description}
		}
		if metadata.Help != "" {
			r.Help = &multiformatMessageString{Text: metadata.Help}
		}
		rn.Tool.Driver.Rules = append(rn.Tool.Driver.Rules, r)
	}
	for _, f := range items {
		uri := (&url.URL{Path: f.Path}).EscapedPath()
		index := ruleIndex[f.RuleID]
		res := result{
			Level:     f.Level,
			Locations: []location{{PhysicalLocation: physicalLocation{ArtifactLocation: artifactLocation{URI: uri, URIBaseID: "%SRCROOT%"}, Region: sourceRegion(Region{f.Line, f.Column, f.EndLine, f.EndColumn})}}},
			Message:   message{Text: f.Message},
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
			loc.Message = &message{Text: related.Message}
			res.RelatedLocations = append(res.RelatedLocations, loc)
		}
		for _, fx := range f.Fixes {
			if len(fx.Edits) == 0 {
				return nil, fmt.Errorf("fix must contain edits")
			}
			changes := map[string]*artifactChange{}
			for _, edit := range fx.Edits {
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
					changes[key] = &artifactChange{ArtifactLocation: loc.PhysicalLocation.ArtifactLocation}
				}
				changes[key].Replacements = append(changes[key].Replacements, replacement{DeletedRegion: *loc.PhysicalLocation.Region, InsertedContent: &artifactContent{Text: edit.Text}})
			}
			value := fix{Description: message{Text: fx.Description}, ArtifactChanges: []artifactChange{}}
			keys := make([]string, 0, len(changes))
			for key := range changes {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				replacements := changes[key].Replacements
				slices.SortStableFunc(replacements, func(a, b replacement) int {
					return cmp.Or(cmp.Compare(a.DeletedRegion.StartLine, b.DeletedRegion.StartLine), cmp.Compare(a.DeletedRegion.StartColumn, b.DeletedRegion.StartColumn), cmp.Compare(a.DeletedRegion.EndLine, b.DeletedRegion.EndLine), cmp.Compare(a.DeletedRegion.EndColumn, b.DeletedRegion.EndColumn))
				})
				merged := make([]replacement, 0, len(replacements))
				for _, current := range replacements {
					if len(merged) > 0 {
						previous := merged[len(merged)-1]
						a, b := previous.DeletedRegion, current.DeletedRegion
						if a.StartLine == b.StartLine && a.StartColumn == b.StartColumn && a.EndLine == a.StartLine && a.EndColumn == a.StartColumn {
							current.InsertedContent = &artifactContent{Text: previous.InsertedContent.Text + current.InsertedContent.Text}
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
			res.Fixes = append(res.Fixes, value)
		}
		if len(f.Properties) > 0 {
			res.Properties = maps.Clone(f.Properties)
		}
		rn.Results = append(rn.Results, res)
	}
	return &Log{doc: sarifLog{Schema: schemaURI, Version: sarifVersion, Runs: []run{rn}}}, nil
}

// Notify adds a message about the run itself, after the failures given to Build and in
// the order of the calls. Level is "none", "note", "warning" or "error". An error marks
// the run as unsuccessful, as a failure does; the other levels leave it as it is.
func (l *Log) Notify(level, text string) error {
	if l == nil || len(l.doc.Runs) == 0 {
		return errors.New("log was not made by Build")
	}
	if level != "error" && level != "warning" && level != "note" && level != "none" {
		return fmt.Errorf("unsupported notification level %q", level)
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("notification text is required")
	}
	inv := &l.doc.Runs[0].Invocations[0]
	inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, notification{Level: level, Message: message{Text: text}})
	inv.ExecutionSuccessful = inv.ExecutionSuccessful && level != "error"
	return nil
}

// propertyTags normalizes the reserved SARIF property bag key without
// changing the caller's slice. Nil slices represent an empty tag set.
func propertyTags(value any) ([]string, error) {
	var tags []string
	switch v := value.(type) {
	case []string:
		tags = make([]string, len(v))
		copy(tags, v)
	case []any:
		tags = make([]string, len(v))
		for i, item := range v {
			tag, ok := item.(string)
			if !ok {
				return nil, errors.New("properties.tags must be an array of strings")
			}
			tags[i] = tag
		}
	default:
		return nil, errors.New("properties.tags must be an array of strings")
	}
	for _, tag := range tags {
		if !utf8.ValidString(tag) {
			return nil, errors.New("properties.tags must contain valid UTF-8")
		}
	}
	slices.Sort(tags)
	return slices.Compact(tags), nil
}

func sourceRegion(r Region) *region {
	return &region{StartLine: r.Line, StartColumn: r.Column, EndLine: r.EndLine, EndColumn: r.EndColumn}
}

func makeLocation(file string, r Region) (location, error) {
	file = strings.ReplaceAll(file, "\\", "/")
	file = path.Clean(file)
	if file == "." || file == ".." || strings.HasPrefix(file, "../") || strings.HasPrefix(file, "/") || strings.Contains(file, ":") || strings.ContainsRune(file, 0) || !utf8.ValidString(file) {
		return location{}, fmt.Errorf("path must be repository-relative: %q", file)
	}
	if r.Line < 1 || r.Column < 0 || r.EndLine < 0 || r.EndColumn < 0 || (r.EndLine > 0 && r.EndLine < r.Line) || (r.EndColumn > 0 && (r.Column == 0 || r.EndLine == 0)) || (r.EndLine == r.Line && r.EndColumn > 0 && r.EndColumn < r.Column) {
		return location{}, fmt.Errorf("invalid source region")
	}
	uri := (&url.URL{Path: file}).EscapedPath()
	return location{PhysicalLocation: physicalLocation{ArtifactLocation: artifactLocation{URI: uri, URIBaseID: "%SRCROOT%"}, Region: sourceRegion(r)}}, nil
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
	return enc.Encode(log.doc)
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
