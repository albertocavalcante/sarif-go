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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ExportOptions configures an [Exporter].
type ExportOptions struct {
	// Root is the absolute native directory that finding paths are made
	// relative to. When empty, [Exporter.Add] expects paths that are already
	// slash-separated and repository-relative, and [Exporter.AddFinding] works
	// directly on SARIF findings.
	Root string
	// LineModel describes how the tool splits lines in [SourceFinding].
	// Defaults to [UniversalLines].
	LineModel LineModel
	// EvalSymlinks optionally resolves symlinks when lexical path matching
	// against Root fails (for example, filepath.EvalSymlinks). When nil, path
	// resolution is purely lexical and performs no filesystem IO.
	EvalSymlinks func(string) (string, error)
	// RequireComplete causes [Exporter.Build] to return an error if any finding
	// could not be represented as a SARIF result. Omitted suggested fixes still
	// produce notifications without failing completeness.
	RequireComplete bool
	// FixOmissionLevel sets the SARIF notification level recorded when a
	// suggested fix is omitted ("none", "note", "warning", or "error").
	// Defaults to "warning", leaving executionSuccessful true when all findings
	// were exported.
	FixOmissionLevel string
}

// SourceEdit replaces the byte span [Start, End) of a file's source snapshot
// with Text. Equal Start and End represents an insertion.
type SourceEdit struct {
	// Path optionally names another file for cross-file fixes. When empty, the
	// edit applies to the finding's own file.
	Path       string
	Start, End int
	Text       string
}

// SourceFix is a suggested fix expressed as byte-offset edits against source
// snapshots registered via [Exporter.AddSource].
type SourceFix struct {
	Description string
	Edits       []SourceEdit
}

// SourceFinding is a tool finding in the tool's own coordinates: a native file
// path (or repository-relative path when ExportOptions.Root is empty),
// one-based lines in the exporter's [LineModel], and one-based Unicode
// code-point columns (zero means unknown).
type SourceFinding struct {
	File                             string
	RuleID, Message, Level           string
	Line, Column, EndLine, EndColumn int
	Related                          []RelatedLocation
	Fixes                            []Fix
	SourceFixes                      []SourceFix
	Properties                       map[string]any
}

type exporterNotice struct {
	level string
	text  string
}

type indexedFile struct {
	relPath string     // clean repository-relative path; empty when unrepresentable
	reason  string     // why relPath is empty
	known   bool       // true when a source snapshot was provided
	index   *LineIndex // built lazily once when needed
}

// Exporter collects source snapshots, findings, and execution notices for one
// SARIF run, degrading unrepresentable coordinates, fixes, or findings per
// finding instead of failing the entire report.
//
// Each unique file snapshot is indexed at most once in O(fileSize), and
// findings are mapped and validated without repeated full-report builds,
// keeping export linear in file size and findings (plus the final result sort).
type Exporter struct {
	root             string
	resolvedRoot     string
	model            LineModel
	evalSymlinks     func(string) (string, error)
	requireComplete  bool
	fixOmissionLevel string

	sources  map[string][]byte
	files    map[string]*indexedFile
	findings []Finding
	failures []string
	omitted  []string
	notices  []exporterNotice
}

// NewExporter creates an [Exporter] for one SARIF run.
func NewExporter(opts ExportOptions) (*Exporter, error) {
	if opts.Root != "" && !filepath.IsAbs(opts.Root) {
		return nil, errors.New("checkout root must be absolute")
	}
	if opts.LineModel != UniversalLines && opts.LineModel != LFLines {
		return nil, fmt.Errorf("unsupported line model %v", opts.LineModel)
	}
	fixLevel := opts.FixOmissionLevel
	if fixLevel == "" {
		fixLevel = "warning"
	}
	if !validNotificationLevel(fixLevel) {
		return nil, fmt.Errorf("unsupported fix omission level %q", fixLevel)
	}

	resolvedRoot := opts.Root
	if opts.Root != "" && opts.EvalSymlinks != nil {
		if resolved, err := opts.EvalSymlinks(opts.Root); err == nil && resolved != "" {
			resolvedRoot = resolved
		}
	}

	return &Exporter{
		root:             opts.Root,
		resolvedRoot:     resolvedRoot,
		model:            opts.LineModel,
		evalSymlinks:     opts.EvalSymlinks,
		requireComplete:  opts.RequireComplete,
		fixOmissionLevel: fixLevel,
		sources:          make(map[string][]byte),
		files:            make(map[string]*indexedFile),
	}, nil
}

// AddSource records the exact bytes the tool analyzed for file. Call it before
// adding findings for that file. Files without a snapshot keep the tool's line
// number and omit columns and byte-offset fixes.
func (e *Exporter) AddSource(file string, content []byte) {
	e.sources[file] = bytes.Clone(content)
	if fl, ok := e.files[file]; ok {
		fl.known = true
		fl.index = nil
	}
}

// Fail records a tool execution failure (level "error"), marking the run as
// unsuccessful.
func (e *Exporter) Fail(message string) {
	if strings.TrimSpace(message) == "" {
		return
	}
	e.failures = append(e.failures, message)
}

// Notify records a tool execution notification at level ("none", "note",
// "warning", or "error"). Only "error" marks the run as unsuccessful.
func (e *Exporter) Notify(level, message string) error {
	if !validNotificationLevel(level) {
		return fmt.Errorf("unsupported notification level %q", level)
	}
	if strings.TrimSpace(message) == "" {
		return errors.New("notification text is required")
	}
	e.notices = append(e.notices, exporterNotice{level: level, text: message})
	return nil
}

// DisplayPath returns how report text should name file without leaking the
// checkout root: its clean repository-relative path when inside Root, or its
// base name otherwise.
func (e *Exporter) DisplayPath(file string) string {
	if file == "" {
		return ""
	}
	if fl := e.resolveFile(file, false); fl.relPath != "" {
		return fl.relPath
	}
	return filepath.Base(file)
}

// Omitted returns a copy of the notifications recorded for findings that could
// not be represented as SARIF results.
func (e *Exporter) Omitted() []string {
	return slices.Clone(e.omitted)
}

// Add maps and validates one [SourceFinding], degrading coordinates to coarser
// regions, omitting unrepresentable fixes with a notification, or converting an
// unrepresentable finding into an error-level tool execution notification.
func (e *Exporter) Add(f SourceFinding) {
	fl := e.resolveFile(f.File, true)
	display := fl.relPath
	if display == "" {
		display = e.DisplayPath(f.File)
	}
	where := describeLocation(display, f.Line)
	if fl.relPath == "" {
		e.omitFinding(where, f.Level, f.RuleID, f.Message, fl.reason)
		return
	}

	region, err := mapFileRegion(fl, f.Line, f.Column, f.EndLine, f.EndColumn)
	if err != nil {
		e.omitFinding(where, f.Level, f.RuleID, f.Message, err.Error())
		return
	}

	out := Finding{
		RuleID:     f.RuleID,
		Path:       fl.relPath,
		Message:    f.Message,
		Level:      f.Level,
		Line:       region.Line,
		Column:     region.Column,
		EndLine:    region.EndLine,
		EndColumn:  region.EndColumn,
		Related:    slices.Clone(f.Related),
		Properties: maps.Clone(f.Properties),
	}
	if err := validateFindingCore(&out); err != nil {
		e.omitFinding(where, f.Level, f.RuleID, f.Message, err.Error())
		return
	}

	for _, fx := range f.Fixes {
		if err := validateFix(fx); err != nil {
			e.omitFix(fl.relPath, f.Line, f.RuleID, err)
			continue
		}
		out.Fixes = append(out.Fixes, cloneFix(fx))
	}
	for _, sf := range f.SourceFixes {
		fx, err := e.convertSourceFix(fl, sf)
		if err != nil {
			e.omitFix(fl.relPath, f.Line, f.RuleID, err)
			continue
		}
		out.Fixes = append(out.Fixes, fx)
	}

	e.findings = append(e.findings, out)
}

// AddFinding validates and adds a [Finding] that is already in SARIF
// coordinates. Unrepresentable findings become error-level notifications;
// unrepresentable fixes are omitted with a notification while keeping the
// finding.
func (e *Exporter) AddFinding(f Finding) {
	where := describeLocation(f.Path, f.Line)
	if reason := UnrepresentablePath(f.Path); reason != "" {
		e.omitFinding(where, f.Level, f.RuleID, f.Message, reason)
		return
	}

	out := Finding{
		RuleID:     f.RuleID,
		Path:       f.Path,
		Message:    f.Message,
		Level:      f.Level,
		Line:       f.Line,
		Column:     f.Column,
		EndLine:    f.EndLine,
		EndColumn:  f.EndColumn,
		Related:    slices.Clone(f.Related),
		Properties: maps.Clone(f.Properties),
	}
	if err := validateFindingCore(&out); err != nil {
		e.omitFinding(where, f.Level, f.RuleID, f.Message, err.Error())
		return
	}
	for _, fx := range f.Fixes {
		if err := validateFix(fx); err != nil {
			e.omitFix(f.Path, f.Line, f.RuleID, err)
			continue
		}
		out.Fixes = append(out.Fixes, cloneFix(fx))
	}
	e.findings = append(e.findings, out)
}

// Build constructs the SARIF [Log] for tool. If RequireComplete is set and any
// finding could not be exported as a SARIF result, Build returns an error.
func (e *Exporter) Build(tool Tool) (*Log, error) {
	if e.requireComplete && len(e.omitted) > 0 {
		return nil, fmt.Errorf("incomplete SARIF: %s", strings.Join(e.omitted, "; "))
	}

	log, err := Build(tool, e.findings, e.failures)
	if err != nil {
		// Distinguish invalid Tool metadata from a finding-level rejection.
		if _, toolErr := Build(tool, nil, nil); toolErr != nil {
			return nil, toolErr
		}
		// Defensive fallback if Build adds stricter per-finding rules.
		kept := make([]Finding, 0, len(e.findings))
		failures := slices.Clone(e.failures)
		for _, f := range e.findings {
			if _, ferr := Build(tool, []Finding{f}, nil); ferr != nil {
				if e.requireComplete {
					return nil, fmt.Errorf("incomplete SARIF: %s:%d: %s: %w", f.Path, f.Line, f.RuleID, ferr)
				}
				where := describeLocation(f.Path, f.Line)
				failures = append(failures, formatOmittedFinding(where, f.Level, f.RuleID, f.Message, ferr.Error()))
				continue
			}
			kept = append(kept, f)
		}
		if log, err = Build(tool, kept, failures); err != nil {
			return nil, fmt.Errorf("building SARIF report: %w", err)
		}
	}

	for _, n := range e.notices {
		if err := log.Notify(n.level, n.text); err != nil {
			return nil, err
		}
	}
	return log, nil
}

// Write builds and serializes the SARIF report to w. If Build fails (including
// when RequireComplete rejects omitted findings), nothing is written to w.
func (e *Exporter) Write(w io.Writer, tool Tool) error {
	log, err := e.Build(tool)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := Write(&buf, log); err != nil {
		return err
	}
	_, err = w.Write(buf.Bytes())
	return err
}

func (e *Exporter) resolveFile(name string, needIndex bool) *indexedFile {
	fl, ok := e.files[name]
	if !ok {
		fl = &indexedFile{}
		fl.relPath, fl.reason = e.relative(name)
		_, fl.known = e.sources[name]
		e.files[name] = fl
	}
	if needIndex && fl.known && fl.index == nil {
		fl.index = newLineIndexOwned(e.sources[name], e.model)
	}
	return fl
}

func (e *Exporter) relative(name string) (string, string) {
	if name == "" {
		return "", "file path is empty"
	}
	if e.root == "" {
		if reason := UnrepresentablePath(name); reason != "" {
			return "", reason
		}
		return name, ""
	}
	rel, err := RelativePath(e.root, name)
	if err != nil {
		rel, err = resolveRelativeWithRoot(e.root, e.resolvedRoot, name, e.evalSymlinks, err)
	}
	if err != nil {
		return "", "file is outside checkout root"
	}
	if reason := UnrepresentablePath(rel); reason != "" {
		return "", reason
	}
	return rel, ""
}

func (e *Exporter) convertSourceFix(defaultFile *indexedFile, sf SourceFix) (Fix, error) {
	if len(sf.Edits) == 0 {
		return Fix{}, errors.New("fix must contain edits")
	}
	edits := make([]Edit, 0, len(sf.Edits))
	for _, se := range sf.Edits {
		target := defaultFile
		if se.Path != "" {
			target = e.resolveFile(se.Path, true)
		}
		if target.relPath == "" {
			return Fix{}, errors.New(target.reason)
		}
		if !target.known || target.index == nil {
			return Fix{}, errors.New("source snapshot unavailable")
		}
		edit, err := target.index.Edit(target.relPath, se.Start, se.End, se.Text)
		if err != nil {
			return Fix{}, err
		}
		edits = append(edits, edit)
	}
	fx := Fix{Description: sf.Description, Edits: edits}
	if err := validateFix(fx); err != nil {
		return Fix{}, err
	}
	return fx, nil
}

func (e *Exporter) omitFinding(where, level, ruleID, msg, reason string) {
	note := formatOmittedFinding(where, level, ruleID, msg, reason)
	e.failures = append(e.failures, note)
	e.omitted = append(e.omitted, note)
}

func (e *Exporter) omitFix(relPath string, line int, ruleID string, err error) {
	note := fmt.Sprintf("%s: suggested fix for %s omitted from SARIF: %v", describeLocation(relPath, line), ruleID, err)
	e.notices = append(e.notices, exporterNotice{level: e.fixOmissionLevel, text: note})
}

func mapFileRegion(fl *indexedFile, line, column, endLine, endColumn int) (Region, error) {
	if !fl.known || fl.index == nil {
		if line < 1 {
			return Region{}, fmt.Errorf("line %d is unknown", line)
		}
		r := Region{Line: line}
		if column < 1 && endColumn == 0 && endLine >= line {
			r.EndLine = endLine
		}
		return r, nil
	}
	return fl.index.Region(line, column, endLine, endColumn)
}

func validateFindingCore(f *Finding) error {
	if strings.TrimSpace(f.RuleID) == "" || strings.TrimSpace(f.Message) == "" {
		return errors.New("rule and message are required")
	}
	if !validNotificationLevel(f.Level) {
		return fmt.Errorf("unsupported severity %q", f.Level)
	}
	if f.Line < 1 || f.Column < 0 || f.EndLine < 0 || f.EndColumn < 0 ||
		(f.EndColumn > 0 && (f.EndLine == 0 || f.Column == 0)) ||
		(f.EndLine > 0 && f.EndLine < f.Line) ||
		(f.EndLine == f.Line && f.EndColumn > 0 && f.EndColumn <= f.Column) {
		return errors.New("invalid source region")
	}
	for _, rel := range f.Related {
		if reason := UnrepresentablePath(rel.Path); reason != "" {
			return fmt.Errorf("related location: %s", reason)
		}
		r := rel.Region
		if r.Line < 1 || r.Column < 0 || r.EndLine < 0 || r.EndColumn < 0 ||
			(r.EndLine > 0 && r.EndLine < r.Line) ||
			(r.EndColumn > 0 && (r.Column == 0 || r.EndLine == 0)) ||
			(r.EndLine == r.Line && r.EndColumn > 0 && r.EndColumn < r.Column) {
			return errors.New("related location: invalid source region")
		}
	}
	if len(f.Properties) > 0 {
		if _, err := json.Marshal(f.Properties); err != nil {
			return fmt.Errorf("invalid properties: %w", err)
		}
	}
	return nil
}

func validateFix(fx Fix) error {
	if len(fx.Edits) == 0 {
		return errors.New("fix must contain edits")
	}
	byURI := make(map[string][]Region, 1)
	for _, edit := range fx.Edits {
		if !utf8.ValidString(edit.Text) {
			return errors.New("replacement text must be valid UTF-8")
		}
		if reason := UnrepresentablePath(edit.Path); reason != "" {
			return fmt.Errorf("fix location: %s", reason)
		}
		r := edit.Region
		if r.Line < 1 || r.Column < 1 || r.EndLine < 1 || r.EndColumn < 1 {
			return errors.New("edit requires complete source region")
		}
		if r.EndLine < r.Line || (r.EndLine == r.Line && r.EndColumn < r.Column) {
			return errors.New("fix location: invalid source region")
		}
		uri := (&url.URL{Path: edit.Path}).EscapedPath()
		byURI[uri] = append(byURI[uri], r)
	}
	for _, regions := range byURI {
		if len(regions) < 2 {
			continue
		}
		slices.SortFunc(regions, func(a, b Region) int {
			return cmp.Or(
				cmp.Compare(a.Line, b.Line),
				cmp.Compare(a.Column, b.Column),
				cmp.Compare(a.EndLine, b.EndLine),
				cmp.Compare(a.EndColumn, b.EndColumn),
			)
		})
		for i := 1; i < len(regions); i++ {
			a, b := regions[i-1], regions[i]
			if a.Line == b.Line && a.Column == b.Column && a.EndLine == a.Line && a.EndColumn == a.Column {
				continue
			}
			if a.EndLine > b.Line || (a.EndLine == b.Line && a.EndColumn > b.Column) {
				return errors.New("fix contains overlapping edits")
			}
		}
	}
	return nil
}

func cloneFix(fx Fix) Fix {
	return Fix{
		Description: fx.Description,
		Edits:       slices.Clone(fx.Edits),
	}
}

func validNotificationLevel(level string) bool {
	return level == "error" || level == "warning" || level == "note" || level == "none"
}

func describeLocation(name string, line int) string {
	if name == "" {
		name = "<unknown>"
	} else if !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
		name = strconv.Quote(name)
	}
	if line > 0 {
		return fmt.Sprintf("%s:%d", name, line)
	}
	return name
}

func formatOmittedFinding(where, level, ruleID, msg, reason string) string {
	return fmt.Sprintf("%s: %s %s not exported as a SARIF result (%s): %s", where, level, ruleID, reason, msg)
}
