package sarif

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"
)

// LineModel describes how a tool splits source text into lines.
type LineModel int

const (
	// UniversalLines treats "\r\n", "\r", and "\n" as one line break each,
	// matching SARIF's newlineSequences (for example, go.starlark.net).
	UniversalLines LineModel = iota
	// LFLines splits lines on '\n' only and counts '\r' as an ordinary
	// character (for example, buildtools or go/token).
	LFLines
)

// String returns a human-readable name for the line model.
func (m LineModel) String() string {
	switch m {
	case UniversalLines:
		return "universal"
	case LFLines:
		return "lf"
	default:
		return fmt.Sprintf("LineModel(%d)", int(m))
	}
}

// LineStarts returns the byte offset where each one-based line begins in
// content under model. The returned slice always starts with 0 and its length
// is the line count under model. It operates on raw bytes and does not require
// valid UTF-8.
func LineStarts(content []byte, model LineModel) []int {
	starts := []int{0}
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case '\n':
			starts = append(starts, i+1)
		case '\r':
			if model != LFLines {
				if i+1 < len(content) && content[i+1] == '\n' {
					i++
				}
				starts = append(starts, i+1)
			}
		}
	}
	return starts
}

// LineIndex indexes an immutable source snapshot under a tool's [LineModel]
// and maps tool coordinates onto SARIF's universal line breaks and UTF-16
// code-unit columns.
//
// Unlike [Source], [NewLineIndex] accepts arbitrary bytes: non-UTF-8 snapshots
// preserve accurate SARIF line numbering and degrade column and edit operations
// cleanly rather than failing index construction.
type LineIndex struct {
	content     []byte
	model       LineModel
	starts      []int   // byte offsets of line starts in the tool's LineModel
	sarifStarts []int   // byte offsets of line starts under SARIF universal breaks
	source      *Source // non-nil when content is valid UTF-8
}

// NewLineIndex indexes content under model in a single linear pass over the
// bytes. It copies content so subsequent mutations by the caller do not affect
// the index.
func NewLineIndex(content []byte, model LineModel) *LineIndex {
	return newLineIndexOwned(bytes.Clone(content), model)
}

func newLineIndexOwned(content []byte, model LineModel) *LineIndex {
	sarifStarts := []int{0}
	sarifEnds := make([]int, 0, 1)
	hasLoneCR := false
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case '\r':
			sarifEnds = append(sarifEnds, i)
			if i+1 < len(content) && content[i+1] == '\n' {
				i++
			} else {
				hasLoneCR = true
			}
			sarifStarts = append(sarifStarts, i+1)
		case '\n':
			sarifEnds = append(sarifEnds, i)
			sarifStarts = append(sarifStarts, i+1)
		}
	}
	sarifEnds = append(sarifEnds, len(content))

	starts := sarifStarts
	if model == LFLines && hasLoneCR {
		starts = LineStarts(content, LFLines)
	}

	idx := &LineIndex{
		content:     content,
		model:       model,
		starts:      starts,
		sarifStarts: sarifStarts,
	}
	if utf8.Valid(content) {
		idx.source = &Source{
			text:   string(content),
			starts: sarifStarts,
			ends:   sarifEnds,
		}
	}
	return idx
}

// Model reports the [LineModel] used to interpret tool line numbers.
func (idx *LineIndex) Model() LineModel { return idx.model }

// LineCount reports the number of lines in the tool's [LineModel] (at least 1).
func (idx *LineIndex) LineCount() int { return len(idx.starts) }

// ValidUTF8 reports whether the indexed snapshot is valid UTF-8.
func (idx *LineIndex) ValidUTF8() bool { return idx.source != nil }

// Source returns the underlying UTF-8 [Source] index, or nil if the snapshot is
// not valid UTF-8.
func (idx *LineIndex) Source() *Source { return idx.source }

// lineEnd returns the byte offset where the tool's one-based line ends,
// excluding its line terminator (including the '\r' of a CRLF pair).
func (idx *LineIndex) lineEnd(line int) int {
	if line < len(idx.starts) {
		end := idx.starts[line] - 1
		if end > idx.starts[line-1] && idx.content[end] == '\n' && idx.content[end-1] == '\r' {
			end--
		}
		return end
	}
	return len(idx.content)
}

// Offset converts a one-based tool position (line in the tool's [LineModel] and
// one-based Unicode code-point column) to a byte offset in the snapshot.
func (idx *LineIndex) Offset(line, column int) (int, error) {
	if line < 1 || line > len(idx.starts) {
		return 0, fmt.Errorf("line %d is outside the file", line)
	}
	if column < 1 {
		return 0, fmt.Errorf("column %d is outside line %d", column, line)
	}
	at, end := idx.starts[line-1], idx.lineEnd(line)
	for n := 1; n < column; n++ {
		if at >= end {
			return 0, fmt.Errorf("column %d is outside line %d", column, line)
		}
		_, size := utf8.DecodeRune(idx.content[at:end])
		at += size
	}
	return at, nil
}

// SARIFLine returns the one-based SARIF line ("\r\n", "\r", and "\n" breaks)
// containing byte offset. It works on non-UTF-8 snapshots in O(log lines).
func (idx *LineIndex) SARIFLine(offset int) (int, error) {
	if offset < 0 || offset > len(idx.content) {
		return 0, fmt.Errorf("byte offset %d is outside source", offset)
	}
	return idx.sarifLineUnchecked(offset), nil
}

func (idx *LineIndex) sarifLineUnchecked(offset int) int {
	return sort.Search(len(idx.sarifStarts), func(i int) bool {
		return idx.sarifStarts[i] > offset
	})
}

// Region maps a tool range (one-based lines in the index's [LineModel] and
// one-based Unicode code-point columns, zero meaning unknown) onto SARIF
// coordinates (universal line breaks and UTF-16 code-unit columns).
//
// Region degrades gracefully whenever a coarser valid region can be produced:
//   - If the end position is zero, out of range, or not after the start, the
//     end is omitted.
//   - If the start column is zero, out of range, or the snapshot is not valid
//     UTF-8, it returns a line-only [Region] with SARIF universal line numbers.
//   - It returns an error only if line is outside [1, LineCount()].
func (idx *LineIndex) Region(line, column, endLine, endColumn int) (Region, error) {
	if line < 1 || line > len(idx.starts) {
		return Region{}, fmt.Errorf("line %d is outside the file", line)
	}
	lineOnly := func() Region {
		r := Region{Line: idx.sarifLineUnchecked(idx.starts[line-1])}
		if column < 1 && endLine > 0 && endColumn == 0 && endLine <= len(idx.starts) {
			if el := idx.sarifLineUnchecked(idx.starts[endLine-1]); el >= r.Line {
				r.EndLine = el
			}
		}
		return r
	}
	if idx.source == nil || column < 1 {
		return lineOnly(), nil
	}
	start, err := idx.Offset(line, column)
	if err != nil {
		return lineOnly(), nil
	}
	l, c, err := idx.source.At(start)
	if err != nil {
		return lineOnly(), nil
	}
	out := Region{Line: l, Column: c}
	switch {
	case endLine > 0 && endColumn > 0:
		if end, err := idx.Offset(endLine, endColumn); err == nil {
			if el, ec, err := idx.source.At(end); err == nil && (el > l || (el == l && ec > c)) {
				out.EndLine = el
				out.EndColumn = ec
			}
		}
	case endLine > 0 && endColumn == 0 && endLine <= len(idx.starts):
		if el := idx.sarifLineUnchecked(idx.starts[endLine-1]); el >= l {
			out.EndLine = el
		}
	}
	return out, nil
}

// Edit converts a byte span [start, end) and replacement text into a SARIF
// [Edit] for repository-relative path. It returns an error if path is
// unrepresentable, the snapshot or text is not valid UTF-8, or the byte span
// is out of bounds, backwards, or splits a UTF-8 rune or CRLF terminator.
func (idx *LineIndex) Edit(path string, start, end int, text string) (Edit, error) {
	if reason := UnrepresentablePath(path); reason != "" {
		return Edit{}, errors.New(reason)
	}
	if idx.source == nil {
		return Edit{}, errors.New("source is not valid UTF-8")
	}
	if !utf8.ValidString(text) {
		return Edit{}, errors.New("replacement text is not valid UTF-8")
	}
	region, err := idx.source.Region(start, end)
	if err != nil {
		return Edit{}, err
	}
	return Edit{Path: path, Region: region, Text: text}, nil
}
