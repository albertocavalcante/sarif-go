package sarif

import (
	"bytes"
	"encoding/json"
)

// schemaURI is the JSON Schema that describes SARIF 2.1.0 logs.
const schemaURI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

// sarifVersion is the SARIF version written to every log.
const sarifVersion = "2.1.0"

// The types below are unexported on purpose: callers see only the opaque Log.
// They model exactly the subset of SARIF 2.1.0 that this package
// emits. Properties equal to a SARIF default are omitted from the JSON, and
// properties the specification requires are always present. Field order is
// the serialization order.

// sarifLog is the root object of a SARIF 2.1.0 document.
type sarifLog struct {
	Schema  string `json:"$schema,omitempty"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

// run describes one invocation of one tool. Results is always serialized, as an
// empty array when nothing was found.
type run struct {
	OriginalURIBaseIDs map[string]artifactLocation `json:"originalUriBaseIds,omitempty"`
	ColumnKind         string                      `json:"columnKind,omitempty"`
	Invocations        []invocation                `json:"invocations,omitempty"`
	NewlineSequences   []string                    `json:"newlineSequences,omitempty"`
	Results            []result                    `json:"results"`
	Tool               tool                        `json:"tool"`
}

// tool is the SARIF "tool" object.
type tool struct {
	Driver toolComponent `json:"driver"`
}

// toolComponent describes the analyzer. Rules is always serialized.
type toolComponent struct {
	InformationURI string                `json:"informationUri,omitempty"`
	Name           string                `json:"name"`
	Rules          []reportingDescriptor `json:"rules"`
	Version        string                `json:"version,omitempty"`
}

// reportingDescriptor describes one rule.
type reportingDescriptor struct {
	Help             *multiformatMessageString `json:"help,omitempty"`
	HelpURI          string                    `json:"helpUri,omitempty"`
	ID               string                    `json:"id"`
	Name             string                    `json:"name,omitempty"`
	ShortDescription *multiformatMessageString `json:"shortDescription,omitempty"`
}

// multiformatMessageString carries plain text.
type multiformatMessageString struct {
	Text string `json:"text"`
}

// invocation records whether the tool ran to completion.
type invocation struct {
	ExecutionSuccessful        bool           `json:"executionSuccessful"`
	ToolExecutionNotifications []notification `json:"toolExecutionNotifications,omitempty"`
}

// notification reports a condition raised while the tool ran.
type notification struct {
	Level   string  `json:"level,omitempty"`
	Message message `json:"message"`
}

// message is a plain-text message.
type message struct {
	Text string `json:"text"`
}

// result is one finding.
type result struct {
	Fixes            []fix          `json:"fixes,omitempty"`
	Level            string         `json:"level,omitempty"`
	Locations        []location     `json:"locations,omitempty"`
	Message          message        `json:"message"`
	Properties       map[string]any `json:"properties,omitempty"`
	RelatedLocations []location     `json:"relatedLocations,omitempty"`
	RuleID           string         `json:"ruleId"`
	// RuleIndex is a pointer so that index 0 is serialized.
	RuleIndex *int `json:"ruleIndex,omitempty"`
}

// location is a place in an artifact.
type location struct {
	// ID is a pointer so that an unset identifier is omitted.
	ID               *int             `json:"id,omitempty"`
	Message          *message         `json:"message,omitempty"`
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

// physicalLocation names an artifact and a region inside it.
type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

// artifactLocation is a URI, optionally relative to a base from
// run.OriginalURIBaseIDs.
type artifactLocation struct {
	URI       string `json:"uri,omitempty"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// region is the SARIF "region" object: one-based lines and columns, with
// the end exclusive. Zero values are omitted.
type region struct {
	EndColumn   int `json:"endColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
	StartLine   int `json:"startLine,omitempty"`
}

// fix is a suggested fix for a result.
type fix struct {
	ArtifactChanges []artifactChange `json:"artifactChanges"`
	Description     message          `json:"description"`
}

// artifactChange groups the replacements for one artifact.
type artifactChange struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Replacements     []replacement    `json:"replacements"`
}

// replacement deletes a region and inserts content in its place.
type replacement struct {
	DeletedRegion   region           `json:"deletedRegion"`
	InsertedContent *artifactContent `json:"insertedContent,omitempty"`
}

// artifactContent is inserted text.
type artifactContent struct {
	Text string `json:"text"`
}

// Log is a SARIF 2.1.0 document produced by Build. Its model is internal:
// serialize it with Write or json.Marshal, and check the output with
// validate.Log.
type Log struct{ doc sarifLog }

// MarshalJSON writes the log as compact JSON. json.Marshal re-escapes HTML
// characters in the result; Write does not.
func (l Log) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l.doc); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
