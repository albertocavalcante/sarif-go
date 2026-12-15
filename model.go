package sarif

// SchemaURI is the JSON Schema that describes SARIF 2.1.0 logs.
const SchemaURI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

// Version is the SARIF version written to every log.
const Version = "2.1.0"

// The types below model exactly the subset of SARIF 2.1.0 that this package
// emits. Properties equal to a SARIF default are omitted from the JSON, and
// properties the specification requires are always present. Field order is
// the serialization order.

// Log is the root object of a SARIF 2.1.0 document.
type Log struct {
	Schema  string `json:"$schema,omitempty"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run describes one invocation of one tool. Results is always serialized, as an
// empty array when nothing was found.
type Run struct {
	OriginalURIBaseIDs map[string]ArtifactLocation `json:"originalUriBaseIds,omitempty"`
	ColumnKind         string                      `json:"columnKind,omitempty"`
	Invocations        []Invocation                `json:"invocations,omitempty"`
	NewlineSequences   []string                    `json:"newlineSequences,omitempty"`
	Results            []Result                    `json:"results"`
	Tool               RunTool                     `json:"tool"`
}

// RunTool is the SARIF "tool" object.
type RunTool struct {
	Driver ToolComponent `json:"driver"`
}

// ToolComponent describes the analyzer.
type ToolComponent struct {
	InformationURI string                `json:"informationUri,omitempty"`
	Name           string                `json:"name"`
	Rules          []ReportingDescriptor `json:"rules,omitempty"`
	Version        string                `json:"version,omitempty"`
}

// ReportingDescriptor describes one rule.
type ReportingDescriptor struct {
	Help             *MultiformatMessageString `json:"help,omitempty"`
	HelpURI          string                    `json:"helpUri,omitempty"`
	ID               string                    `json:"id"`
	Name             string                    `json:"name,omitempty"`
	ShortDescription *MultiformatMessageString `json:"shortDescription,omitempty"`
}

// MultiformatMessageString carries plain text.
type MultiformatMessageString struct {
	Text string `json:"text"`
}

// Invocation records whether the tool ran to completion.
type Invocation struct {
	ExecutionSuccessful        bool           `json:"executionSuccessful"`
	ToolExecutionNotifications []Notification `json:"toolExecutionNotifications,omitempty"`
}

// Notification reports a condition raised while the tool ran.
type Notification struct {
	Level   string  `json:"level,omitempty"`
	Message Message `json:"message"`
}

// Message is a plain-text message.
type Message struct {
	Text string `json:"text"`
}

// Result is one finding.
type Result struct {
	Fixes            []ResultFix    `json:"fixes,omitempty"`
	Level            string         `json:"level,omitempty"`
	Locations        []Location     `json:"locations,omitempty"`
	Message          Message        `json:"message"`
	Properties       map[string]any `json:"properties,omitempty"`
	RelatedLocations []Location     `json:"relatedLocations,omitempty"`
	RuleID           string         `json:"ruleId"`
	// RuleIndex is a pointer so that index 0 is serialized.
	RuleIndex *int `json:"ruleIndex,omitempty"`
}

// Location is a place in an artifact.
type Location struct {
	// ID is a pointer so that an unset identifier is omitted.
	ID               *int             `json:"id,omitempty"`
	Message          *Message         `json:"message,omitempty"`
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation names an artifact and a region inside it.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *SourceRegion    `json:"region,omitempty"`
}

// ArtifactLocation is a URI, optionally relative to a base from
// Run.OriginalURIBaseIDs.
type ArtifactLocation struct {
	URI       string `json:"uri,omitempty"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// SourceRegion is the SARIF "region" object: one-based lines and columns, with
// the end exclusive. Zero values are omitted.
type SourceRegion struct {
	EndColumn   int `json:"endColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
	StartLine   int `json:"startLine,omitempty"`
}

// ResultFix is a suggested fix for a result.
type ResultFix struct {
	ArtifactChanges []ArtifactChange `json:"artifactChanges"`
	Description     Message          `json:"description"`
}

// ArtifactChange groups the replacements for one artifact.
type ArtifactChange struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Replacements     []Replacement    `json:"replacements"`
}

// Replacement deletes a region and inserts content in its place.
type Replacement struct {
	DeletedRegion   SourceRegion     `json:"deletedRegion"`
	InsertedContent *ArtifactContent `json:"insertedContent,omitempty"`
}

// ArtifactContent is inserted text.
type ArtifactContent struct {
	Text string `json:"text"`
}
