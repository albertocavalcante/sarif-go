// Package validate checks serialized SARIF 2.1.0 logs against the official
// JSON Schema. It is separate from the root package so that programs that only
// produce SARIF do not link a JSON Schema validator.
package validate

import (
	"bytes"
	_ "embed" // schema is embedded with go:embed
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// schemaID is the "id" of the embedded schema, used as its resource URL.
const schemaID = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

// schemaJSON is the SARIF 2.1.0 errata01 schema; see NOTICE for its source and
// notice.
//
//go:embed sarif-schema-2.1.0.json
var schemaJSON []byte

var compiled = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaJSON))
	if err != nil {
		return nil, fmt.Errorf("parse embedded SARIF schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemaID, doc); err != nil {
		return nil, fmt.Errorf("load embedded SARIF schema: %w", err)
	}
	s, err := c.Compile(schemaID)
	if err != nil {
		return nil, fmt.Errorf("compile embedded SARIF schema: %w", err)
	}
	return s, nil
})

// Log validates serialized JSON against the SARIF 2.1.0 schema. It returns nil
// for a valid document and otherwise an error describing the violations.
func Log(data []byte) error {
	s, err := compiled()
	if err != nil {
		return err
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := s.Validate(instance); err != nil {
		return fmt.Errorf("invalid SARIF log: %w", err)
	}
	return nil
}
