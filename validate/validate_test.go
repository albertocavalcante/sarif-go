package validate

import (
	"strings"
	"testing"
)

func TestLog(t *testing.T) {
	valid := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[]}]}`
	if err := Log([]byte(valid)); err != nil {
		t.Fatalf("valid log rejected: %v", err)
	}
	cases := map[string]string{
		"not json":          `{`,
		"missing version":   `{"runs":[]}`,
		"wrong version":     `{"version":"2.0.0","runs":[]}`,
		"missing runs":      `{"version":"2.1.0"}`,
		"missing tool name": `{"version":"2.1.0","runs":[{"tool":{"driver":{}}}]}`,
		"unknown property":  `{"version":"2.1.0","runs":[],"bogus":1}`,
		"bad level":         `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"level":"high","message":{"text":"m"}}]}]}`,
		"result no message": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{}]}]}`,
		"negative line":     `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"message":{"text":"m"},"locations":[{"physicalLocation":{"region":{"startLine":0}}}]}]}]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			err := Log([]byte(doc))
			if err == nil {
				t.Fatal("accepted invalid document")
			}
			if strings.TrimSpace(err.Error()) == "" {
				t.Fatal("empty error")
			}
		})
	}
}
