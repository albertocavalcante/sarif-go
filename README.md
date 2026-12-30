# sarif-go

A small SARIF 2.1.0 producer for linters and analyzers. It has its own compact
model of the SARIF subset it emits, needs only the
standard library, and keeps analyzer execution and
filesystem IO outside the core. Programs that only produce SARIF do not link a
JSON Schema validator or `net/http`.

```go
report, err := sarif.Build(sarif.Tool{Name: "my-linter"},
    []sarif.Finding{{RuleID: "unused", Path: "src/main.go", Line: 2,
        Level: "warning", Message: "Unused declaration"}}, nil)
if err != nil { return err }
return sarif.Write(output, report)
```

The report does not say where the checkout was. Results are relative to its root, and
SARIF lets a report leave the root out, for example because it holds a user name. For
readers that need it, set `Tool.RootURI` to the result of `sarif.RootURI(checkoutRoot)`.

`Build` returns an opaque `*sarif.Log`. The SARIF model behind it is
deliberately unexported: callers only build, write and validate, so the model
can change without breaking them, and exporting types later is additive while
hiding them later would be another breaking release. If callers later need to
add SARIF properties such as `partialFingerprints`, the path is a subpackage
with the standard SARIF type names.

Import `github.com/albertocavalcante/sarif-go` (package `sarif`). Core features:

- Repository-relative escaped URIs, deterministic results and rule indexes.
- Rule descriptions and help, related locations, suggested fixes and properties.
- Explicit execution failures as notifications and unsuccessful invocations.
- `Log.Notify` for other messages about the run, with a level. Only the level
  `error` makes the run unsuccessful.
- Source snapshots indexed by UTF-8 byte offset, exported as UTF-16 columns.
- `LineModel` (`UniversalLines`, `LFLines`), `LineStarts`, and `LineIndex` for
  mapping LF-only or universal-newline tool coordinates onto SARIF universal
  lines and UTF-16 columns, with line-only fallback for non-UTF-8 snapshots.
- `UnrepresentablePath`, `ValidateArtifactURI`, and symlink-aware
  `ResolveRelativePath` (with caller-supplied `evalSymlinks`).
- `Exporter` for linear-time per-finding graceful degradation of regions,
  suggested fixes, and unrepresentable findings into notifications.
- A separate `goanalysis` adapter for native `analysis.Diagnostic` values.
- A separate, opt-in `validate` package that checks serialized output against
  the official SARIF 2.1.0 schema.

Lines and columns are one-based; columns count UTF-16 code units. Region ends
are exclusive. Unknown columns and extents remain zero. Suggested edits require
complete regions; equal start and end means insertion. Overlapping edits in one
fix are rejected. Paths are relative to the configured checkout root; the core
does not inspect the filesystem or change the working directory. CLI adapters
must resolve user paths against their working directory before making them
relative to the checkout root.

`Build` does not run analyzers, upload reports, or decide whether findings fail
CI. Those policies belong to the caller. `Write` propagates IO errors. To validate
output against the schema, pass the bytes to `validate.Log` from
`github.com/albertocavalcante/sarif-go/validate`; only that package imports a
JSON Schema library.
Report identity uses each analyzer's stable rule IDs; no fingerprint is invented.

## Compatibility

v0.2 changes the output and the API relative to v0.1:

- `Build` returns `*sarif.Log` and `Write` takes `*sarif.Log`; the type is no
  longer `go-sarif`'s `Report` and its fields are not accessible.
  `Report.Validate()` is replaced by `validate.Log`.
- `Write(w, nil)` returns an error; v0.1.0 wrote `null`.
- Properties equal to a SARIF 2.1.0 default are omitted (`index`, `byteOffset`,
  `charOffset`, `id` and `rank` of `-1`, `kind: "fail"`, `language: "en-US"`,
  `isComprehensive: false`, default `contents`, and empty arrays). Required
  properties, including `executionSuccessful: false`, `ruleIndex: 0` and an
  empty `results` array and `tool.driver.rules`, are still written. The documents are semantically
  equal; `testdata/README.md` describes the evidence.
- Text is written without HTML escaping (`<` rather than `\u003c`).

Go 1.25 or later. Development checks:

```sh
go test -race ./...
go vet ./...
go mod tidy
git diff --check
```
