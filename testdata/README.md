# Test data

`cases_test.go` defines the inputs. For each case:

- `v0.1.0/NAME.sarif.json` is the raw output of sarif-go v0.1.0 (commit
  `992f5ba`, backed by `owenrumney/go-sarif/v3`), generated before the model was
  replaced. It is frozen evidence, not regenerated.
- `golden/NAME.sarif.json` is that output after `normalize.jq` removed the
  properties whose value is a SARIF 2.1.0 default and normalized the reserved
  property-bag tag set. `TestGolden` requires the
  current `Write` output to equal it byte for byte and to pass `validate.Log`.

Regenerate the goldens from the raw files with jq 1.8.2:

```sh
cd testdata
for f in v0.1.0/*.sarif.json; do jq --indent 2 -f normalize.jq "$f" > "golden/$(basename "$f")"; done
```

Byte-exact regeneration with jq is only guaranteed for the current cases: jq
and Go encode some values differently (number formatting, U+2028/U+2029, DEL),
and none of the cases contain them.

`normalize.jq` removes a key (outside property bags) when its value is:

| Key | Default value |
| --- | --- |
| `index`, `byteOffset`, `charOffset`, `id`, `rank` | `-1` |
| `kind` | `"fail"` |
| `language` | `"en-US"` |
| `isComprehensive` | `false` |
| `contents` | `["localizedData", "nonLocalizedData"]` |
| `properties` | `{}` |
| any other key except `results` and `rules` | `[]` |

`results: []` and `rules: []` are kept (required by GitHub code scanning).
Property bags (`properties`) preserve user data, so a user property named
`index` or `rank` survives. The reserved SARIF `tags` set is sorted and
deduplicated; nested custom properties named `tags` are not changed.
`TestSemanticEquivalenceWithV010` repeats the normalization in Go and checks the
raw v0.1.0 output against the new output, independently of `jq`.
