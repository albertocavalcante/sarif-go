# Removes exactly the properties whose value equals the SARIF 2.1.0 default
# that sarif-go v0.1.0 (through owenrumney/go-sarif) wrote explicitly.
# Property bags ("properties" objects) preserve user data except for the
# reserved SARIF set of distinct tags, and an empty bag is dropped.
#
# Usage (see testdata/README.md):
#   jq --indent 2 -f testdata/normalize.jq testdata/v0.1.0/NAME.sarif.json
def default($k; $v):
     ($k | IN("index", "byteOffset", "charOffset", "id", "rank")) and $v == -1
  or ($k == "kind" and $v == "fail")
  or ($k == "language" and $v == "en-US")
  or ($k == "isComprehensive" and $v == false)
  or ($k == "contents" and $v == ["localizedData", "nonLocalizedData"])
  or ($k == "properties" and $v == {})
  or ($k != "results" and $k != "rules" and $v == []);
def norm:
  if type == "object" then
    with_entries(select(default(.key; .value) | not)
      | if .key == "properties" then
          if (.value | has("tags")) then .value.tags |= unique else . end
        else .value |= norm end)
  elif type == "array" then map(norm)
  else . end;
norm
