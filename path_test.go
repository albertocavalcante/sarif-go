package sarif

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnrepresentablePath(t *testing.T) {
	tests := []struct {
		rel, want string
	}{
		{"a/b.star", ""},
		{"space #%.star", ""},
		{"src/café/日本語.go", ""},
		{"", "empty"},
		{"col/a:b.star", `contains ":"`},
		{"a\x00b", "NUL"},
		{"caf\xe9.star", "not valid UTF-8"},
		{"a//b.star", "not a clean"},
		{"../a.star", "not a clean"},
		{"..", "not a clean"},
		{".", "not a clean"},
		{"/abs/a.star", "not a clean"},
		{"a/./b.star", "not a clean"},
	}
	if filepath.Separator != '\\' {
		tests = append(tests, struct{ rel, want string }{`a\b.star`, `rewrite to "/"`})
	}
	for _, tt := range tests {
		got := UnrepresentablePath(tt.rel)
		if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
			t.Errorf("UnrepresentablePath(%q) = %q, want %q", tt.rel, got, tt.want)
		}
	}
}

func TestValidateArtifactURI(t *testing.T) {
	valid := []struct {
		rel, wantURI string
	}{
		{"a/b.go", "a/b.go"},
		{"src/space #%.star", "src/space%20%23%25.star"},
		{"src/café/日本語.go", "src/caf%C3%A9/%E6%97%A5%E6%9C%AC%E8%AA%9E.go"},
		{"a?b/c#d.go", "a%3Fb/c%23d.go"},
	}
	for _, tt := range valid {
		uri, err := ValidateArtifactURI(tt.rel)
		if err != nil {
			t.Fatalf("ValidateArtifactURI(%q) error: %v", tt.rel, err)
		}
		if uri != tt.wantURI {
			t.Errorf("ValidateArtifactURI(%q) = %q, want %q", tt.rel, uri, tt.wantURI)
		}
		parsed, err := url.Parse(uri)
		if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.Path != tt.rel {
			t.Errorf("URI %q did not round-trip to %q: %+v (%v)", uri, tt.rel, parsed, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "../a.go", "/a.go", "a:b.go", "a\x00b", "caf\xe9.go"} {
		if _, err := ValidateArtifactURI(bad); err == nil {
			t.Errorf("ValidateArtifactURI(%q) succeeded, want error", bad)
		}
	}
}

func TestResolveRelativePath(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	outsideDir := filepath.Join(dir, "outside")
	subDir := filepath.Join(realDir, "sub")
	for _, d := range []string{realDir, outsideDir, subDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	linkRoot := filepath.Join(dir, "link")
	vendorLink := filepath.Join(realDir, "vendor")
	outsideFile := filepath.Join(outsideDir, "target.star")
	if err := os.WriteFile(outsideFile, []byte("x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileLink := filepath.Join(subDir, "linked.star")
	for link, target := range map[string]string{
		linkRoot:   realDir,
		vendorLink: outsideDir,
		fileLink:   outsideFile,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
	}

	// Physical file matches symlinked root when EvalSymlinks is supplied.
	got, err := ResolveRelativePath(linkRoot, filepath.Join(realDir, "a.star"), filepath.EvalSymlinks)
	if err != nil || got != "a.star" {
		t.Fatalf("physical under symlinked root = %q, %v; want a.star", got, err)
	}
	// Purely lexical mode rejects physical path when root is a symlink.
	if _, err := ResolveRelativePath(linkRoot, filepath.Join(realDir, "a.star"), nil); err == nil {
		t.Fatal("lexical mode unexpectedly matched symlinked root")
	}
	// Symlinked directory inside checkout keeps its checkout name without
	// invoking EvalSymlinks.
	evalCalled := false
	got, err = ResolveRelativePath(linkRoot, filepath.Join(linkRoot, "vendor", "b.star"), func(p string) (string, error) {
		evalCalled = true
		return filepath.EvalSymlinks(p)
	})
	if err != nil || got != "vendor/b.star" || evalCalled {
		t.Fatalf("symlinked dir in checkout = %q, %v, evalCalled=%v", got, err, evalCalled)
	}
	// Symlinked file inside physical checkout keeps its checkout name because
	// only filepath.Dir(file) is resolved, not the file itself.
	got, err = ResolveRelativePath(linkRoot, fileLink, filepath.EvalSymlinks)
	if err != nil || got != "sub/linked.star" {
		t.Fatalf("symlinked file in checkout = %q, %v; want sub/linked.star", got, err)
	}
	// Nonexistent directory under resolved root still resolves via nearest
	// existing ancestor, even when the parent prefix itself goes through a
	// symlink (like macOS /var -> /private/var).
	aliasDir := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, aliasDir); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	got, err = ResolveRelativePath(linkRoot, filepath.Join(aliasDir, "real", "missing", "nested", "d.star"), filepath.EvalSymlinks)
	if err != nil || got != "missing/nested/d.star" {
		t.Fatalf("missing subdir under symlinked ancestor = %q, %v; want missing/nested/d.star", got, err)
	}
	// File outside root is rejected.
	if _, err := ResolveRelativePath(linkRoot, filepath.Join(outsideDir, "c.star"), filepath.EvalSymlinks); err == nil {
		t.Fatal("accepted file outside root")
	}
	// Error checks for invalid inputs.
	if _, err := ResolveRelativePath("relative/root", "/a.go", nil); err == nil {
		t.Fatal("accepted relative root")
	}
	if _, err := ResolveRelativePath(linkRoot, "", filepath.EvalSymlinks); err == nil {
		t.Fatal("accepted empty file path")
	}
}
