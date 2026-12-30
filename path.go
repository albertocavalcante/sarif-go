package sarif

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// UnrepresentablePath reports why rel, a slash-separated repository-relative
// path, cannot be faithfully written as a SARIF relative artifact URI by
// [Build]. It returns "" when rel is safe to represent as-is.
//
// Paths are rejected when they are empty, not valid UTF-8, contain NUL bytes,
// contain ":" (which [Build] rejects to avoid URI scheme ambiguity), contain
// "\" on non-Windows platforms (which [Build] rewrites to "/" and would name a
// different file), or are not clean repository-relative paths.
func UnrepresentablePath(rel string) string {
	switch {
	case rel == "":
		return "file path is empty"
	case !utf8.ValidString(rel):
		return "file name is not valid UTF-8"
	case strings.ContainsRune(rel, 0):
		return "file name contains NUL"
	case strings.Contains(rel, ":"):
		return `file name contains ":", which sarif-go rejects`
	case filepath.Separator != '\\' && strings.Contains(rel, `\`):
		return `file name contains "\", which sarif-go would rewrite to "/" and so name a different file`
	case rel == "." || rel == ".." || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/"):
		return "path is not a clean repository-relative path"
	}
	return ""
}

// ValidateArtifactURI checks that rel is representable via
// [UnrepresentablePath] and returns the percent-encoded relative artifact URI
// that [Build] writes for artifactLocation.uri.
func ValidateArtifactURI(rel string) (string, error) {
	if reason := UnrepresentablePath(rel); reason != "" {
		return "", errors.New(reason)
	}
	uri := (&url.URL{Path: rel}).EscapedPath()
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" || strings.HasPrefix(uri, "/") {
		return "", fmt.Errorf("path %q cannot be represented as a relative URI", rel)
	}
	return uri, nil
}

// ResolveRelativePath resolves native path file against absolute checkout root.
// It tries [RelativePath] lexically first so a symlinked file or directory
// inside root keeps its checkout name. Only when lexical resolution fails and
// evalSymlinks is non-nil does it resolve symlinks on root and on
// filepath.Dir(file), so a symlinked root or working directory (such as macOS
// /var vs /private/var) still matches without chasing a symlinked file outside
// root.
//
// Pass filepath.EvalSymlinks to perform filesystem symlink resolution, or nil
// for purely lexical resolution.
func ResolveRelativePath(root, file string, evalSymlinks func(string) (string, error)) (string, error) {
	if !filepath.IsAbs(root) {
		return "", errors.New("checkout root must be absolute")
	}
	if file == "" {
		return "", errors.New("file path is empty")
	}
	resolvedRoot := root
	if rel, err := RelativePath(root, file); err == nil {
		return rel, nil
	} else if evalSymlinks == nil {
		return "", err
	} else {
		if r, rerr := evalSymlinks(root); rerr == nil && r != "" {
			resolvedRoot = r
		}
		return resolveRelativeWithRoot(root, resolvedRoot, file, evalSymlinks, err)
	}
}

func resolveRelativeWithRoot(root, resolvedRoot, file string, evalSymlinks func(string) (string, error), lexicalErr error) (string, error) {
	target := file
	if !filepath.IsAbs(target) {
		target = filepath.Join(root, target)
	}
	if evalSymlinks != nil {
		if dir, derr := evalSymlinks(filepath.Dir(target)); derr == nil {
			if alt, aerr := RelativePath(resolvedRoot, filepath.Join(dir, filepath.Base(target))); aerr == nil {
				return alt, nil
			}
		}
	}
	if resolvedRoot != root {
		if alt, aerr := RelativePath(resolvedRoot, target); aerr == nil {
			return alt, nil
		}
	}
	return "", lexicalErr
}
