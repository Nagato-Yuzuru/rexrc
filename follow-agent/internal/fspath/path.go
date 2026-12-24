// Package fspath provides a normalized local filesystem path value type.
package fspath

import (
	"errors"
	"fmt"
	"log/slog"
	"path"
	"path/filepath"
	"strings"
)

// ErrEmptyPath indicates a blank path string where a filesystem path was required.
var ErrEmptyPath = errors.New("empty filesystem path")

// Path is a non-empty, filepath.Clean-normalized local filesystem path.
// Its zero value represents an unset path (IsZero() == true).
// Because its backing string is unexported, every non-zero Path is guaranteed
// cleaned by construction and safe to use directly as a map key.
type Path struct {
	clean string
}

// Parse trims whitespace and cleans raw into a Path, returning false when blank.
func Parse(raw string) (Path, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Path{}, false
	}
	return Path{clean: filepath.Clean(trimmed)}, true
}

// ParseSlash cleans a forward-slash-separated path and converts it to an OS Path.
func ParseSlash(raw string) (Path, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Path{}, false
	}
	return Path{clean: filepath.Clean(filepath.FromSlash(path.Clean(trimmed)))}, true
}

// MustParse is like Parse but panics if raw is blank. Intended for static literals.
func MustParse(raw string) Path {
	p, ok := Parse(raw)
	if !ok {
		panic("fspath.MustParse: empty path")
	}
	return p
}

// Abs parses raw and resolves it to an absolute Path.
func Abs(raw string) (Path, error) {
	p, ok := Parse(raw)
	if !ok {
		return Path{}, ErrEmptyPath
	}
	return p.ToAbs()
}

// IsZero reports whether p is the unset zero Path.
func (p Path) IsZero() bool {
	return p.clean == ""
}

// String returns the cleaned OS path string, or "" for the zero Path.
func (p Path) String() string {
	return p.clean
}

// LogValue formats Path as a plain string in slog attributes.
func (p Path) LogValue() slog.Value {
	return slog.StringValue(p.clean)
}

// ToSlash returns p separated by forward slashes.
func (p Path) ToSlash() string {
	return filepath.ToSlash(p.clean)
}

// Base returns the last element of p, or "" for the zero Path.
func (p Path) Base() string {
	if p.IsZero() {
		return ""
	}
	return filepath.Base(p.clean)
}

// Dir returns p's parent directory as a normalized Path, or the zero Path if p is zero.
func (p Path) Dir() Path {
	if p.IsZero() {
		return Path{}
	}
	return Path{clean: filepath.Dir(p.clean)}
}

// Join appends one or more path elements onto p and returns the normalized Path.
func (p Path) Join(elem ...string) Path {
	if p.IsZero() {
		joined := filepath.Join(elem...)
		out, _ := Parse(joined)
		return out
	}
	parts := make([]string, 0, 1+len(elem))
	parts = append(parts, p.clean)
	parts = append(parts, elem...)
	return Path{clean: filepath.Join(parts...)}
}

// ToAbs resolves p against the current working directory into an absolute Path.
func (p Path) ToAbs() (Path, error) {
	if p.IsZero() {
		return Path{}, ErrEmptyPath
	}
	abs, err := filepath.Abs(p.clean)
	if err != nil {
		return Path{}, fmt.Errorf("resolving absolute path %q: %w: %v", p.clean, ErrEmptyPath, err)
	}
	return Path{clean: filepath.Clean(abs)}, nil
}

// EvalSymlinks resolves any symbolic links in p and returns the normalized target Path.
func (p Path) EvalSymlinks() (Path, error) {
	if p.IsZero() {
		return Path{}, ErrEmptyPath
	}
	resolved, err := filepath.EvalSymlinks(p.clean)
	if err != nil {
		return Path{}, err
	}
	return Path{clean: filepath.Clean(resolved)}, nil
}
