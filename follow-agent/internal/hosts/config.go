// Package hosts loads the TOML list of remote Rex servers that this Mac may
// forward its SSH agent to.
package hosts

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// ErrInvalidConfig indicates a missing required config file, malformed TOML,
// an unknown key, or an address that Rex cannot dial.
var ErrInvalidConfig = errors.New("invalid host config")

// Source names one TOML config file to load.
type Source struct {
	Path     fspath.Path
	Optional bool // a missing optional file adds no hosts
}

// Fingerprint records the stat metadata of config files to detect edits.
type Fingerprint struct {
	files []os.FileInfo // nil for a missing file
}

// Equal reports whether f and other observed identical file metadata.
func (f Fingerprint) Equal(other Fingerprint) bool {
	return slices.EqualFunc(f.files, other.files, sameVersion)
}

// sameVersion also compares file identity, because a symlink can be repointed to
// a file with the same size and modification time.
func sameVersion(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// Stat captures the current metadata of sources. A file that cannot be read
// counts as missing, and Load reports why.
func Stat(sources []Source) Fingerprint {
	files := make([]os.FileInfo, len(sources))
	for i, src := range sources {
		if info, err := os.Stat(src.Path.String()); err == nil {
			files[i] = info
		}
	}
	return Fingerprint{files: files}
}

//go:generate go test -run=^TestCommittedSchemaMatchesCode$ -update

type rawFile struct {
	Hosts []string `toml:"hosts" json:"hosts,omitempty" jsonschema:"Addresses of the remote Rex servers that may use this Mac's SSH agent, such as unix:///tmp/lab.sock, ssh://build or box.example.ts.net."`
}

// Load merges the addresses in all sources, in order and without repeats.
// It returns ErrInvalidConfig if any file is invalid or a required one is missing.
func Load(sources []Source) ([]rex.Host, error) {
	var merged []rex.Host
	for _, src := range sources {
		data, err := os.ReadFile(src.Path.String())
		if src.Optional && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading config: %w: %v", ErrInvalidConfig, err)
		}
		addresses, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src.Path, err)
		}
		for _, address := range addresses {
			if !slices.Contains(merged, address) {
				merged = append(merged, address)
			}
		}
	}
	return merged, nil
}

// Parse reads the addresses in one TOML config document.
func Parse(data []byte) ([]rex.Host, error) {
	var raw rawFile
	md, err := toml.Decode(string(data), &raw)
	if err != nil {
		return nil, fmt.Errorf("decoding TOML: %w: %v", ErrInvalidConfig, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("unknown key %q, only \"hosts\" is supported: %w", undecoded[0].String(), ErrInvalidConfig)
	}
	addresses := make([]rex.Host, 0, len(raw.Hosts))
	for i, text := range raw.Hosts {
		address := rex.Host(strings.TrimSpace(text))
		// A "*" is legal in a socket path, but there it is most likely meant as a glob.
		if strings.Contains(text, "*") {
			return nil, fmt.Errorf("hosts[%d]: %q is a glob, list each address instead: %w", i, text, ErrInvalidConfig)
		}
		if len(DialAddresses(address)) == 0 {
			return nil, fmt.Errorf("hosts[%d]: invalid address %q: %w", i, text, ErrInvalidConfig)
		}
		addresses = append(addresses, address)
	}
	return addresses, nil
}
