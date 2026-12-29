package hosts_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func TestUnixSocketPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw      string
		wantPath string
		wantOK   bool
	}{
		{"unix:///tmp/linux-lab-rex.sock", "/tmp/linux-lab-rex.sock", true},
		{"UNIX:/tmp/linux-lab-rex.sock", "/tmp/linux-lab-rex.sock", true},
		{"unix:///Users/yuzuru/Library/Application%20Support/rex/server.sock", "/Users/yuzuru/Library/Application Support/rex/server.sock", true},
		{"unix:///tmp/lab-?.sock", "/tmp/lab-?.sock", true},
		{"/tmp//linux-lab.sock", "/tmp/linux-lab.sock", true},
		{"./local.sock", "local.sock", true},
		{"unix://remote-host/tmp/rex.sock", "", false},
		{"mbp4colas-rex.tail43b480.ts.net", "", false},
		{"https://rex.tail43b480.ts.net", "", false},
		{"", "", false},
	}

	for _, tc := range tests {
		gotPath, gotOK := hosts.UnixSocketPath(tc.raw)
		var want fspath.Path
		if tc.wantOK {
			want = fspath.MustParse(tc.wantPath)
		}
		if gotPath != want || gotOK != tc.wantOK {
			t.Fatalf("UnixSocketPath(%q) = (%q, %v), want (%q, %v)", tc.raw, gotPath, gotOK, want, tc.wantOK)
		}
	}
}

func TestParseRejectsAddressesRexCouldReadDifferently(t *testing.T) {
	t.Parallel()

	tests := map[string]bool{
		"box.ts.net":                    true,
		"https://root@box.ts.net:443":   true,
		"[fd7a::1]:7297":                true,
		"/tmp/lab.sock":                 true,
		"":                              false,
		"  ":                            false,
		"*.ts.net":                      false,
		"unix:///tmp/lab-*.sock":        false,
		"evil.com#.ts.net":              false,
		"https://evil.com#.ts.net":      false,
		"https://evil.com?.ts.net":      false,
		`https://evil.com\.ts.net`:      false,
		"https://evil.com%23.ts.net":    false,
		"https://a@evil.com@box.ts.net": false,
		"https://user:pw@box.ts.net":    false,
		"pair://evil.com#.ts.net":       false,
		"unix://remote/tmp/x.sock":      false,
		"~/tunnels/prod.sock":           false,
		"ftp://box.ts.net":              false,
		"box.ts.net:":                   false,
		"box.ts.net:0":                  false,
		"box.ts.net:65536":              false,
		"https://box.ts.net/*":          false,
		"10.0.0.05":                     false,
		"10.0.0.0x5":                    false,
		"012.0.0.5":                     false,
		"10.0.5":                        false,
		"167772165":                     false,
		"0x0a000005":                    false,
		"10.0.0.5.":                     false,
		".ts.net":                       false,
		"lab..ts.net":                   false,
		"https://box.ts.net/admin%20x":  false,
	}
	for address, want := range tests {
		_, err := hosts.Parse(fmt.Appendf(nil, "hosts = ['%s']", address))
		if got := err == nil; got != want {
			t.Errorf("Parse(%q) error = %v, want valid = %v", address, err, want)
		}
		if err != nil && !errors.Is(err, hosts.ErrInvalidConfig) {
			t.Errorf("Parse(%q) error = %v, want ErrInvalidConfig", address, err)
		}
	}
}

func TestDialAddresses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		address rex.Host
		want    []rex.Host
	}{
		{
			address: "devbox",
			want:    []rex.Host{"https://devbox:443", "https://devbox:7297", "http://devbox:7297"},
		},
		{
			address: "https://devbox",
			want:    []rex.Host{"https://devbox:443"},
		},
		{
			address: "10.0.0.5:7297",
			want:    []rex.Host{"https://10.0.0.5:7297", "http://10.0.0.5:7297"},
		},
		{
			address: "devbox.",
			want:    []rex.Host{"https://devbox.:443", "https://devbox.:7297", "http://devbox.:7297"},
		},
		{
			address: "https://alice@DEVBOX:0443/",
			want:    []rex.Host{"https://alice@devbox:443"},
		},
		{
			address: "[FD7A:0000::0001]:07297",
			want:    []rex.Host{"https://[fd7a::1]:7297", "http://[fd7a::1]:7297"},
		},
		{
			address: "[::ffff:10.0.0.5]:7297",
			want:    []rex.Host{"https://10.0.0.5:7297", "http://10.0.0.5:7297"},
		},
		{
			address: "unix:///tmp/lab.sock",
			want:    []rex.Host{"unix:///tmp/lab.sock"},
		},
		{
			address: " /tmp/lab.sock ",
			want:    []rex.Host{"/tmp/lab.sock"},
		},
		{
			address: "ssh://build",
			want:    []rex.Host{"ssh://build"},
		},
		{
			address: "ssh://MyBox",
			want:    []rex.Host{"ssh://MyBox"},
		},
		{
			address: "ssh://alice@build:2222",
			want:    []rex.Host{"ssh://alice@build:2222"},
		},
		{
			address: "pair://TOKEN",
			want:    []rex.Host{"pair://token"},
		},
		{
			address: "https://box.ts.net/a/../rex/",
			want:    []rex.Host{"https://box.ts.net:443/rex"},
		},
		{
			address: "bad?.ts.net",
			want:    nil,
		},
	}

	for _, tc := range tests {
		got := hosts.DialAddresses(tc.address)
		if !slices.Equal(got, tc.want) {
			t.Errorf("DialAddresses(%q) = %v, want %v", tc.address, got, tc.want)
		}
	}
}
