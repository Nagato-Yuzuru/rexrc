package policy_test

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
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
		gotPath, gotOK := policy.UnixSocketPath(tc.raw)
		var want fspath.Path
		if tc.wantOK {
			want = fspath.MustParse(tc.wantPath)
		}
		if gotPath != want || gotOK != tc.wantOK {
			t.Fatalf("UnixSocketPath(%q) = (%q, %v), want (%q, %v)", tc.raw, gotPath, gotOK, want, tc.wantOK)
		}
	}
}

func TestParseValidationErrors(t *testing.T) {
	t.Parallel()

	badDocs := []struct {
		name string
		toml string
	}{
		{
			name: "malformed toml",
			toml: `[[allow` + "\n",
		},
		{
			name: "unknown top-level key",
			toml: `
allowlist = [{ endpoint = "*.ts.net" }]
`,
		},
		{
			name: "unknown rule key typo",
			toml: `
[[allow]]
endpiont = "*.ts.net"
`,
		},
		{
			name: "account-only rule without endpoint or host_id",
			toml: `
[[allow]]
account = "yuzuru"
`,
		},
		{
			name: "allow with only host_id is rejected",
			toml: `
[[allow]]
host_id = "host-1"
`,
		},
		{
			name: "device allow with only host_id is rejected",
			toml: `
[devices.Laptop]
allow = [{ host_id = "host-1" }]
`,
		},
		{
			name: "port wildcard asterisk is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:*"
`,
		},
		{
			name: "port wildcard question mark is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:729?"
`,
		},
		{
			name: "port wildcard character class is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:729[78]"
`,
		},
		{
			name: "port range dash is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:7290-7299"
`,
		},
		{
			name: "empty trailing colon port is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:"
`,
		},
		{
			name: "port zero is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:0"
`,
		},
		{
			name: "port above 65535 is rejected",
			toml: `
[[allow]]
endpoint = "box.ts.net:65536"
`,
		},
		{
			name: "host wildcard question mark is rejected",
			toml: `
[[allow]]
endpoint = "lab?.ts.net"
`,
		},
		{
			name: "host character class is rejected",
			toml: `
[[allow]]
endpoint = "lab[ab].ts.net"
`,
		},
		{
			name: "path wildcard question mark is rejected",
			toml: `
[[allow]]
endpoint = "https://lab.ts.net/v?"
`,
		},
		{
			name: "path character class is rejected",
			toml: `
[[allow]]
endpoint = "https://lab.ts.net/v[12]"
`,
		},
		{
			name: "query string is rejected",
			toml: `
[[allow]]
endpoint = "https://lab.ts.net/rex?foo=bar"
`,
		},
		{
			name: "fragment is rejected",
			toml: `
[[allow]]
endpoint = "https://lab.ts.net#frag"
`,
		},
		{
			name: "backslash is rejected",
			toml: `
[[allow]]
endpoint = 'https://lab.ts.net\evil'
`,
		},
		{
			name: "scheme without known default port requires explicit port",
			toml: `
[[allow]]
endpoint = "ftp://lab.ts.net"
`,
		},
		{
			name: "password in userinfo is rejected",
			toml: `
[[allow]]
endpoint = "https://user:pass@lab.ts.net"
`,
		},
		{
			name: "empty username before @ is rejected",
			toml: `
[[allow]]
endpoint = "https://@lab.ts.net"
`,
		},
		{
			name: "percent escape in host is rejected",
			toml: `
[[allow]]
endpoint = "https://lab%2Ets.net"
`,
		},
		{
			name: "percent escape in userinfo is rejected",
			toml: `
[[allow]]
endpoint = "https://user%20@lab.ts.net"
`,
		},
		{
			name: "unbracketed IPv6 is rejected",
			toml: `
[[allow]]
endpoint = "fd7a::1"
`,
		},
		{
			name: "bracketed IPv4 is rejected",
			toml: `
[[allow]]
endpoint = "[127.0.0.1]"
`,
		},
		{
			name: "IPv6 zone is rejected",
			toml: `
[[allow]]
endpoint = "[fe80::1%eth0]:7297"
`,
		},
		{
			name: "trailing double dot hostname is rejected",
			toml: `
[[allow]]
endpoint = "lab.."
`,
		},
		{
			name: "leading empty label hostname is rejected",
			toml: `
[[allow]]
endpoint = ".ts.net"
`,
		},
		{
			name: "interior empty label hostname is rejected",
			toml: `
[[allow]]
endpoint = "lab..ts.net"
`,
		},
		{
			name: "non-canonical leading-zero IPv4 is rejected",
			toml: `
[[allow]]
endpoint = "10.0.0.05"
`,
		},
		{
			name: "hex IPv4 is rejected",
			toml: `
[[allow]]
endpoint = "0x0a000005"
`,
		},
		{
			name: "short IPv4 is rejected",
			toml: `
[[allow]]
endpoint = "10.0.5"
`,
		},
		{
			name: "percent escape in path is rejected",
			toml: `
[[allow]]
endpoint = "https://lab.ts.net/admin%23x"
`,
		},
		{
			name: "control char in endpoint is rejected",
			toml: `
[[allow]]
endpoint = "https://lab.ts.net/a\u0000b"
`,
		},
		{
			name: "malformed glob pattern",
			toml: `
[[allow]]
endpoint = "unix:///tmp/lab-[unclosed.sock"
`,
		},
		{
			name: "blank account would widen the rule",
			toml: `
[[allow]]
endpoint = "*.ts.net"
account = " "
`,
		},
		{
			name: "blank host_id would widen the rule",
			toml: `
[[allow]]
endpoint = "*.ts.net"
host_id = ""
`,
		},
		{
			name: "non-string account",
			toml: `
[[allow]]
endpoint = "*.ts.net"
account = 501
`,
		},
		{
			name: "home-relative socket path never matches a saved endpoint",
			toml: `
[[deny]]
endpoint = "~/tunnels/prod.sock"
`,
		},
		{
			name: "invalid rule in another device section is still rejected",
			toml: `
[devices.OtherMac]
allow = [{ account = "yuzuru" }]
`,
		},
	}

	for _, tc := range badDocs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := policy.Parse([]byte(tc.toml), "Laptop")
			if !errors.Is(err, policy.ErrInvalidConfig) {
				t.Fatalf("Parse error = %v, want errors.Is(_, ErrInvalidConfig)", err)
			}
		})
	}
}

func TestPolicyMatchingAndProbeGates(t *testing.T) {
	t.Parallel()

	doc := `
[[allow]]
endpoint = "*.tail43b480.ts.net"
account = "yuzuru"

[[allow]]
endpoint = "unix:///tmp/linux-lab-*.sock"
host_id = "host-lab-1"
account = "yuzuru"

[[deny]]
endpoint = "untrusted.tail43b480.ts.net"

[devices.Laptop]
allow = [
  { endpoint = "192.168.1.*:7297", host_id = "host-lan-1" },
]
deny = [
  { host_id = "host-revoked" },
]

[devices.WorkMac]
allow = [
  { endpoint = "corp.example.com" },
]
`
	pol, err := policy.Parse([]byte(doc), "Laptop")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	// Pre-probe filtering: unmatched or unconditionally denied endpoints are never probed.
	if pol.NeedsProbe("stranger.example.com") {
		t.Fatal("NeedsProbe(stranger.example.com) = true, want false")
	}
	if pol.NeedsProbe("corp.example.com") {
		t.Fatal("NeedsProbe(corp.example.com) = true on Laptop, want false (scoped to WorkMac)")
	}
	if pol.NeedsProbe("untrusted.tail43b480.ts.net") {
		t.Fatal("NeedsProbe(untrusted.tail43b480.ts.net) = true, want false (unconditional deny)")
	}
	if !pol.NeedsProbe("mbp4colas-rex.tail43b480.ts.net") {
		t.Fatal("NeedsProbe(mbp4colas-rex.tail43b480.ts.net) = false, want true")
	}
	if !pol.NeedsProbe("https://mbp4colas-rex.tail43b480.ts.net") {
		t.Fatal("NeedsProbe(https://mbp4colas-rex.tail43b480.ts.net) = false, want true")
	}
	if !pol.NeedsProbe("/tmp/linux-lab-main.sock") {
		t.Fatal("NeedsProbe(/tmp/linux-lab-main.sock) = false, want true")
	}

	// Account requirement detection avoids calling server.whoami when no rule checks account.
	if !pol.NeedsAccount("mbp4colas-rex.tail43b480.ts.net", "host-colas") {
		t.Fatal("NeedsAccount for tailnet host = false, want true")
	}
	if pol.NeedsAccount("192.168.1.20:7297", "host-lan-1") {
		t.Fatal("NeedsAccount for LAN rule without account = true, want false")
	}

	cases := []struct {
		name   string
		target policy.Target
		want   bool
	}{
		{
			name:   "bare tailnet endpoint with matching account",
			target: policy.Target{Endpoint: "mbp4colas-rex.tail43b480.ts.net", HostID: "host-colas", Account: "yuzuru"},
			want:   true,
		},
		{
			name:   "https tailnet endpoint with matching account",
			target: policy.Target{Endpoint: "https://mbp4colas-rex.tail43b480.ts.net", HostID: "host-colas", Account: "yuzuru"},
			want:   true,
		},
		{
			name:   "tailnet endpoint with wrong remote account (e.g. shared rex account)",
			target: policy.Target{Endpoint: "mbp4colas-rex.tail43b480.ts.net", HostID: "host-colas", Account: "rex"},
			want:   false,
		},
		{
			name:   "tailnet endpoint vetoed by device deny host_id",
			target: policy.Target{Endpoint: "mbp4colas-rex.tail43b480.ts.net", HostID: "host-revoked", Account: "yuzuru"},
			want:   false,
		},
		{
			name:   "unix socket matching path, host_id, and account",
			target: policy.Target{Endpoint: "unix:///tmp/linux-lab-dev.sock", HostID: "host-lab-1", Account: "yuzuru"},
			want:   true,
		},
		{
			name:   "unix socket pointing to unexpected host_id is rejected",
			target: policy.Target{Endpoint: "unix:///tmp/linux-lab-dev.sock", HostID: "host-impostor", Account: "yuzuru"},
			want:   false,
		},
		{
			name:   "device-scoped LAN rule with port",
			target: policy.Target{Endpoint: "192.168.1.42:7297", HostID: "host-lan-1", Account: "other"},
			want:   true,
		},
		{
			name:   "device-scoped LAN rule rejects wrong port",
			target: policy.Target{Endpoint: "192.168.1.42:8080", HostID: "host-lan-1", Account: "other"},
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := pol.Allows(tc.target); got != tc.want {
				t.Fatalf("Allows(%+v) = %v, want %v", tc.target, got, tc.want)
			}
		})
	}
}

func TestLoadMergesMultipleFilesAndFingerprintsChanges(t *testing.T) {
	t.Parallel()

	dir := fspath.MustParse(t.TempDir())
	sharedPath := dir.Join("follow-agent.toml")
	localPath := dir.Join("follow-agent.local.toml")

	sharedTOML := `
[[allow]]
endpoint = "*.tail43b480.ts.net"
account = "yuzuru"
`
	if err := os.WriteFile(sharedPath.String(), []byte(sharedTOML), 0o600); err != nil {
		t.Fatalf("writing shared config: %v", err)
	}

	sources := []policy.Source{
		{Path: sharedPath, Optional: true},
		{Path: localPath, Optional: true},
	}

	pol1, fp1, err := policy.Load(sources, "Laptop")
	if err != nil {
		t.Fatalf("Load(initial): %v", err)
	}
	if !pol1.Allows(policy.Target{Endpoint: "box.tail43b480.ts.net", HostID: rex.HostID("h1"), Account: "yuzuru"}) {
		t.Fatal("expected shared rule to allow box.tail43b480.ts.net")
	}
	if pol1.Allows(policy.Target{Endpoint: "unix:///tmp/lab.sock", HostID: rex.HostID("h2"), Account: "yuzuru"}) {
		t.Fatal("did not expect local rule before local file exists")
	}

	statFP, err := policy.Stat(sources)
	if err != nil {
		t.Fatalf("Stat(unchanged): %v", err)
	}
	if !fp1.Equal(statFP) {
		t.Fatal("expected unchanged fingerprint to match")
	}

	// Creating the optional local override changes fingerprint and merges allow + deny rules.
	localTOML := `
[[allow]]
endpoint = "unix:///tmp/lab.sock"
account = "yuzuru"

[[deny]]
host_id = "h1"
`
	if err := os.WriteFile(localPath.String(), []byte(localTOML), 0o600); err != nil {
		t.Fatalf("writing local config: %v", err)
	}

	statFP2, err := policy.Stat(sources)
	if err != nil {
		t.Fatalf("Stat(after local creation): %v", err)
	}
	if fp1.Equal(statFP2) {
		t.Fatal("expected fingerprint change when optional local file appears")
	}

	pol2, _, err := policy.Load(sources, "Laptop")
	if err != nil {
		t.Fatalf("Load(merged): %v", err)
	}
	if pol2.Allows(policy.Target{Endpoint: "box.tail43b480.ts.net", HostID: rex.HostID("h1"), Account: "yuzuru"}) {
		t.Fatal("expected local deny to veto h1")
	}
	if !pol2.Allows(policy.Target{Endpoint: "unix:///tmp/lab.sock", HostID: rex.HostID("h2"), Account: "yuzuru"}) {
		t.Fatal("expected local allow to permit unix:///tmp/lab.sock")
	}

	// Explicit (non-optional) missing source must fail with ErrInvalidConfig.
	missingRequired := []policy.Source{{Path: dir.Join("missing.toml"), Optional: false}}
	if _, _, err := policy.Load(missingRequired, "Laptop"); !errors.Is(err, policy.ErrInvalidConfig) {
		t.Fatalf("Load(missing required) error = %v, want ErrInvalidConfig", err)
	}
}

func TestUnderspecifiedEndpoints(t *testing.T) {
	t.Parallel()

	// A saved name without scheme or port can reach https:443, https:7297 and http:7297.
	tests := []struct {
		rule      string
		saved     string
		wantAllow bool // the rule, as an allow rule, admits saved
		wantDeny  bool // the rule, as a deny rule, blocks saved
	}{
		{"prod.ts.net", "prod.ts.net", true, true},
		{"https://prod.ts.net", "prod.ts.net", false, true},
		{"prod.ts.net:7297", "prod.ts.net", false, true},
		{"http://prod.ts.net:7297", "prod.ts.net", false, true},
		{"prod.ts.net:8080", "prod.ts.net", false, false},
		{"ssh://prod.ts.net", "prod.ts.net", false, false},
		{"https://prod.ts.net:443", "https://prod.ts.net", true, true},
		{"prod.ts.net:7297", "https://prod.ts.net", false, false},
		{"https://prod.ts.net", "prod.ts.net:7297", false, true},
		{"ssh://prod.ts.net:22", "ssh://prod.ts.net", true, true},
		{"https://root@prod.ts.net", "https://prod.ts.net", false, true},
		{"https://root@prod.ts.net", "https://bob@prod.ts.net", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.rule+" vs "+tc.saved, func(t *testing.T) {
			t.Parallel()
			target := policy.Target{Endpoint: tc.saved, HostID: "h1"}

			allow, err := policy.Parse([]byte("[[allow]]\nendpoint = \""+tc.rule+"\"\n"), "Laptop")
			if err != nil {
				t.Fatalf("Parse(allow): %v", err)
			}
			if got := allow.Allows(target); got != tc.wantAllow {
				t.Errorf("as allow rule: Allows = %v, want %v", got, tc.wantAllow)
			}

			deny, err := policy.Parse([]byte("[[allow]]\nendpoint = \"*\"\nhost_id = \"h1\"\n[[deny]]\nendpoint = \""+tc.rule+"\"\n"), "Laptop")
			if err != nil {
				t.Fatalf("Parse(deny): %v", err)
			}
			if got := !deny.Allows(target); got != tc.wantDeny {
				t.Errorf("as deny rule: denied = %v, want %v", got, tc.wantDeny)
			}
		})
	}
}

func TestUnknownAccountTriggersDeny(t *testing.T) {
	t.Parallel()

	pol, err := policy.Parse([]byte(`
allow = [{ endpoint = "*.ts.net" }]
deny = [{ endpoint = "*.ts.net", account = "rex" }]
`), "Laptop")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for account, want := range map[string]bool{"": false, "rex": false, "alice": true} {
		if got := pol.Allows(policy.Target{Endpoint: "box.ts.net", HostID: "h1", Account: account}); got != want {
			t.Errorf("Allows(account %q) = %v, want %v", account, got, want)
		}
	}
}

func TestAmbiguousEndpointsAreRejected(t *testing.T) {
	t.Parallel()

	pol, err := policy.Parse([]byte(`
allow = [
  { endpoint = "*.ts.net" },
  { endpoint = "[fd7a::1]:7297", host_id = "h1" },
  { endpoint = "/tmp/lab.sock", host_id = "h1" },
]
`), "Laptop")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tests := map[string]bool{
		"box.ts.net":                   true,
		"https://root@box.ts.net:443":  true,
		"[fd7a::1]:7297":               true, // allowed by host_id
		"/tmp/lab.sock":                true, // allowed by host_id
		"evil.com#.ts.net":             false,
		"https://evil.com#.ts.net":     false,
		"https://evil.com?.ts.net":     false,
		`https://evil.com\.ts.net`:     false,
		"https://evil.com%23.ts.net":   false,
		"https://evil.com#@box.ts.net": false,
		"pair://evil.com#.ts.net":      false,
		"unix://remote/tmp/x.sock":     false,
		"~/tunnels/prod.sock":          false,
		"box.ts.net:":                  false,
		"box.ts.net:0":                 false,
		"box.ts.net:65536":             false,
		"https://box.ts.net/*":         false,
		"10.0.0.05":                    false,
		"10.0.0.0x5":                   false,
		"012.0.0.5":                    false,
		"10.0.5":                       false,
		"167772165":                    false,
		"0x0a000005":                   false,
		"10.0.0.5.":                    false,
		".ts.net":                      false,
		"lab..ts.net":                  false,
		"https://box.ts.net/admin%23x": false,
		"https://box.ts.net/admin%20x": false,
		"https://box.ts.net/a\x00b":    false,
	}
	for endpoint, want := range tests {
		if got := pol.Allows(policy.Target{Endpoint: endpoint, HostID: "h1"}); got != want {
			t.Errorf("Allows(%q) = %v, want %v", endpoint, got, want)
		}
		if got := pol.NeedsProbe(endpoint); got != want {
			t.Errorf("NeedsProbe(%q) = %v, want %v", endpoint, got, want)
		}
	}
}

func TestPortAndHostNormalizationAndTrailingDotAsymmetry(t *testing.T) {
	t.Parallel()

	// Deny with host_id alone loads even though allow requires endpoint.
	pol, err := policy.Parse([]byte(`
[[allow]]
endpoint = "lab"

[[allow]]
endpoint = "bad.example.com:443"

[[allow]]
endpoint = "lab.ts.net"

[[allow]]
endpoint = "lab.ts.net."

[[allow]]
endpoint = "[fd7a::1]:7297"

[[allow]]
endpoint = "10.0.0.5"

[[allow]]
endpoint = "10.0.0.*"

[[deny]]
host_id = "revoked-id"

[[deny]]
endpoint = "bad.example.com:443"

[[deny]]
endpoint = "lab.ts.net"

[[deny]]
endpoint = "10.0.0.6"
`), "Laptop")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	cases := []struct {
		name   string
		target policy.Target
		want   bool
	}{
		{
			name:   "non-canonical IPv4 cannot bypass deny under wildcard allow",
			target: policy.Target{Endpoint: "10.0.0.06", HostID: "h1"},
			want:   false,
		},
		{
			name:   "deny with only host_id blocks target",
			target: policy.Target{Endpoint: "lab", HostID: "revoked-id"},
			want:   false,
		},
		{
			name:   "allow lab does not approve lab.",
			target: policy.Target{Endpoint: "lab.", HostID: "h1"},
			want:   false,
		},
		{
			name:   "allow lab approves lab",
			target: policy.Target{Endpoint: "lab", HostID: "h1"},
			want:   true,
		},
		{
			name:   "deny bad.example.com:443 blocks leading-zero port 0443",
			target: policy.Target{Endpoint: "bad.example.com:0443", HostID: "h1"},
			want:   false,
		},
		{
			name:   "deny bad.example.com:443 blocks trailing-dot host with port",
			target: policy.Target{Endpoint: "bad.example.com.:443", HostID: "h1"},
			want:   false,
		},
		{
			name:   "deny lab.ts.net blocks lab.ts.net.",
			target: policy.Target{Endpoint: "lab.ts.net.", HostID: "h1"},
			want:   false,
		},
		{
			name:   "IPv6 expands and normalizes leading zeros",
			target: policy.Target{Endpoint: "[FD7A:0000::0001]:07297", HostID: "h1"},
			want:   true,
		},
		{
			name:   "IPv4-mapped IPv6 normalizes to IPv4",
			target: policy.Target{Endpoint: "[::ffff:10.0.0.5]", HostID: "h1"},
			want:   true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := pol.Allows(tc.target); got != tc.want {
				t.Fatalf("Allows(%+v) = %v, want %v", tc.target, got, tc.want)
			}
		})
	}

	// Trailing dot on deny side blocks target without trailing dot.
	denyDot, err := policy.Parse([]byte(`
[[allow]]
endpoint = "*.ts.net"

[[deny]]
endpoint = "lab.ts.net."
`), "Laptop")
	if err != nil {
		t.Fatalf("Parse(denyDot): %v", err)
	}
	if denyDot.Allows(policy.Target{Endpoint: "lab.ts.net", HostID: "h1"}) {
		t.Fatal("deny = lab.ts.net. should block lab.ts.net")
	}

	// Path normalization: "" and "/" normalize to ""; rules allow * in path;
	// uncleaned segments like //admin or /a/../admin normalize cleanly.
	pathPol, err := policy.Parse([]byte(`
[[allow]]
endpoint = "https://box.ts.net/"

[[allow]]
endpoint = "https://api.ts.net/rex/*"

[[deny]]
endpoint = "https://box.ts.net/admin"
`), "Laptop")
	if err != nil {
		t.Fatalf("Parse(pathPol): %v", err)
	}
	if !pathPol.Allows(policy.Target{Endpoint: "https://box.ts.net", HostID: "h1"}) {
		t.Fatal("expected rule with trailing / to match bare host")
	}
	if !pathPol.Allows(policy.Target{Endpoint: "https://api.ts.net/rex/dev", HostID: "h1"}) {
		t.Fatal("expected path glob /rex/* to match /rex/dev")
	}
	if pathPol.Allows(policy.Target{Endpoint: "https://api.ts.net/other", HostID: "h1"}) {
		t.Fatal("did not expect path glob /rex/* to match /other")
	}
	for _, bypass := range []string{
		"https://box.ts.net//admin",
		"https://box.ts.net/a/../admin",
		"https://box.ts.net/admin/",
		"https://box.ts.net/admin%23x",
	} {
		if pathPol.Allows(policy.Target{Endpoint: bypass, HostID: "h1"}) {
			t.Fatalf("expected deny /admin to block %q", bypass)
		}
	}
}

func TestDialAddresses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		endpoint string
		want     []string
	}{
		{
			endpoint: "devbox",
			want:     []string{"https://devbox:443", "https://devbox:7297", "http://devbox:7297"},
		},
		{
			endpoint: "https://devbox",
			want:     []string{"https://devbox:443"},
		},
		{
			endpoint: "10.0.0.5:7297",
			want:     []string{"https://10.0.0.5:7297", "http://10.0.0.5:7297"},
		},
		{
			endpoint: "devbox.",
			want:     []string{"https://devbox.:443", "https://devbox.:7297", "http://devbox.:7297"},
		},
		{
			endpoint: "https://alice@DEVBOX:0443/",
			want:     []string{"https://alice@devbox:443"},
		},
		{
			endpoint: "[FD7A:0000::0001]:07297",
			want:     []string{"https://[fd7a::1]:7297", "http://[fd7a::1]:7297"},
		},
		{
			endpoint: "[::ffff:10.0.0.5]:7297",
			want:     []string{"https://10.0.0.5:7297", "http://10.0.0.5:7297"},
		},
		{
			endpoint: "unix:///tmp/lab.sock",
			want:     []string{"unix:///tmp/lab.sock"},
		},
		{
			endpoint: " /tmp/lab.sock ",
			want:     []string{"/tmp/lab.sock"},
		},
		{
			endpoint: "bad?.ts.net",
			want:     nil,
		},
	}

	for _, tc := range tests {
		got := policy.DialAddresses(tc.endpoint)
		if !slices.Equal(got, tc.want) {
			t.Errorf("DialAddresses(%q) = %v, want %v", tc.endpoint, got, tc.want)
		}
	}
}
