// Package policy loads and evaluates TOML allow/deny rules deciding which
// remote Rex servers this device may forward its SSH agent to.
package policy

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// ErrInvalidConfig indicates a missing required policy file, malformed TOML,
// unknown configuration keys, or an invalid rule definition.
var ErrInvalidConfig = errors.New("invalid policy config")

// Source names one TOML policy file to load.
type Source struct {
	Path     fspath.Path
	Optional bool // missing optional files contribute no rules
}

type fileStamp struct {
	path        fspath.Path
	exists      bool
	size        int64
	modTimeNano int64
}

// Fingerprint records the stat metadata of policy sources to detect edits.
type Fingerprint struct {
	files []fileStamp
}

// Equal reports whether f and other observed identical file metadata.
func (f Fingerprint) Equal(other Fingerprint) bool {
	return slices.Equal(f.files, other.files)
}

// Stat captures the current filesystem fingerprint of sources without parsing them.
func Stat(sources []Source) (Fingerprint, error) {
	stamps := make([]fileStamp, 0, len(sources))
	for _, src := range sources {
		stamp, err := statSource(src)
		if err != nil {
			return Fingerprint{}, err
		}
		stamps = append(stamps, stamp)
	}
	return Fingerprint{files: stamps}, nil
}

func statSource(src Source) (fileStamp, error) {
	if src.Path.IsZero() {
		return fileStamp{}, fmt.Errorf("empty policy source path: %w", ErrInvalidConfig)
	}
	info, err := os.Stat(src.Path.String())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && src.Optional {
			return fileStamp{path: src.Path, exists: false}, nil
		}
		return fileStamp{}, fmt.Errorf("stat policy %s: %w: %v", src.Path, ErrInvalidConfig, err)
	}
	if info.IsDir() {
		return fileStamp{}, fmt.Errorf("policy %s is a directory: %w", src.Path, ErrInvalidConfig)
	}
	return fileStamp{
		path:        src.Path,
		exists:      true,
		size:        info.Size(),
		modTimeNano: info.ModTime().UnixNano(),
	}, nil
}

// Target carries the verified identity of a candidate remote Rex server.
type Target struct {
	Endpoint string
	HostID   rex.HostID
	Account  string // empty means unknown: it fails allow rules and triggers deny rules that name an account
}

// Policy decides which remote Rex servers may receive this device's SSH agent.
// Its zero value denies every target.
type Policy struct {
	allow []compiledRule
	deny  []compiledRule
}

//go:generate go test -run=^TestCommittedSchemaMatchesCode$ -update

type rawFile struct {
	Allow   []rawRule                 `toml:"allow" json:"allow,omitempty" jsonschema:"Remote server rules allowed to receive this Mac's forwarded SSH agent."`
	Deny    []rawRule                 `toml:"deny" json:"deny,omitempty" jsonschema:"Remote server rules denied even when matched by an allow rule."`
	Devices map[string]rawDeviceScope `toml:"devices" json:"devices,omitempty" jsonschema:"Per-Mac allow and deny rules keyed by macOS ComputerName."`
}

type rawDeviceScope struct {
	Allow []rawRule `toml:"allow" json:"allow,omitempty" jsonschema:"Additional allow rules active only on this Mac."`
	Deny  []rawRule `toml:"deny" json:"deny,omitempty" jsonschema:"Additional deny rules active only on this Mac."`
}

type rawRule struct {
	Endpoint nonBlank `toml:"endpoint" json:"endpoint,omitempty" jsonschema:"Network hostname glob (such as *.example.ts.net) or local Unix socket path glob (such as unix:///tmp/lab-*.sock)."`
	HostID   nonBlank `toml:"host_id" json:"host_id,omitempty" jsonschema:"Persistent remote server.status host_id UUID."`
	Account  nonBlank `toml:"account" json:"account,omitempty" jsonschema:"Remote OS account name reported by server.whoami."`
}

// nonBlank is a rule value that must say something when its key is present.
// A blank value would otherwise read as "no constraint" and widen the rule.
type nonBlank string

// UnmarshalTOML implements toml.Unmarshaler.
func (n *nonBlank) UnmarshalTOML(value any) error {
	text, ok := value.(string)
	if !ok {
		return fmt.Errorf("rule value %v must be a string: %w", value, ErrInvalidConfig)
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return fmt.Errorf("rule value must not be blank: %w", ErrInvalidConfig)
	}
	*n = nonBlank(trimmed)
	return nil
}

type compiledRule struct {
	endpoint endpointMatcher // nil when the rule constrains only host_id
	hostID   rex.HostID
	account  string
}

// Load parses and merges all sources for device.
// Every rule in every present file is validated, including sections for other devices.
func Load(sources []Source, device rex.Device) (Policy, Fingerprint, error) {
	var merged Policy
	stamps := make([]fileStamp, 0, len(sources))

	for _, src := range sources {
		stamp, err := statSource(src)
		if err != nil {
			return Policy{}, Fingerprint{}, err
		}
		stamps = append(stamps, stamp)
		if !stamp.exists {
			continue
		}
		data, err := os.ReadFile(src.Path.String())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && src.Optional {
				stamps[len(stamps)-1] = fileStamp{path: src.Path, exists: false}
				continue
			}
			return Policy{}, Fingerprint{}, fmt.Errorf("reading policy %s: %w: %v", src.Path, ErrInvalidConfig, err)
		}
		filePolicy, err := Parse(data, device)
		if err != nil {
			return Policy{}, Fingerprint{}, fmt.Errorf("%s: %w", src.Path, err)
		}
		merged.allow = append(merged.allow, filePolicy.allow...)
		merged.deny = append(merged.deny, filePolicy.deny...)
	}

	return merged, Fingerprint{files: stamps}, nil
}

// Parse compiles one TOML policy document for device.
func Parse(data []byte, device rex.Device) (Policy, error) {
	var raw rawFile
	md, err := toml.Decode(string(data), &raw)
	if err != nil {
		return Policy{}, fmt.Errorf("decoding TOML: %w: %v", ErrInvalidConfig, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return Policy{}, fmt.Errorf("unknown key %q: %w", undecoded[0].String(), ErrInvalidConfig)
	}

	allow, err := compileRules("allow", raw.Allow)
	if err != nil {
		return Policy{}, err
	}
	deny, err := compileRules("deny", raw.Deny)
	if err != nil {
		return Policy{}, err
	}

	for _, devName := range slices.Sorted(maps.Keys(raw.Devices)) {
		scope := raw.Devices[devName]
		devAllow, err := compileRules("devices."+devName+".allow", scope.Allow)
		if err != nil {
			return Policy{}, err
		}
		devDeny, err := compileRules("devices."+devName+".deny", scope.Deny)
		if err != nil {
			return Policy{}, err
		}
		if rex.Device(devName) == device {
			allow = append(allow, devAllow...)
			deny = append(deny, devDeny...)
		}
	}

	return Policy{allow: allow, deny: deny}, nil
}

func compileRules(scope string, rules []rawRule) ([]compiledRule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		compiled, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", scope, i, err)
		}
		out = append(out, compiled)
	}
	return out, nil
}

func compileRule(r rawRule) (compiledRule, error) {
	if r.Endpoint == "" && r.HostID == "" {
		return compiledRule{}, fmt.Errorf("rule must set endpoint or host_id: %w", ErrInvalidConfig)
	}

	var matcher endpointMatcher
	if r.Endpoint != "" {
		var err error
		matcher, err = parseEndpointMatcher(string(r.Endpoint))
		if err != nil {
			return compiledRule{}, err
		}
	}

	return compiledRule{
		endpoint: matcher,
		hostID:   rex.HostID(r.HostID),
		account:  string(r.Account),
	}, nil
}

// IsEmpty reports whether p has no allow rules and therefore denies everything.
func (p Policy) IsEmpty() bool {
	return len(p.allow) == 0
}

// NeedsProbe reports whether endpoint could possibly be authorized once its
// remote server.status (and server.whoami) are queried.
// Endpoints rejected here need not be contacted at all.
func (p Policy) NeedsProbe(endpoint string) bool {
	if !wellFormed(endpoint) {
		return false
	}
	if slices.ContainsFunc(p.deny, func(r compiledRule) bool {
		return r.hostID == "" && r.account == "" && r.mayCoverEndpoint(endpoint)
	}) {
		return false
	}
	return slices.ContainsFunc(p.allow, func(r compiledRule) bool {
		return r.coversEndpoint(endpoint)
	})
}

// NeedsAccount reports whether evaluating endpoint with hostID depends on
// knowing the remote OS account from `server.whoami`.
func (p Policy) NeedsAccount(endpoint string, hostID rex.HostID) bool {
	usesAccount := func(r compiledRule) bool {
		return r.account != "" && (r.hostID == "" || r.hostID == hostID)
	}
	return slices.ContainsFunc(p.allow, func(r compiledRule) bool {
		return usesAccount(r) && r.coversEndpoint(endpoint)
	}) || slices.ContainsFunc(p.deny, func(r compiledRule) bool {
		return usesAccount(r) && r.mayCoverEndpoint(endpoint)
	})
}

// Allows reports whether t satisfies at least one allow rule and no deny rule.
// It rejects an endpoint it cannot parse, because no deny rule could match one.
func (p Policy) Allows(t Target) bool {
	if !wellFormed(t.Endpoint) {
		return false
	}
	if slices.ContainsFunc(p.deny, func(r compiledRule) bool { return r.denies(t) }) {
		return false
	}
	return slices.ContainsFunc(p.allow, func(r compiledRule) bool { return r.allows(t) })
}

func wellFormed(endpoint string) bool {
	if _, isUnix := UnixSocketPath(endpoint); isUnix {
		return true
	}
	_, ok := parseNetSpec(endpoint, false)
	return ok
}

// coversEndpoint reports whether the rule holds for every address endpoint can reach.
func (r compiledRule) coversEndpoint(endpoint string) bool {
	return r.endpoint == nil || r.endpoint.matchAll(endpoint)
}

// mayCoverEndpoint reports whether the rule holds for any address endpoint can reach.
func (r compiledRule) mayCoverEndpoint(endpoint string) bool {
	return r.endpoint == nil || r.endpoint.matchAny(endpoint)
}

// allows requires certainty: anything unknown about t fails the rule.
func (r compiledRule) allows(t Target) bool {
	return r.coversEndpoint(t.Endpoint) &&
		(r.hostID == "" || r.hostID == t.HostID) &&
		(r.account == "" || r.account == t.Account)
}

// denies applies on suspicion: anything unknown about t counts as a match.
func (r compiledRule) denies(t Target) bool {
	return r.mayCoverEndpoint(t.Endpoint) &&
		(r.hostID == "" || t.HostID == "" || r.hostID == t.HostID) &&
		(r.account == "" || t.Account == "" || r.account == t.Account)
}

// endpointMatcher matches either local Unix socket paths or network endpoints.
// A saved network endpoint can leave out its scheme, port or user, so one text
// may stand for several addresses.
//
//sumtype:decl
type endpointMatcher interface {
	matchAll(raw string) bool
	matchAny(raw string) bool
}

type unixEndpointMatcher struct {
	pattern string
}

func (m unixEndpointMatcher) matchAll(raw string) bool {
	sockPath, ok := UnixSocketPath(raw)
	return ok && globMatch(m.pattern, sockPath.ToSlash())
}

func (m unixEndpointMatcher) matchAny(raw string) bool { return m.matchAll(raw) }

type netEndpointMatcher struct {
	spec netSpec
}

func (m netEndpointMatcher) matchAll(raw string) bool {
	target, ok := parseNetSpec(raw, false)
	if !ok || (m.spec.user != "" && m.spec.user != target.user) {
		return false
	}
	return m.matchHostAndPath(target) && !slices.ContainsFunc(target.origins(), func(o origin) bool {
		return !m.matchOrigin(o)
	})
}

func (m netEndpointMatcher) matchAny(raw string) bool {
	target, ok := parseNetSpec(raw, false)
	if !ok || (m.spec.user != "" && target.user != "" && m.spec.user != target.user) {
		return false
	}
	return m.matchHostAndPath(target) && slices.ContainsFunc(target.origins(), m.matchOrigin)
}

func (m netEndpointMatcher) matchHostAndPath(target netSpec) bool {
	return globMatch(m.spec.host, target.host) &&
		(m.spec.urlPath == "" || globMatch(m.spec.urlPath, target.urlPath))
}

func (m netEndpointMatcher) matchOrigin(o origin) bool {
	return (m.spec.scheme == "" || m.spec.scheme == o.scheme) &&
		(m.spec.port == "" || globMatch(m.spec.port, o.port))
}

func globMatch(pattern, value string) bool {
	matched, err := path.Match(pattern, value)
	return err == nil && matched
}

// origin is one scheme and port that Rex may connect to.
type origin struct {
	scheme string
	port   string
}

// bareNameOrigins lists what `rex -S NAME` tries for a name without scheme or port.
func bareNameOrigins() []origin {
	return []origin{{"https", "443"}, {"https", "7297"}, {"http", "7297"}}
}

func (s netSpec) origins() []origin {
	switch {
	case s.scheme == "" && s.port == "":
		return bareNameOrigins()
	case s.scheme == "":
		return []origin{{"https", s.port}, {"http", s.port}}
	case s.port == "" && s.scheme == "https":
		return []origin{{"https", "443"}}
	case s.port == "" && s.scheme == "http":
		return []origin{{"http", "80"}}
	case s.port == "" && s.scheme == "ssh":
		return []origin{{"ssh", "22"}}
	default:
		return []origin{{s.scheme, s.port}}
	}
}

// ExplicitAddresses returns the addresses Rex tries for a bare host name, each with
// a scheme and port so that `rex -S` cannot read it as a host label.
// It returns nil when endpoint is not a bare host name.
func ExplicitAddresses(endpoint string) []string {
	spec, ok := parseNetSpec(endpoint, false)
	if !ok || spec.scheme != "" || spec.port != "" || spec.urlPath != "" {
		return nil
	}
	name := strings.TrimSuffix(strings.TrimSpace(endpoint), "/")
	var out []string
	for _, o := range bareNameOrigins() {
		out = append(out, o.scheme+"://"+name+":"+o.port)
	}
	return out
}

// HasPort reports whether endpoint names a port, which makes `rex -S` treat it as
// an address and never as a host label.
func HasPort(endpoint string) bool {
	spec, ok := parseNetSpec(endpoint, false)
	return ok && spec.port != ""
}

func parseEndpointMatcher(pattern string) (endpointMatcher, error) {
	if sockPattern, ok := UnixSocketPath(pattern); ok {
		slashPattern := sockPattern.ToSlash()
		if err := validateGlob(slashPattern); err != nil {
			return nil, fmt.Errorf("invalid unix endpoint pattern %q: %w: %v", pattern, ErrInvalidConfig, err)
		}
		return unixEndpointMatcher{pattern: slashPattern}, nil
	}
	spec, ok := parseNetSpec(pattern, true)
	if !ok {
		return nil, fmt.Errorf("invalid network endpoint pattern %q: %w", pattern, ErrInvalidConfig)
	}
	for _, part := range []string{spec.host, spec.port, spec.urlPath} {
		if part != "" {
			if err := validateGlob(part); err != nil {
				return nil, fmt.Errorf("invalid endpoint glob %q: %w: %v", pattern, ErrInvalidConfig, err)
			}
		}
	}
	return netEndpointMatcher{spec: spec}, nil
}

func validateGlob(pattern string) error {
	_, err := path.Match(pattern, "")
	return err
}

// UnixSocketPath extracts and cleans the filesystem socket path when raw is a
// Unix socket endpoint (`unix:///path`, `unix:/path`, `/path`, or `./path`).
func UnixSocketPath(raw string) (fspath.Path, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fspath.Path{}, false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") {
		return fspath.ParseSlash(s)
	}
	if len(s) < len("unix:") || !strings.EqualFold(s[:len("unix:")], "unix:") {
		return fspath.Path{}, false
	}
	rest := s[len("unix:"):]
	switch {
	case strings.HasPrefix(rest, "///"):
		rest = rest[2:]
	case strings.HasPrefix(rest, "//"):
		return fspath.Path{}, false
	case strings.HasPrefix(rest, "/"):
	default:
		return fspath.Path{}, false
	}
	unescaped, err := url.PathUnescape(rest)
	if err != nil || unescaped == "" {
		return fspath.Path{}, false
	}
	return fspath.ParseSlash(unescaped)
}

type netSpec struct {
	scheme  string
	user    string
	host    string
	port    string
	urlPath string
}

func parseNetSpec(raw string, allowGlob bool) (netSpec, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return netSpec{}, false
	}
	if _, isUnix := UnixSocketPath(s); isUnix {
		return netSpec{}, false
	}

	var spec netSpec
	rest := s
	if scheme, after, hasScheme := strings.Cut(s, "://"); hasScheme {
		if scheme == "" || strings.EqualFold(scheme, "unix") {
			return netSpec{}, false
		}
		spec.scheme = strings.ToLower(scheme)
		rest = after
	}
	if spec.scheme == "pair" {
		if rest == "" || (!allowGlob && !plainName(rest)) {
			return netSpec{}, false
		}
		spec.host = strings.ToLower(rest)
		return spec, true
	}

	authority, urlPath := splitAuthorityAndPath(rest)
	// "~/x.sock" would otherwise parse as a host named "~" and never match the socket.
	if authority == "" || strings.HasPrefix(authority, "~") {
		return netSpec{}, false
	}
	spec.urlPath = urlPath

	user, host, port, ok := parseAuthority(authority, allowGlob)
	if !ok {
		return netSpec{}, false
	}
	spec.user = user
	spec.host = host
	spec.port = port
	return spec, true
}

func splitAuthorityAndPath(rest string) (string, string) {
	authority, p, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || p == "" {
		return authority, ""
	}
	return authority, "/" + p
}

func parseAuthority(authority string, allowGlob bool) (string, string, string, bool) {
	var user string
	hostPort := authority
	if u, afterAt, hasAt := strings.Cut(authority, "@"); hasAt {
		if u == "" || strings.Contains(afterAt, "@") {
			return "", "", "", false
		}
		user = u
		hostPort = afterAt
	}
	host, port, ok := splitHostPortSpec(hostPort, allowGlob)
	if !ok || host == "" {
		return "", "", "", false
	}
	if !allowGlob && (!plainName(host) || !plainName(user)) {
		return "", "", "", false
	}
	return user, host, port, true
}

// plainName reports whether s has only characters that every URL parser reads the same
// way. Rex could take a name such as "evil.com#.ts.net" to mean another host than
// the one matched here.
func plainName(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		alphanumeric := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		return !alphanumeric && !strings.ContainsRune(".-_:", r)
	})
}

func splitHostPortSpec(hostPort string, allowGlob bool) (string, string, bool) {
	if host, port, handled, ok := splitBracketedIPv6(hostPort, allowGlob); handled {
		return host, port, ok
	}
	if strings.Count(hostPort, ":") == 0 {
		return strings.ToLower(hostPort), "", true
	}
	if before, after, ok := strings.CutLast(hostPort, ":"); ok && !strings.Contains(before, ":") {
		if !validPortSpec(after, allowGlob) {
			return "", "", false
		}
		return strings.ToLower(before), after, true
	}
	return "", "", false
}

func splitBracketedIPv6(hostPort string, allowGlob bool) (string, string, bool, bool) {
	if !strings.HasPrefix(hostPort, "[") {
		return "", "", false, false
	}
	closeIdx := strings.IndexByte(hostPort, ']')
	if closeIdx <= 1 || !strings.Contains(hostPort[:closeIdx], ":") {
		return "", "", false, false
	}
	inside := strings.ToLower(hostPort[1:closeIdx])
	tail := hostPort[closeIdx+1:]
	if tail == "" {
		return inside, "", true, true
	}
	port, hasColon := strings.CutPrefix(tail, ":")
	if !hasColon || !validPortSpec(port, allowGlob) {
		return "", "", true, false
	}
	return inside, port, true, true
}

func validPortSpec(port string, allowGlob bool) bool {
	if port == "" {
		return false
	}
	for _, r := range port {
		if r >= '0' && r <= '9' {
			continue
		}
		if allowGlob && (r == '*' || r == '?' || r == '[' || r == ']' || r == '-') {
			continue
		}
		return false
	}
	return true
}
