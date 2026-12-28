// Package policy loads and evaluates TOML allow/deny rules deciding which
// remote Rex servers this device may forward its SSH agent to.
package policy

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"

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

	allow, err := compileRules("allow", raw.Allow, true)
	if err != nil {
		return Policy{}, err
	}
	deny, err := compileRules("deny", raw.Deny, false)
	if err != nil {
		return Policy{}, err
	}

	for _, devName := range slices.Sorted(maps.Keys(raw.Devices)) {
		scope := raw.Devices[devName]
		devAllow, err := compileRules("devices."+devName+".allow", scope.Allow, true)
		if err != nil {
			return Policy{}, err
		}
		devDeny, err := compileRules("devices."+devName+".deny", scope.Deny, false)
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

func compileRules(scope string, rules []rawRule, requireEndpoint bool) ([]compiledRule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		compiled, err := compileRule(r, requireEndpoint)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", scope, i, err)
		}
		out = append(out, compiled)
	}
	return out, nil
}

func compileRule(r rawRule, requireEndpoint bool) (compiledRule, error) {
	if requireEndpoint && r.Endpoint == "" {
		return compiledRule{}, fmt.Errorf("allow rule must set endpoint: %w", ErrInvalidConfig)
	}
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
	return m.matchHostAndPath(target, true) && !slices.ContainsFunc(target.origins(), func(o origin) bool {
		return !m.matchOrigin(o)
	})
}

func (m netEndpointMatcher) matchAny(raw string) bool {
	target, ok := parseNetSpec(raw, false)
	if !ok || (m.spec.user != "" && target.user != "" && m.spec.user != target.user) {
		return false
	}
	return m.matchHostAndPath(target, false) && slices.ContainsFunc(target.origins(), m.matchOrigin)
}

func (m netEndpointMatcher) matchHostAndPath(target netSpec, exactTrailingDot bool) bool {
	ruleHost := m.spec.host
	targetHost := target.host
	if !exactTrailingDot {
		// DNS allows an optional trailing root dot; allow requires exact spelling, while
		// deny blocks both forms so a trailing dot never bypasses a block rule.
		ruleHost = strings.TrimSuffix(ruleHost, ".")
		targetHost = strings.TrimSuffix(targetHost, ".")
	}
	return globMatch(ruleHost, targetHost) &&
		(m.spec.urlPath == "" || globMatch(m.spec.urlPath, target.urlPath))
}

func (m netEndpointMatcher) matchOrigin(o origin) bool {
	return (m.spec.scheme == "" || m.spec.scheme == o.scheme) &&
		(m.spec.port == "" || m.spec.port == o.port)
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
	case s.scheme == "pair":
		return []origin{{"pair", ""}}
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

// DialAddresses returns the explicit addresses Rex should dial for endpoint so
// `rex -S` cannot resolve a bare name as a saved host label.
// Unix socket endpoints return [trimmed]; network endpoints expand every origin
// as scheme://[user@]host:port[path] while preserving any trailing dot on host.
// It returns nil when endpoint is not a valid saved endpoint.
func DialAddresses(endpoint string) []string {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return nil
	}
	if _, isUnix := UnixSocketPath(trimmed); isUnix {
		return []string{trimmed}
	}
	spec, ok := parseNetSpec(trimmed, false)
	if !ok {
		return nil
	}
	if spec.scheme == "pair" {
		return []string{"pair://" + spec.host}
	}
	host := spec.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	userPrefix := ""
	if spec.user != "" {
		userPrefix = spec.user + "@"
	}
	origins := spec.origins()
	out := make([]string, 0, len(origins))
	for _, o := range origins {
		out = append(out, o.scheme+"://"+userPrefix+host+":"+o.port+spec.urlPath)
	}
	return out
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
	for _, part := range []string{spec.host, spec.urlPath} {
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
	if s == "" {
		return netSpec{}, false
	}
	if _, isUnix := UnixSocketPath(s); isUnix {
		return netSpec{}, false
	}
	if strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) || strings.ContainsAny(s, "?#\\%") {
		return netSpec{}, false
	}
	// "~/x.sock" would otherwise parse as a host named "~" and never match the socket.
	if strings.HasPrefix(s, "~") {
		return netSpec{}, false
	}

	schemeIdx := strings.Index(s, "://")
	slashIdx := strings.IndexByte(s, '/')
	hasScheme := schemeIdx >= 0 && (slashIdx < 0 || schemeIdx < slashIdx)
	toParse := "//" + s
	rawAuthority, _, _ := strings.Cut(s, "/")
	if hasScheme {
		if schemeIdx == 0 {
			return netSpec{}, false
		}
		toParse = s
		rawAuthority, _, _ = strings.Cut(s[schemeIdx+len("://"):], "/")
	}
	if strings.Count(rawAuthority, "@") > 1 {
		return netSpec{}, false
	}

	u, err := url.Parse(toParse)
	if err != nil || u.Opaque != "" || strings.EqualFold(u.Scheme, "unix") {
		return netSpec{}, false
	}
	if u.Scheme == "pair" {
		return parsePairSpec(u, allowGlob)
	}

	user, ok := parseNetUser(u.User)
	if !ok {
		return netSpec{}, false
	}
	host, port, ok := splitAndValidateHostPort(u, allowGlob)
	if !ok {
		return netSpec{}, false
	}
	if hasScheme && port == "" && !hasKnownDefaultPort(u.Scheme) {
		return netSpec{}, false
	}
	urlPath, ok := normalizeURLPath(u.Path, allowGlob)
	if !ok {
		return netSpec{}, false
	}

	return netSpec{
		scheme:  u.Scheme,
		user:    user,
		host:    host,
		port:    port,
		urlPath: urlPath,
	}, true
}

func parsePairSpec(u *url.URL, allowGlob bool) (netSpec, bool) {
	if u.User != nil || u.Path != "" || u.Host == "" || strings.Contains(u.Host, ":") {
		return netSpec{}, false
	}
	host := strings.ToLower(u.Host)
	if !validHostName(host, allowGlob) {
		return netSpec{}, false
	}
	return netSpec{scheme: "pair", host: host}, true
}

func parseNetUser(userinfo *url.Userinfo) (string, bool) {
	if userinfo == nil {
		return "", true
	}
	if _, hasPass := userinfo.Password(); hasPass {
		return "", false
	}
	user := userinfo.Username()
	if user == "" || !validUserName(user) {
		return "", false
	}
	return user, true
}

func validUserName(user string) bool {
	for i := range len(user) {
		c := user[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '.' || c == '-' || c == '_'
		if !isAlpha && !isDigit && !isPunct {
			return false
		}
	}
	return true
}

func hasKnownDefaultPort(scheme string) bool {
	switch scheme {
	case "https", "http", "ssh":
		return true
	default:
		return false
	}
}

func splitAndValidateHostPort(u *url.URL, allowGlob bool) (string, string, bool) {
	if u.Host == "" {
		return "", "", false
	}
	if strings.HasPrefix(u.Host, "[") {
		port, ok := parseBracketedPort(u.Host)
		if !ok {
			return "", "", false
		}
		host, ok := normalizeBracketedIPv6(strings.ToLower(u.Hostname()))
		return host, port, ok
	}

	var port string
	switch strings.Count(u.Host, ":") {
	case 0:
	case 1:
		_, rawPort, _ := strings.Cut(u.Host, ":")
		var ok bool
		port, ok = normalizePort(rawPort)
		if !ok {
			return "", "", false
		}
	default:
		return "", "", false
	}

	host, ok := normalizeHostOrIPv4(strings.ToLower(u.Hostname()), allowGlob)
	return host, port, ok
}

func parseBracketedPort(rawHost string) (string, bool) {
	_, afterBracket, hasClose := strings.Cut(rawHost, "]")
	if !hasClose {
		return "", false
	}
	if afterBracket == "" {
		return "", true
	}
	rawPort, hasColon := strings.CutPrefix(afterBracket, ":")
	if !hasColon {
		return "", false
	}
	return normalizePort(rawPort)
}

func normalizePort(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return "", false
		}
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n == 0 {
		return "", false
	}
	return strconv.FormatUint(n, 10), true
}

func normalizeBracketedIPv6(hostname string) (string, bool) {
	addr, err := netip.ParseAddr(hostname)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

func normalizeHostOrIPv4(hostname string, allowGlob bool) (string, bool) {
	if hostname == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if !addr.Is4() {
			return "", false
		}
		return addr.String(), true
	}
	if !validHostName(hostname, allowGlob) {
		return "", false
	}
	return hostname, true
}

func validHostName(hostname string, allowGlob bool) bool {
	trimmed := strings.TrimSuffix(hostname, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return false
	}
	var lastLabel string
	for label := range strings.SplitSeq(trimmed, ".") {
		if label == "" || !validHostLabel(label, allowGlob) {
			return false
		}
		lastLabel = label
	}
	// Reject non-canonical numeric/hex/short IPv4 forms (e.g. 10.0.0.05, 10.0.5, 0x0a000005)
	// that netip.ParseAddr rejects but OS resolvers still resolve as IPv4.
	if !strings.Contains(hostname, "*") && isNumericHostLabel(lastLabel) {
		return false
	}
	return true
}

func validHostLabel(label string, allowGlob bool) bool {
	for i := range len(label) {
		c := label[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '-' || c == '_'
		isWild := allowGlob && c == '*'
		if !isAlpha && !isDigit && !isPunct && !isWild {
			return false
		}
	}
	return true
}

func isNumericHostLabel(label string) bool {
	if hexDigits, isHex := strings.CutPrefix(label, "0x"); isHex && hexDigits != "" {
		return !strings.ContainsFunc(hexDigits, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'a' || r > 'f')
		})
	}
	return !strings.ContainsFunc(label, func(r rune) bool {
		return r < '0' || r > '9'
	})
}

func normalizeURLPath(rawPath string, allowGlob bool) (string, bool) {
	if rawPath == "" {
		return "", true
	}
	if strings.ContainsAny(rawPath, "?[]") {
		return "", false
	}
	if !allowGlob && strings.Contains(rawPath, "*") {
		return "", false
	}
	cleaned := path.Clean(rawPath)
	if cleaned == "/" || cleaned == "." {
		return "", true
	}
	if _, err := path.Match(cleaned, ""); err != nil {
		return "", false
	}
	return cleaned, true
}
