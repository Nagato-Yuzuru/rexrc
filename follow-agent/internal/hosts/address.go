package hosts

import (
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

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
		return []origin{{"ssh", ""}} // an explicit port would override Port in ssh_config
	default:
		return []origin{{s.scheme, s.port}}
	}
}

// DialAddresses returns the explicit addresses Rex should dial for address, so
// that `rex -S` cannot resolve a bare name as a saved host label.
// It returns nil when address is not valid.
func DialAddresses(address rex.Host) []rex.Host {
	trimmed := strings.TrimSpace(string(address))
	if _, isUnix := UnixSocketPath(trimmed); isUnix {
		return []rex.Host{rex.Host(trimmed)}
	}
	spec, ok := parseNetSpec(trimmed)
	if !ok {
		return nil
	}
	authority := spec.host
	if strings.Contains(authority, ":") {
		authority = "[" + authority + "]"
	}
	if spec.user != "" {
		authority = spec.user + "@" + authority
	}
	origins := spec.origins()
	out := make([]rex.Host, 0, len(origins))
	for _, o := range origins {
		portSuffix := ""
		if o.port != "" {
			portSuffix = ":" + o.port
		}
		out = append(out, rex.Host(o.scheme+"://"+authority+portSuffix+spec.urlPath))
	}
	return out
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

func parseNetSpec(raw string) (netSpec, bool) {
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
		return parsePairSpec(u)
	}

	user, ok := parseNetUser(u.User)
	if !ok {
		return netSpec{}, false
	}
	host, port, ok := splitAndValidateHostPort(u)
	if !ok {
		return netSpec{}, false
	}
	if hasScheme && port == "" && !hasKnownDefaultPort(u.Scheme) {
		return netSpec{}, false
	}
	urlPath, ok := normalizeURLPath(u.Path)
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

func parsePairSpec(u *url.URL) (netSpec, bool) {
	if u.User != nil || u.Path != "" || u.Host == "" || strings.Contains(u.Host, ":") {
		return netSpec{}, false
	}
	host := strings.ToLower(u.Host)
	if !validHostName(host) {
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

func splitAndValidateHostPort(u *url.URL) (string, string, bool) {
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

	host, ok := normalizeHostOrIPv4(strings.ToLower(u.Hostname()))
	if ok && u.Scheme == "ssh" {
		host = u.Hostname() // ssh_config matches Host patterns by case
	}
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

func normalizeHostOrIPv4(hostname string) (string, bool) {
	if hostname == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if !addr.Is4() {
			return "", false
		}
		return addr.String(), true
	}
	if !validHostName(hostname) {
		return "", false
	}
	return hostname, true
}

func validHostName(hostname string) bool {
	trimmed := strings.TrimSuffix(hostname, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return false
	}
	var lastLabel string
	for label := range strings.SplitSeq(trimmed, ".") {
		if label == "" || !validHostLabel(label) {
			return false
		}
		lastLabel = label
	}
	// Reject non-canonical numeric/hex/short IPv4 forms (e.g. 10.0.0.05, 10.0.5, 0x0a000005)
	// that netip.ParseAddr rejects but OS resolvers still resolve as IPv4.
	if isNumericHostLabel(lastLabel) {
		return false
	}
	return true
}

func validHostLabel(label string) bool {
	for i := range len(label) {
		c := label[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '-' || c == '_'
		if !isAlpha && !isDigit && !isPunct {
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

func normalizeURLPath(rawPath string) (string, bool) {
	if rawPath == "" {
		return "", true
	}
	if strings.ContainsAny(rawPath, "?[]*") {
		return "", false
	}
	cleaned := path.Clean(rawPath)
	if cleaned == "/" || cleaned == "." {
		return "", true
	}
	return cleaned, true
}
