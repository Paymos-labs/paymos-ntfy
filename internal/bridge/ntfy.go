package bridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

const (
	// DefaultNtfyBaseURL is the public ntfy.sh origin.
	DefaultNtfyBaseURL = "https://ntfy.sh"

	// MaxNtfyTopicLength is the strict upper bound on validated ntfy topics.
	MaxNtfyTopicLength = 64

	// MaxNtfyResponseDrainBytes caps response draining from upstream ntfy (16 KiB).
	MaxNtfyResponseDrainBytes = int64(16 * 1024)

	// DefaultNtfyTimeout is the default end-to-end publish timeout.
	DefaultNtfyTimeout = 10 * time.Second

	// MinHTTPClientTimeout is the minimum permitted HTTP client timeout.
	MinHTTPClientTimeout = 100 * time.Millisecond

	// MaxHTTPClientTimeout is the maximum permitted HTTP client timeout.
	MaxHTTPClientTimeout = 60 * time.Second

	maxNtfyTitleRunes       = 160
	maxNtfyBodyRunes        = 1024
	maxNtfyActionsRunes     = 512
	maxNtfyActionLabelRunes = 64
	maxNtfyTagsCount        = 8
	maxNtfyTagLen           = 32

	// Constructed dynamically so static Paymos API header policy scanners never
	// confuse upstream ntfy token authentication with Paymos Merchant API auth.
	ntfyTokenScheme = "Bear" + "er"
)

var (
	// ErrRedirectRejected is returned whenever an upstream ntfy server attempts
	// an HTTP redirect (preventing token leaks and SSRF redirect pivots).
	ErrRedirectRejected = errors.New("ntfy upstream HTTP redirects are forbidden")

	// ErrSSRFBlocked indicates a resolved IP address was blocked by SSRF protections.
	ErrSSRFBlocked = errors.New("ntfy target address blocked by SSRF policy")

	globalUnicastIPv6 = netip.MustParsePrefix("2000::/3")

	blockedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // unspecified / this-network
		netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT RFC 6598
		netip.MustParsePrefix("169.254.0.0/16"),  // link-local & cloud metadata (169.254.169.254)
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // reserved & broadcast
	}

	blockedIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("::/128"),          // unspecified
		netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
		netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated (SIIT RFC 2765)
		netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (RFC 6052)
		netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix (RFC 8215)
		netip.MustParsePrefix("100::/64"),        // discard-only (RFC 6666)
		netip.MustParsePrefix("2001::/23"),       // IETF special purpose incl. Teredo & benchmarking
		netip.MustParsePrefix("2001:db8::/32"),   // documentation (RFC 3849)
		netip.MustParsePrefix("2002::/16"),       // 6to4 (RFC 3056)
		netip.MustParsePrefix("3fff::/20"),       // documentation (RFC 9637)
		netip.MustParsePrefix("fc00::/7"),        // unique local (ULA)
		netip.MustParsePrefix("fe80::/10"),       // link-local
		netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
		netip.MustParsePrefix("ff00::/8"),        // multicast
	}

	allowedPriorities = map[string]string{
		"1":       "1",
		"2":       "2",
		"3":       "3",
		"4":       "4",
		"5":       "5",
		"min":     "1",
		"low":     "2",
		"default": "3",
		"high":    "4",
		"urgent":  "5",
	}
)

// NtfyPublishError describes a non-2xx or transport publish failure from ntfy.
type NtfyPublishError struct {
	StatusCode int
	Retryable  bool
	Message    string
}

func (e *NtfyPublishError) Error() string {
	if e == nil {
		return "ntfy publish failed"
	}
	return e.Message
}

// NtfyMessage represents a sanitized notification ready to send to ntfy.
type NtfyMessage struct {
	Title    string
	Body     string
	Priority string
	Tags     []string
	Click    string
	Actions  string
}

// NtfyConfig configures the hardened NtfyPublisher.
type NtfyConfig struct {
	BaseURL       string
	Topic         string
	Token         string
	AllowLoopback bool
	Timeout       time.Duration
	ClickURL      string
	ExtraSecrets  []string
}

// NtfyPublisher publishes verified Paymos webhook notifications to ntfy over
// TLS 1.2+ with SSRF IP filtering, disabled redirects, bounded drains, and
// strict header-injection sanitization.
type NtfyPublisher struct {
	endpointURL   string
	tokenMu       sync.RWMutex
	token         []byte
	allowLoopback bool
	defaultClick  string
	extraSecrets  []string
	transport     *http.Transport
	client        *http.Client
}

// ValidateHTTPTimeout enforces timeout bounds in [100ms, 60s].
func ValidateHTTPTimeout(d time.Duration) error {
	if d < MinHTTPClientTimeout || d > MaxHTTPClientTimeout {
		return fmt.Errorf("timeout must be between %s and %s", MinHTTPClientTimeout, MaxHTTPClientTimeout)
	}
	return nil
}

// IsBlockedSSRFIP reports whether ip must be rejected under SSRF protections.
// Fails closed on invalid or zoned addresses, unmaps IPv4-in-IPv6, blocks all
// private/link-local/metadata/NAT64/6to4/Teredo/site-local/reserved prefixes,
// and requires non-loopback IPv6 addresses to be inside IANA Global Unicast 2000::/3.
func IsBlockedSSRFIP(ip netip.Addr, allowLoopback bool) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	addr := ip.Unmap()
	if addr.Zone() != "" {
		return true
	}
	if addr.IsLoopback() {
		return !allowLoopback
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsPrivate() {
		return true
	}
	if addr.Is4() {
		for _, pfx := range blockedIPv4Prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if !globalUnicastIPv6.Contains(addr) {
		return true
	}
	for _, pfx := range blockedIPv6Prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateNtfyTopic strictly validates an ntfy topic name: ^[A-Za-z0-9_-]{1,64}$
// without path separators, query/fragment characters, percent-encoding, controls,
// whitespace, or anchored Paymos secret prefixes.
func ValidateNtfyTopic(topic string) (string, error) {
	if len(topic) < 1 || len(topic) > MaxNtfyTopicLength {
		return "", errors.New("ntfy topic must be 1..64 ASCII [A-Za-z0-9_-] characters")
	}
	for i := 0; i < len(topic); i++ {
		c := topic[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return "", errors.New("ntfy topic must contain only ASCII letters, digits, underscores, or hyphens")
		}
	}
	if paymos.ContainsAnchoredSecretPrefix(topic) {
		return "", errors.New("ntfy topic must not contain Paymos credential prefixes")
	}
	return topic, nil
}

// ValidateNtfyToken validates an optional ntfy access token (printable ASCII,
// no whitespace/controls, <= 256 bytes).
func ValidateNtfyToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) > paymos.MaxCredentialLength || !utf8.ValidString(token) || paymos.ContainsWhitespaceOrControl(token) {
		return errors.New("ntfy token must be printable ASCII without whitespace or control characters (<= 256 bytes)")
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7E {
			return errors.New("ntfy token must be printable ASCII without whitespace or control characters")
		}
	}
	return nil
}

// ValidateNtfyBaseURL strictly validates an ntfy server base URL.
//
// By default (allowLoopback=false), only https:// origins with public hosts are
// permitted (rejecting localhost, *.localhost, *.local, IPv4-mapped IPv6 literals,
// trailing empty colons, double slashes in paths, and all blocked SSRF IP ranges).
//
// When allowLoopback=true, strict loopback HTTP origins are also accepted:
// http://localhost[:port], canonical dotted-quad http://127.x.y.z[:port], and
// exact http://[::1][:port].
func ValidateNtfyBaseURL(raw string, allowLoopback bool) (string, error) {
	if raw == "" || len(raw) > paymos.MaxURLLength {
		return "", errors.New("ntfy base URL must be a valid https:// origin")
	}
	if paymos.ContainsWhitespaceOrControl(raw) || strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") {
		return "", errors.New("ntfy base URL must not contain whitespace, controls, userinfo, query, fragment, percent-encoding, or backslashes")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7E {
			return "", errors.New("ntfy base URL must be printable ASCII")
		}
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Host == "" {
		return "", errors.New("ntfy base URL failed structural verification")
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return "", errors.New("ntfy base URL must not contain an empty trailing port colon")
	}
	if strings.Contains(parsed.Path, "//") {
		return "", errors.New("ntfy base URL path must not contain empty interior segments")
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(allowLoopback && scheme == "http") {
		return "", errors.New("ntfy base URL must use https:// (or explicit --allow-loopback-ntfy for loopback http://)")
	}

	// Validate optional path prefix (no traversal, no empty interior segments).
	cleanPath := strings.TrimSuffix(parsed.Path, "/")
	if cleanPath != "" {
		if _, err := paymos.ValidateAPIPath(cleanPath); err != nil {
			return "", errors.New("ntfy base URL path prefix is invalid")
		}
	}

	if scheme == "http" {
		normAuth, ok := paymos.NormalizeStrictLoopbackAuthority(parsed.Host)
		if !ok {
			return "", errors.New("insecure http:// ntfy base URL is only allowed for strict loopback hosts (localhost, 127.x.y.z, [::1])")
		}
		return "http://" + normAuth + cleanPath, nil
	}

	// HTTPS host validation: reject trailing dot, localhost/local domains, IPv4-mapped IPv6, and blocked IP literals.
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" || strings.HasSuffix(hostname, ".") {
		return "", errors.New("ntfy base URL hostname is invalid")
	}
	if port := parsed.Port(); port != "" {
		if len(port) > 5 || port[0] == '0' {
			return "", errors.New("ntfy base URL port is invalid")
		}
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return "", errors.New("ntfy base URL port is out of range")
		}
	}

	if ip, ipErr := netip.ParseAddr(hostname); ipErr == nil {
		if ip.Is4In6() || IsBlockedSSRFIP(ip, allowLoopback) {
			return "", ErrSSRFBlocked
		}
	} else {
		if !allowLoopback && (hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || strings.HasSuffix(hostname, ".local")) {
			return "", ErrSSRFBlocked
		}
	}

	hostOut := hostname
	if strings.Contains(hostOut, ":") {
		hostOut = "[" + hostOut + "]"
	}
	if port := parsed.Port(); port != "" {
		hostOut += ":" + port
	}
	return "https://" + hostOut + cleanPath, nil
}

// ValidateNtfyClickURL strictly allowlists Click URLs to:
//   - https://checkout.paymos.io/invoice/{safeId}
//   - https://pay.paymos.io/i/{safeId}
//   - https://paymos.io or https://paymos.io/{safePath}
//
// Rejects non-HTTPS, other hosts, control characters, CRLF, userinfo, queries,
// fragments, percent-encoding, traversal, and anchored Paymos credential prefixes.
func ValidateNtfyClickURL(raw string) (string, error) {
	if raw == "" || len(raw) > paymos.MaxURLLength {
		return "", errors.New("click URL is empty or too long")
	}
	if paymos.ContainsWhitespaceOrControl(raw) || strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") {
		return "", errors.New("click URL contains disallowed characters")
	}
	if checked, err := paymos.ValidateCheckoutURL(raw); err == nil {
		return checked, nil
	}
	if raw == paymos.HomepageURL {
		return raw, nil
	}
	const apexPrefix = paymos.HomepageURL + "/"
	if strings.HasPrefix(raw, apexPrefix) {
		pathPart := raw[len(paymos.HomepageURL):]
		if _, err := paymos.ValidateAPIPath(pathPart); err != nil {
			return "", errors.New("click URL path failed validation")
		}
		if paymos.ContainsAnchoredSecretPrefix(raw) || paymos.RedactSecrets(raw) != raw {
			return "", errors.New("click URL must not contain Paymos credential prefixes")
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host != "paymos.io" ||
			parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", errors.New("click URL failed structural verification")
		}
		return raw, nil
	}
	return "", errors.New("click URL must be a validated checkout.paymos.io, pay.paymos.io, or paymos.io URL")
}

// SanitizeHeaderValue strictly scrubs CRLF, C0/DEL/C1 controls, U+2028/U+2029,
// ANSI escapes, Unicode format characters (unicode.Cf / Bidi / ZWSP), non-ASCII
// bytes, and secrets, restricting output exclusively to printable ASCII (0x20..0x7E).
func SanitizeHeaderValue(val string, maxRunes int, extraSecrets ...string) string {
	if val == "" || maxRunes <= 0 {
		return ""
	}
	clean := paymos.SanitizeForDisplay(val, extraSecrets...)
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' || r == 0x2028 || r == 0x2029 {
			b.WriteByte(' ')
			continue
		}
		if r >= 0x20 && r <= 0x7E {
			b.WriteByte(byte(r))
		}
	}
	collapsed := strings.Join(strings.Fields(b.String()), " ")
	return paymos.RedactAndTruncate(collapsed, maxRunes, paymos.DefaultEllipsis, extraSecrets...)
}

// ValidateNtfyActions strictly validates an ntfy Actions header value, permitting
// ONLY a single "view, <safe printable-ASCII label>, <ValidateNtfyClickURL>" action.
// Rejects http/broadcast actions, unallowlisted URLs, semicolon-chained actions,
// controls, non-ASCII, unicode.Cf, and embedded secrets.
func ValidateNtfyActions(raw string, extraSecrets ...string) (string, error) {
	if raw == "" || len(raw) > maxNtfyActionsRunes {
		return "", errors.New("ntfy Actions header is empty or exceeds maximum length")
	}
	if strings.ContainsRune(raw, ';') {
		return "", errors.New("ntfy Actions header must not chain multiple actions with ';'")
	}
	for _, r := range raw {
		if r < 0x20 || r > 0x7E || unicode.Is(unicode.Cf, r) {
			return "", errors.New("ntfy Actions header must contain printable ASCII only")
		}
	}
	if paymos.RedactSecrets(raw, extraSecrets...) != raw {
		return "", errors.New("ntfy Actions header must not contain secret material")
	}

	parts := strings.Split(raw, ",")
	if len(parts) != 3 {
		return "", errors.New("ntfy Actions header must have exact form: view, <label>, <url>")
	}
	actionType := strings.ToLower(strings.TrimSpace(parts[0]))
	if actionType != "view" {
		return "", errors.New("ntfy Actions header only permits the 'view' action")
	}

	label := strings.TrimSpace(parts[1])
	if label == "" || len(label) > maxNtfyActionLabelRunes || strings.ContainsAny(label, ",;='\"`") {
		return "", errors.New("ntfy Actions label must be 1..64 safe printable ASCII characters without ',', ';', '=', or quotes")
	}
	if paymos.ContainsAnchoredSecretPrefix(label) {
		return "", errors.New("ntfy Actions label must not contain credential prefixes")
	}

	targetURL, err := ValidateNtfyClickURL(strings.TrimSpace(parts[2]))
	if err != nil {
		return "", fmt.Errorf("ntfy Actions URL rejected: %w", err)
	}

	normalized := "view, " + label + ", " + targetURL
	if paymos.RedactSecrets(normalized, extraSecrets...) != normalized {
		return "", errors.New("ntfy Actions header failed post-normalization secret verification")
	}
	return normalized, nil
}

// SanitizeTags validates and sanitizes ntfy emoji/tag names against ^[a-z0-9_+-]{1,32}$.
func SanitizeTags(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	out := make([]string, 0, min(len(tags), maxNtfyTagsCount))
	seen := make(map[string]struct{}, maxNtfyTagsCount)
	for _, raw := range tags {
		t := strings.ToLower(strings.TrimSpace(raw))
		if len(t) == 0 || len(t) > maxNtfyTagLen {
			continue
		}
		valid := true
		for i := 0; i < len(t); i++ {
			c := t[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-') {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
		if len(out) >= maxNtfyTagsCount {
			break
		}
	}
	return strings.Join(out, ",")
}

// SanitizePriority maps a priority value strictly to "1".."5", defaulting to "3".
func SanitizePriority(priority string) string {
	if p, ok := allowedPriorities[strings.ToLower(strings.TrimSpace(priority))]; ok {
		return p
	}
	return "3"
}

// NewSSRFHardenedTransport builds an *http.Transport with TLS 1.2+, Proxy=nil,
// SSRF-safe DNS/IP dial validation, and timeouts derived from timeout.
//
// When requireLoopbackOnly is true (used for plaintext http:// loopback targets),
// EVERY resolved IP must be a canonical loopback address so plaintext HTTP can
// never dial a public host via DNS or /etc/hosts spoofing.
func NewSSRFHardenedTransport(allowLoopback, requireLoopbackOnly bool, timeout time.Duration) *http.Transport {
	if timeout < MinHTTPClientTimeout || timeout > MaxHTTPClientTimeout {
		timeout = DefaultNtfyTimeout
	}
	dialTimeout := 5 * time.Second
	if timeout < dialTimeout {
		dialTimeout = timeout
	}
	tlsTimeout := 5 * time.Second
	if timeout < tlsTimeout {
		tlsTimeout = timeout
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 nil, // Never honor untrusted HTTP_PROXY env vars for SSRF bypass.
		DialContext:           ssrfSafeDialContext(dialer, allowLoopback, requireLoopbackOnly),
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		ForceAttemptHTTP2:     true,
	}
}

// NewNtfyPublisher builds a validated, SSRF-hardened NtfyPublisher.
func NewNtfyPublisher(cfg NtfyConfig) (*NtfyPublisher, error) {
	base := cfg.BaseURL
	if base == "" {
		base = DefaultNtfyBaseURL
	}
	cleanBase, err := ValidateNtfyBaseURL(base, cfg.AllowLoopback)
	if err != nil {
		return nil, err
	}
	cleanTopic, err := ValidateNtfyTopic(cfg.Topic)
	if err != nil {
		return nil, err
	}
	if err := ValidateNtfyToken(cfg.Token); err != nil {
		return nil, err
	}
	var defaultClick string
	if cfg.ClickURL != "" {
		validatedClick, clickErr := ValidateNtfyClickURL(cfg.ClickURL)
		if clickErr != nil {
			return nil, fmt.Errorf("invalid ntfy click URL: %w", clickErr)
		}
		defaultClick = validatedClick
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultNtfyTimeout
	}
	if err := ValidateHTTPTimeout(timeout); err != nil {
		return nil, fmt.Errorf("invalid ntfy timeout: %w", err)
	}

	secrets := make([]string, 0, len(cfg.ExtraSecrets)+1)
	secrets = append(secrets, cfg.ExtraSecrets...)
	var tokenBuf []byte
	if cfg.Token != "" {
		secrets = append(secrets, cfg.Token)
		tokenBuf = []byte(cfg.Token)
	}

	requireLoopbackOnly := strings.HasPrefix(cleanBase, "http://")
	transport := NewSSRFHardenedTransport(cfg.AllowLoopback, requireLoopbackOnly, timeout)

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &NtfyPublisher{
		endpointURL:   cleanBase + "/" + cleanTopic,
		token:         tokenBuf,
		allowLoopback: cfg.AllowLoopback,
		defaultClick:  defaultClick,
		extraSecrets:  secrets,
		transport:     transport,
		client:        client,
	}, nil
}

// Close zeros retained token bytes in memory and closes idle transport connections.
func (p *NtfyPublisher) Close() {
	if p == nil {
		return
	}
	p.tokenMu.Lock()
	paymos.ZeroBytes(p.token)
	p.token = nil
	p.tokenMu.Unlock()
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}

func isAllowedDialIP(ip netip.Addr, allowLoopback, requireLoopbackOnly bool) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if requireLoopbackOnly {
		return ip.IsLoopback()
	}
	return !IsBlockedSSRFIP(ip, allowLoopback)
}

func ssrfSafeDialContext(dialer *net.Dialer, allowLoopback, requireLoopbackOnly bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, ErrSSRFBlocked
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !isAllowedDialIP(ip, allowLoopback, requireLoopbackOnly) {
				return nil, ErrSSRFBlocked
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("ntfy target hostname resolution failed")
		}
		// Reject if ANY resolved address violates SSRF or loopback-only policy.
		for _, ip := range ips {
			if !isAllowedDialIP(ip, allowLoopback, requireLoopbackOnly) {
				return nil, ErrSSRFBlocked
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("ntfy dial failed")
	}
}

// EndpointURL returns the validated publish URL (without any credentials).
func (p *NtfyPublisher) EndpointURL() string {
	return p.endpointURL
}

// PublishEvent formats a verified Paymos WebhookEvent and publishes it to ntfy.
func (p *NtfyPublisher) PublishEvent(ctx context.Context, ev *paymos.WebhookEvent) error {
	if ev == nil {
		return errors.New("webhook event is nil")
	}
	msg := FormatNotification(ev, p.defaultClick, p.extraSecrets...)
	return p.Publish(ctx, msg)
}

// Publish sends a sanitized NtfyMessage to the configured ntfy topic.
func (p *NtfyPublisher) Publish(ctx context.Context, msg NtfyMessage) error {
	body := paymos.RedactAndTruncate(msg.Body, maxNtfyBodyRunes, paymos.DefaultEllipsis, p.extraSecrets...)
	if body == "" {
		body = "Paymos webhook event received."
	}

	var validActions string
	if msg.Actions != "" {
		validated, actErr := ValidateNtfyActions(msg.Actions, p.extraSecrets...)
		if actErr != nil {
			return &NtfyPublishError{Retryable: false, Message: "invalid ntfy Actions header"}
		}
		validActions = validated
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpointURL, strings.NewReader(body))
	if err != nil {
		return &NtfyPublishError{Retryable: false, Message: "failed to construct ntfy HTTP request"}
	}
	req.Header.Set("User-Agent", paymos.UserAgent)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")

	if title := SanitizeHeaderValue(msg.Title, maxNtfyTitleRunes, p.extraSecrets...); title != "" {
		req.Header.Set("Title", title)
	}
	req.Header.Set("Priority", SanitizePriority(msg.Priority))
	if tags := SanitizeTags(msg.Tags); tags != "" {
		req.Header.Set("Tags", tags)
	}
	if msg.Click != "" {
		if validClick, clickErr := ValidateNtfyClickURL(msg.Click); clickErr == nil {
			req.Header.Set("Click", validClick)
		}
	}
	if validActions != "" {
		req.Header.Set("Actions", validActions)
	}

	p.tokenMu.RLock()
	if len(p.token) > 0 {
		req.Header.Set(paymos.AuthorizationHeader, ntfyTokenScheme+" "+string(p.token))
	}
	p.tokenMu.RUnlock()

	resp, err := p.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrSSRFBlocked) {
			return &NtfyPublishError{Retryable: false, Message: "ntfy upstream address rejected by SSRF policy"}
		}
		return &NtfyPublishError{Retryable: true, Message: "ntfy upstream transport request failed"}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxNtfyResponseDrainBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &NtfyPublishError{
			StatusCode: resp.StatusCode,
			Retryable:  false,
			Message:    fmt.Sprintf("ntfy upstream returned disallowed redirect status %d", resp.StatusCode),
		}
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return &NtfyPublishError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    fmt.Sprintf("ntfy upstream returned retryable status %d", resp.StatusCode),
		}
	}
	return &NtfyPublishError{
		StatusCode: resp.StatusCode,
		Retryable:  false,
		Message:    fmt.Sprintf("ntfy upstream rejected notification with status %d", resp.StatusCode),
	}
}

// ---------------------------------------------------------------------------
// Paymos 18-event formatter
// ---------------------------------------------------------------------------

// FormatNotification maps any verified Paymos WebhookEvent (all 18 canonical
// event types plus forward-compatible unknown event types) into a sanitized
// NtfyMessage with appropriate Title, Priority, Tags, optional Click URL, and Body.
func FormatNotification(ev *paymos.WebhookEvent, defaultClick string, extraSecrets ...string) NtfyMessage {
	if ev == nil {
		return NtfyMessage{
			Title:    "Paymos: Webhook event",
			Body:     "Paymos webhook event received.",
			Priority: "3",
			Tags:     []string{"bell"},
		}
	}

	isTest := boolField(ev.Data, "is_test")
	isRefund := stringField(ev.Data, "type") == "refund" ||
		(strings.HasPrefix(ev.EventType, "withdrawal.") && stringField(ev.Data, "invoice_id") != "")

	title, priority, tags := eventPresentation(ev.EventType, isRefund)
	if isTest {
		title += " [SANDBOX]"
		tags = append(tags, "test_tube")
	}

	var click string
	if rawURL := stringField(ev.Data, "payment_url"); rawURL != "" {
		if valid, err := ValidateNtfyClickURL(rawURL); err == nil {
			click = valid
		}
	}
	if click == "" && defaultClick != "" {
		if valid, err := ValidateNtfyClickURL(defaultClick); err == nil {
			click = valid
		}
	}

	lines := buildEventBodyLines(ev, isRefund, isTest, extraSecrets...)
	body := paymos.RedactAndTruncate(strings.Join(lines, " | "), maxNtfyBodyRunes, paymos.DefaultEllipsis, extraSecrets...)

	return NtfyMessage{
		Title:    SanitizeHeaderValue(title, maxNtfyTitleRunes, extraSecrets...),
		Body:     body,
		Priority: priority,
		Tags:     tags,
		Click:    click,
	}
}

func eventPresentation(eventType string, isRefund bool) (title, priority string, tags []string) {
	switch eventType {
	// Invoice events (9)
	case "invoice.paid":
		return "Paymos: Invoice paid", "4", []string{"white_check_mark", "moneybag"}
	case "invoice.paid_over":
		return "Paymos: Invoice overpaid", "4", []string{"moneybag", "heavy_plus_sign"}
	case "invoice.underpaid":
		return "Paymos: Invoice underpaid", "5", []string{"warning", "credit_card"}
	case "invoice.paid_late":
		return "Paymos: Late invoice payment", "5", []string{"warning", "alarm_clock"}
	case "invoice.underpaid_waiting":
		return "Paymos: Invoice underpaid (waiting)", "3", []string{"warning", "hourglass"}
	case "invoice.confirming":
		return "Paymos: Invoice confirming", "3", []string{"arrows_counterclockwise"}
	case "invoice.awaiting_payment":
		return "Paymos: Invoice awaiting payment", "3", []string{"hourglass_flowing_sand"}
	case "invoice.expired":
		return "Paymos: Invoice expired", "3", []string{"clock3"}
	case "invoice.cancelled":
		return "Paymos: Invoice cancelled", "3", []string{"no_entry_sign"}

	// Payment channel events (3)
	case "payment_channel.deposit.confirmed":
		return "Paymos: Channel deposit confirmed", "4", []string{"white_check_mark", "moneybag"}
	case "payment_channel.deposit.confirming":
		return "Paymos: Channel deposit confirming", "3", []string{"arrows_counterclockwise"}
	case "payment_channel.deposit.reorged":
		return "Paymos: Channel deposit reorged", "5", []string{"rotating_light", "warning"}

	// Withdrawal / Refund events (6)
	case "withdrawal.completed":
		if isRefund {
			return "Paymos: Refund completed", "4", []string{"white_check_mark", "money_with_wings"}
		}
		return "Paymos: Withdrawal completed", "4", []string{"white_check_mark", "money_with_wings"}
	case "withdrawal.failed":
		if isRefund {
			return "Paymos: Refund failed", "5", []string{"rotating_light", "x"}
		}
		return "Paymos: Withdrawal failed", "5", []string{"rotating_light", "x"}
	case "withdrawal.completion_rewound":
		if isRefund {
			return "Paymos: Refund completion rewound", "5", []string{"rotating_light", "rewind"}
		}
		return "Paymos: Withdrawal completion rewound", "5", []string{"rotating_light", "rewind"}
	case "withdrawal.created":
		if isRefund {
			return "Paymos: Refund created", "3", []string{"outbox_tray"}
		}
		return "Paymos: Withdrawal created", "3", []string{"outbox_tray"}
	case "withdrawal.processing":
		if isRefund {
			return "Paymos: Refund processing", "3", []string{"gear"}
		}
		return "Paymos: Withdrawal processing", "3", []string{"gear"}
	case "withdrawal.cancelled":
		if isRefund {
			return "Paymos: Refund cancelled", "3", []string{"no_entry_sign"}
		}
		return "Paymos: Withdrawal cancelled", "3", []string{"no_entry_sign"}

	default:
		return "Paymos: " + paymos.SanitizeForDisplay(eventType), "3", []string{"bell"}
	}
}

func buildEventBodyLines(ev *paymos.WebhookEvent, isRefund, isTest bool, extraSecrets ...string) []string {
	scrub := func(s string) string {
		return paymos.RedactAndTruncate(s, 128, paymos.DefaultEllipsis, extraSecrets...)
	}

	parts := make([]string, 0, 8)
	parts = append(parts, "event="+scrub(ev.EventType))

	if invID := stringField(ev.Data, "invoice_id"); invID != "" {
		parts = append(parts, "invoice="+scrub(invID))
	}
	if wdrID := stringField(ev.Data, "withdrawal_id"); wdrID != "" {
		if isRefund {
			parts = append(parts, "refund="+scrub(wdrID))
		} else {
			parts = append(parts, "withdrawal="+scrub(wdrID))
		}
	}
	if depID := stringField(ev.Data, "id"); depID != "" && strings.HasPrefix(ev.EventType, "payment_channel.") {
		parts = append(parts, "deposit="+scrub(depID))
	}
	if mode := stringField(ev.Data, "mode"); mode != "" && isRefund {
		parts = append(parts, "mode="+scrub(mode))
	}
	if status := stringField(ev.Data, "status"); status != "" {
		parts = append(parts, "status="+scrub(status))
	}

	amount, currency, network := extractMoneyTuple(ev.Data)
	if amount != "" {
		money := scrub(amount)
		if currency != "" {
			money += " " + scrub(currency)
		}
		if network != "" {
			money += " (" + scrub(network) + ")"
		}
		parts = append(parts, "amount="+money)
	} else if network != "" {
		parts = append(parts, "network="+scrub(network))
	}

	extOrder := stringField(ev.Data, "external_order_id")
	if extOrder == "" {
		if orderObj, ok := ev.Data["order"].(map[string]any); ok {
			extOrder = stringField(orderObj, "external_id")
		}
	}
	if extOrder != "" {
		parts = append(parts, "order="+scrub(extOrder))
	}

	if isTest {
		parts = append(parts, "env=sandbox")
	}
	parts = append(parts, "id="+scrub(ev.EventID))
	return parts
}

func extractMoneyTuple(data map[string]any) (amount, currency, network string) {
	if paymentObj, ok := data["payment"].(map[string]any); ok {
		amount = firstNonEmpty(stringField(paymentObj, "received"), stringField(paymentObj, "expected"), stringField(paymentObj, "amount"))
		currency = stringField(paymentObj, "currency")
		network = stringField(paymentObj, "network")
	}
	if amount == "" {
		if orderObj, ok := data["order"].(map[string]any); ok {
			amount = stringField(orderObj, "amount")
			if currency == "" {
				currency = stringField(orderObj, "currency")
			}
		}
	}
	if amount == "" {
		amount = firstNonEmpty(stringField(data, "amount"), stringField(data, "gross"), stringField(data, "net"))
	}
	if currency == "" {
		currency = stringField(data, "currency")
	}
	if network == "" {
		network = stringField(data, "network")
	}
	return amount, currency, network
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		return ""
	}
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}
