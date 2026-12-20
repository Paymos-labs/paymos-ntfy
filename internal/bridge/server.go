package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

const (
	// DefaultWebhookPath is the default HTTP path accepting Paymos webhooks.
	DefaultWebhookPath = "/webhooks/paymos"

	// DefaultHealthPath is the health check endpoint.
	DefaultHealthPath = "/healthz"

	// DefaultServerMaxHeaderBytes limits incoming HTTP request headers to 16 KiB.
	DefaultServerMaxHeaderBytes = 16 * 1024

	// DefaultMaxConcurrentWebhooks bounds in-flight webhook deliveries.
	DefaultMaxConcurrentWebhooks = 64
)

// EventPublisher is the narrow interface used by Server to forward verified
// Paymos webhook events to ntfy.
type EventPublisher interface {
	PublishEvent(ctx context.Context, ev *paymos.WebhookEvent) error
}

// ServerConfig configures the hardened Paymos-to-ntfy HTTP bridge server.
type ServerConfig struct {
	WebhookPath           string
	PrimarySecret         string
	PreviousSecret        string
	ToleranceSeconds      int64
	MaxBodyBytes          int64
	RequireKnownEventType bool
	Publisher             EventPublisher
	ReplayStore           *InMemoryReplayStore
	Clock                 func() time.Time
}

// Server implements http.Handler for the Paymos-to-ntfy webhook bridge.
type Server struct {
	webhookPath           string
	secretMu              sync.RWMutex
	primarySecret         []byte
	previousSecret        []byte
	toleranceSeconds      int64
	maxBodyBytes          int64
	requireKnownEventType bool
	publisher             EventPublisher
	replay                *InMemoryReplayStore
	clock                 func() time.Time
	sem                   chan struct{}
}

// ValidateWebhookPath validates the configured HTTP mount path for Paymos webhooks.
func ValidateWebhookPath(p string) (string, error) {
	if p == "" {
		return DefaultWebhookPath, nil
	}
	if p == DefaultHealthPath {
		return "", errors.New("webhook path must not collide with /healthz")
	}
	clean, err := paymos.ValidateAPIPath(p)
	if err != nil {
		return "", errors.New("webhook path must be a clean ASCII path starting with '/'")
	}
	return clean, nil
}

// NewServer constructs a validated Paymos-to-ntfy HTTP webhook bridge handler.
//
// Note: PrimarySecret may be empty at construction time; when empty or invalid,
// incoming webhooks fail closed with uniform HTTP 401 and constant-work dummy
// HMAC so zero secret-presence information is exposed.
func NewServer(cfg ServerConfig) (*Server, error) {
	webhookPath, err := ValidateWebhookPath(cfg.WebhookPath)
	if err != nil {
		return nil, err
	}
	if cfg.ToleranceSeconds < paymos.MinWebhookToleranceSeconds || cfg.ToleranceSeconds > paymos.MaxWebhookToleranceSeconds {
		return nil, errors.New("webhook tolerance must be between 0 and 86400 seconds")
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody == 0 {
		maxBody = paymos.MaxWebhookPayloadBytes
	}
	if maxBody < 1 || maxBody > paymos.MaxWebhookPayloadBytes {
		return nil, errors.New("max body bytes must be between 1 and 1048576")
	}
	if cfg.Publisher == nil {
		return nil, errors.New("ntfy event publisher is required")
	}
	replay := cfg.ReplayStore
	if replay == nil {
		replay, err = NewInMemoryReplayStore(DefaultReplayMaxEntries, DefaultReplayTTL, cfg.Clock)
		if err != nil {
			return nil, err
		}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	var primaryBuf, prevBuf []byte
	if cfg.PrimarySecret != "" {
		primaryBuf = []byte(cfg.PrimarySecret)
	}
	if cfg.PreviousSecret != "" {
		prevBuf = []byte(cfg.PreviousSecret)
	}

	return &Server{
		webhookPath:           webhookPath,
		primarySecret:         primaryBuf,
		previousSecret:        prevBuf,
		toleranceSeconds:      cfg.ToleranceSeconds,
		maxBodyBytes:          maxBody,
		requireKnownEventType: cfg.RequireKnownEventType,
		publisher:             cfg.Publisher,
		replay:                replay,
		clock:                 clock,
		sem:                   make(chan struct{}, DefaultMaxConcurrentWebhooks),
	}, nil
}

// Close safely zeros retained in-memory signing secret byte slices under Lock.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.secretMu.Lock()
	paymos.ZeroBytes(s.primarySecret)
	paymos.ZeroBytes(s.previousSecret)
	s.primarySecret = nil
	s.previousSecret = nil
	s.secretMu.Unlock()
}

// NewHTTPServer wraps handler in a production-hardened *http.Server using default timeouts.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return NewHTTPServerWithWriteTimeout(addr, handler, DefaultNtfyTimeout)
}

// NewHTTPServerWithWriteTimeout wraps handler in a production-hardened *http.Server
// whose WriteTimeout is safely derived from the configured upstream ntfyTimeout.
func NewHTTPServerWithWriteTimeout(addr string, handler http.Handler, ntfyTimeout time.Duration) *http.Server {
	if ntfyTimeout < MinHTTPClientTimeout || ntfyTimeout > MaxHTTPClientTimeout {
		ntfyTimeout = DefaultNtfyTimeout
	}
	writeTimeout := ntfyTimeout + 10*time.Second
	if writeTimeout < 20*time.Second {
		writeTimeout = 20 * time.Second
	}
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    DefaultServerMaxHeaderBytes,
	}
}

func extractStrictLiteralPath(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	if r.URL.RawPath != "" || strings.Contains(r.URL.Path, "%") {
		return "", false
	}
	if r.RequestURI != "" {
		rawPath := r.RequestURI
		if idx := strings.IndexAny(rawPath, "?#"); idx >= 0 {
			rawPath = rawPath[:idx]
		}
		if rawPath != r.URL.Path || strings.Contains(rawPath, "%") {
			return "", false
		}
		return rawPath, true
	}
	return r.URL.Path, true
}

// ServeHTTP dispatches /healthz and the configured webhook path with strict
// literal-path routing (rejecting percent-encoded paths with 404) and panic recovery.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler {
				panic(http.ErrAbortHandler)
			}
			paymos.WriteProblemDetails(
				w,
				paymos.NewProblemDetails(http.StatusInternalServerError, "internal_error", "Internal Server Error", "An internal error occurred."),
				nil,
			)
		}
	}()

	if r == nil || r.URL == nil {
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusBadRequest, "invalid_request", "Bad Request", "Webhook request is missing."),
			nil,
		)
		return
	}

	routePath, ok := extractStrictLiteralPath(r)
	if !ok {
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusNotFound, "not_found", "Not Found", "The requested endpoint does not exist."),
			nil,
		)
		return
	}

	switch routePath {
	case DefaultHealthPath:
		s.handleHealthz(w, r)
	case s.webhookPath:
		s.handleWebhook(w, r)
	default:
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusNotFound, "not_found", "Not Found", "The requested endpoint does not exist."),
			nil,
		)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Health endpoint requires HTTP GET or HEAD."),
			map[string]string{"Allow": "GET, HEAD"},
		)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "ok",
		"service": "paymos-ntfy",
		"version": paymos.Version,
	})
}

func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	// Bound concurrent in-flight webhook reads/publishes.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusServiceUnavailable, "unavailable", "Service Unavailable", "Webhook bridge is temporarily at capacity."),
			map[string]string{"Retry-After": "1"},
		)
		return
	}

	// Enforce server-side connection-level cap via http.MaxBytesReader before reading.
	// ReadAndValidateWebhookHTTP preserves early 413 on declared Content-Length > maxBodyBytes.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	}

	// 1..5: Strict HTTP framing (405 + Allow: POST, 400 CL/TE, 413 BEFORE 415,
	//       415 Content-Encoding, 400 forbidden alias/duplicate signature, 401 missing).
	rawBody, sigHeader, framingErr := paymos.ReadAndValidateWebhookHTTP(r, s.maxBodyBytes)
	if framingErr != nil {
		paymos.WriteProblemDetails(w, framingErr.Problem(), framingErr.ExtraHeaders)
		return
	}

	// 6. Snapshot signing secrets under RLock and zero local copies after verification.
	s.secretMu.RLock()
	primaryCopy := append([]byte(nil), s.primarySecret...)
	prevCopy := append([]byte(nil), s.previousSecret...)
	s.secretMu.RUnlock()
	defer paymos.ZeroBytes(primaryCopy)
	defer paymos.ZeroBytes(prevCopy)

	nowUnix := s.clock().Unix()
	verRes := paymos.VerifyWebhookSignatureDetailedBytes(
		rawBody,
		sigHeader,
		primaryCopy,
		prevCopy,
		paymos.VerifyOptions{
			MaxAgeSeconds:        paymos.Int64Ptr(s.toleranceSeconds),
			MaxFutureSkewSeconds: paymos.Int64Ptr(s.toleranceSeconds),
			MaxPayloadBytes:      paymos.Int64Ptr(s.maxBodyBytes),
			NowUnix:              paymos.Int64Ptr(nowUnix),
		},
	)
	if !verRes.Valid {
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusUnauthorized, "invalid_signature", "Unauthorized", "Webhook signature verification failed."),
			nil,
		)
		return
	}

	// 7. Strict RFC 8259 JSON envelope parsing & validation.
	event, err := paymos.ParseWebhookEvent(rawBody, s.requireKnownEventType)
	if err != nil {
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusBadRequest, "invalid_payload", "Bad Request", "Webhook payload is invalid."),
			nil,
		)
		return
	}
	event.VerifiedTimestamp = verRes.Timestamp
	event.MatchedSecret = verRes.MatchedSecret

	// 8. Acquire ownership-token replay lease.
	ownerToken, acquired, err := s.replay.TryAcquire(event.EventID)
	if err != nil {
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusBadRequest, "invalid_payload", "Bad Request", "Webhook event identifier is invalid."),
			nil,
		)
		return
	}
	safeEventID := paymos.RedactSecrets(event.EventID)
	safeEventType := paymos.RedactSecrets(event.EventType)
	if !acquired {
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"status":     "duplicate",
			"event_id":   safeEventID,
			"event_type": safeEventType,
		})
		return
	}

	// 9. Publish to ntfy; automatically roll back replay lease on ANY failure or panic
	//    so Paymos retries deliver cleanly.
	var pubErr error
	panicked := true
	func() {
		defer func() {
			if panicked {
				s.replay.Release(event.EventID, ownerToken)
			}
		}()
		pubErr = s.publisher.PublishEvent(r.Context(), event)
		panicked = false
	}()

	if pubErr != nil {
		s.replay.Release(event.EventID, ownerToken)
		var ntfyErr *NtfyPublishError
		if errors.As(pubErr, &ntfyErr) && !ntfyErr.Retryable {
			paymos.WriteProblemDetails(
				w,
				paymos.NewProblemDetails(http.StatusBadGateway, "upstream_rejected", "Bad Gateway", "Upstream ntfy rejected the notification."),
				nil,
			)
			return
		}
		paymos.WriteProblemDetails(
			w,
			paymos.NewProblemDetails(http.StatusServiceUnavailable, "upstream_unavailable", "Service Unavailable", "Upstream ntfy notification delivery failed; safe to retry."),
			nil,
		)
		return
	}

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":     "delivered",
		"event_id":   safeEventID,
		"event_type": safeEventType,
	})
}

func writeJSONResponse(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ValidateListenAddress strictly validates a TCP host:port listen address using
// net.SplitHostPort and verifying a numeric port in [0, 65535].
func ValidateListenAddress(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || paymos.ContainsWhitespaceOrControl(trimmed) {
		return "", errors.New("listen address must be a valid host:port")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil || portStr == "" {
		return "", errors.New("listen address must be formatted as host:port")
	}
	if len(portStr) > 5 || (len(portStr) > 1 && portStr[0] == '0') {
		return "", errors.New("listen port must be a canonical integer between 0 and 65535")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return "", errors.New("listen port must be numeric")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", errors.New("listen port must be between 0 and 65535")
	}
	if host != "" && strings.ContainsAny(host, `/\?#%@;`) {
		return "", errors.New("listen host contains disallowed characters")
	}
	return net.JoinHostPort(host, portStr), nil
}
