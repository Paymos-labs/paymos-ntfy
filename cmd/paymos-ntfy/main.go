// Command paymos-ntfy runs a zero-dependency Paymos-to-ntfy webhook bridge and CLI.
//
// Subcommands:
//   - serve:          Run the hardened HTTP webhook bridge forwarding verified Paymos events to ntfy.
//   - verify-webhook: Offline X-Webhook-Signature verifier reading raw bytes from a file or stdin.
//   - check-time:     Unsigned GET https://api.paymos.io/v1/time clock-skew check.
//   - version:        Print build version.
//
// Security note: Secrets (PAYMOS_WEBHOOK_SECRET, PAYMOS_PREVIOUS_WEBHOOK_SECRET,
// NTFY_TOKEN) are read exclusively from environment variables and are NEVER
// accepted via CLI flags so process listings (ps / /proc/cmdline) cannot leak them.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Paymos-labs/paymos-ntfy/internal/bridge"
	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

const (
	defaultListenAddr       = "127.0.0.1:8080"
	defaultCheckTimeMaxSkew = int64(60)
	maxTimeResponseBytes    = int64(16 * 1024)
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr, getenv)
	case "verify-webhook":
		return runVerifyWebhook(args[1:], stdin, stdout, stderr, getenv)
	case "check-time":
		return runCheckTime(ctx, args[1:], stdout, stderr)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "paymos-ntfy %s\n", paymos.Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", paymos.SanitizeForDisplay(args[0]))
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `paymos-ntfy - Paymos webhook bridge to ntfy & CLI

Usage:
  paymos-ntfy serve [flags]
  paymos-ntfy verify-webhook [flags]
  paymos-ntfy check-time [flags]
  paymos-ntfy version

Environment Variables (secrets are NEVER accepted as CLI flags):
  PAYMOS_WEBHOOK_SECRET           Primary Paymos webhook signing secret (whsec_*)
  PAYMOS_PREVIOUS_WEBHOOK_SECRET  Optional previous secret during key rotation (whsec_*)
  NTFY_TOKEN                      Optional ntfy access token for protected topics
  NTFY_TOPIC                      Optional default ntfy topic if --ntfy-topic is omitted

Documentation:
  https://paymos.io/docs/webhooks
  https://paymos.io/docs/webhooks/verify
`)
}

func writeSanitizedFlagError(stderr io.Writer, buf *bytes.Buffer, extraSecrets ...string) {
	if buf == nil || buf.Len() == 0 {
		return
	}
	msg := paymos.SanitizeForDisplay(buf.String(), extraSecrets...)
	if msg != "" {
		_, _ = fmt.Fprintln(stderr, msg)
	}
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	primarySecret := getenv("PAYMOS_WEBHOOK_SECRET")
	previousSecret := getenv("PAYMOS_PREVIOUS_WEBHOOK_SECRET")
	ntfyToken := getenv("NTFY_TOKEN")
	extraSecrets := collectNonEmpty(primarySecret, previousSecret, ntfyToken)

	var flagErrBuf bytes.Buffer
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(&flagErrBuf)

	listenAddr := fs.String("listen", defaultListenAddr, "TCP address to listen on")
	webhookPath := fs.String("path", bridge.DefaultWebhookPath, "HTTP path for Paymos webhooks")
	ntfyURL := fs.String("ntfy-url", bridge.DefaultNtfyBaseURL, "ntfy server base URL (https://...)")
	ntfyTopic := fs.String("ntfy-topic", getenv("NTFY_TOPIC"), "ntfy topic name ([A-Za-z0-9_-]{1,64})")
	allowLoopbackNtfy := fs.Bool("allow-loopback-ntfy", false, "Allow loopback http:// ntfy targets (localhost, 127.x.y.z, [::1])")
	tolerance := fs.Int64("tolerance", paymos.DefaultWebhookToleranceSeconds, "Webhook replay tolerance in seconds (0..86400)")
	replayTTL := fs.Duration("replay-ttl", bridge.DefaultReplayTTL, "In-memory replay deduplication TTL")
	replayMax := fs.Int("replay-max-entries", bridge.DefaultReplayMaxEntries, "Maximum tracked event IDs in replay store")
	clickURL := fs.String("click-url", "", "Optional fallback Click URL (checkout.paymos.io, pay.paymos.io, or paymos.io)")
	requireKnown := fs.Bool("require-known-events", false, "Reject unrecognized Paymos webhook event types")
	ntfyTimeout := fs.Duration("ntfy-timeout", bridge.DefaultNtfyTimeout, "Upstream ntfy HTTP publish timeout (100ms..60s)")

	if err := fs.Parse(args); err != nil {
		writeSanitizedFlagError(stderr, &flagErrBuf, extraSecrets...)
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "serve does not accept positional arguments")
		return 2
	}

	if err := bridge.ValidateHTTPTimeout(*ntfyTimeout); err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid --ntfy-timeout: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 2
	}

	cleanListen, err := bridge.ValidateListenAddress(*listenAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid --listen: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 2
	}
	cleanPath, err := bridge.ValidateWebhookPath(*webhookPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid --path: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 2
	}

	if primarySecret != "" {
		if err := paymos.ValidateWebhookSecret(primarySecret); err != nil {
			_, _ = fmt.Fprintf(stderr, "invalid PAYMOS_WEBHOOK_SECRET: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
			return 2
		}
	}
	if previousSecret != "" {
		if err := paymos.ValidateWebhookSecret(previousSecret); err != nil {
			_, _ = fmt.Fprintf(stderr, "invalid PAYMOS_PREVIOUS_WEBHOOK_SECRET: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
			return 2
		}
	}

	pub, err := bridge.NewNtfyPublisher(bridge.NtfyConfig{
		BaseURL:       *ntfyURL,
		Topic:         *ntfyTopic,
		Token:         ntfyToken,
		AllowLoopback: *allowLoopbackNtfy,
		Timeout:       *ntfyTimeout,
		ClickURL:      *clickURL,
		ExtraSecrets:  extraSecrets,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ntfy configuration error: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 2
	}
	defer pub.Close()

	replayStore, err := bridge.NewInMemoryReplayStore(*replayMax, *replayTTL, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "replay store configuration error: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 2
	}

	srvHandler, err := bridge.NewServer(bridge.ServerConfig{
		WebhookPath:           cleanPath,
		PrimarySecret:         primarySecret,
		PreviousSecret:        previousSecret,
		ToleranceSeconds:      *tolerance,
		MaxBodyBytes:          paymos.MaxWebhookPayloadBytes,
		RequireKnownEventType: *requireKnown,
		Publisher:             pub,
		ReplayStore:           replayStore,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "server configuration error: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 2
	}
	defer srvHandler.Close()

	ln, err := net.Listen("tcp", cleanListen)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to bind %s: %s\n", paymos.SanitizeForDisplay(cleanListen), paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 1
	}

	httpSrv := bridge.NewHTTPServerWithWriteTimeout(ln.Addr().String(), srvHandler, *ntfyTimeout)

	_, _ = fmt.Fprintf(
		stdout,
		"paymos-ntfy %s listening on %s (webhook=%s health=%s ntfy=%s secret_configured=%t rotation_configured=%t token_configured=%t)\n",
		paymos.Version,
		ln.Addr().String(),
		cleanPath,
		bridge.DefaultHealthPath,
		paymos.SanitizeForDisplay(pub.EndpointURL(), extraSecrets...),
		primarySecret != "",
		previousSecret != "",
		ntfyToken != "",
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		return 0
	case serveErr := <-errCh:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			_, _ = fmt.Fprintf(stderr, "server error: %s\n", paymos.SanitizeForDisplay(serveErr.Error(), extraSecrets...))
			return 1
		}
		return 0
	}
}

func readSafeRegularWebhookFile(path string) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("failed to stat input file")
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("input file must not be a symbolic link")
	}
	if !lfi.Mode().IsRegular() {
		return nil, errors.New("input file must be a regular file")
	}
	if lfi.Size() > paymos.MaxWebhookPayloadBytes {
		return nil, paymos.ErrPayloadTooLarge
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("failed to open input file")
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, errors.New("failed to stat opened input file")
	}
	if !os.SameFile(lfi, fi) {
		return nil, errors.New("input file changed while opening")
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("input file must be a regular file")
	}
	if fi.Size() > paymos.MaxWebhookPayloadBytes {
		return nil, paymos.ErrPayloadTooLarge
	}
	return paymos.ReadBoundedBody(f, paymos.MaxWebhookPayloadBytes)
}

func runVerifyWebhook(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	primarySecret := getenv("PAYMOS_WEBHOOK_SECRET")
	previousSecret := getenv("PAYMOS_PREVIOUS_WEBHOOK_SECRET")
	extraSecrets := collectNonEmpty(primarySecret, previousSecret)

	var flagErrBuf bytes.Buffer
	fs := flag.NewFlagSet("verify-webhook", flag.ContinueOnError)
	fs.SetOutput(&flagErrBuf)

	sigHeader := fs.String("signature", getenv("PAYMOS_WEBHOOK_SIGNATURE"), "X-Webhook-Signature header value")
	filePath := fs.String("file", "-", "Path to raw webhook body file (or '-' for stdin)")
	tolerance := fs.Int64("tolerance", paymos.DefaultWebhookToleranceSeconds, "Replay tolerance in seconds (0..86400)")
	nowFlag := fs.Int64("now", 0, "Optional Unix epoch second for deterministic verification (default: current time)")
	requireKnown := fs.Bool("require-known-events", false, "Reject unrecognized Paymos event types")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		writeSanitizedFlagError(stderr, &flagErrBuf, extraSecrets...)
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "verify-webhook does not accept positional arguments")
		return 2
	}
	if *nowFlag < 0 || *nowFlag > paymos.MaxUnixTimestamp {
		_, _ = fmt.Fprintln(stderr, "invalid --now: must be 0 (current time) or a valid positive Unix timestamp")
		return 2
	}

	var (
		rawBody []byte
		err     error
	)
	if *filePath == "" || *filePath == "-" {
		rawBody, err = paymos.ReadBoundedBody(stdin, paymos.MaxWebhookPayloadBytes)
	} else {
		rawBody, err = readSafeRegularWebhookFile(*filePath)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to read webhook body: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		return 1
	}

	opts := paymos.VerifyOptions{
		PreviousSecret:       previousSecret,
		MaxAgeSeconds:        paymos.Int64Ptr(*tolerance),
		MaxFutureSkewSeconds: paymos.Int64Ptr(*tolerance),
	}
	if *nowFlag > 0 {
		opts.NowUnix = paymos.Int64Ptr(*nowFlag)
	}

	res := paymos.VerifyWebhookSignatureDetailed(rawBody, *sigHeader, primarySecret, opts)
	if !res.Valid {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"valid":   false,
				"reason":  res.Reason,
				"message": paymos.SanitizeForDisplay(res.Message, extraSecrets...),
			})
		} else {
			_, _ = fmt.Fprintf(stderr, "INVALID (%s): %s\n", res.Reason, paymos.SanitizeForDisplay(res.Message, extraSecrets...))
		}
		return 1
	}

	ev, err := paymos.ParseWebhookEvent(rawBody, *requireKnown)
	if err != nil {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"valid":   false,
				"reason":  "invalid_payload",
				"message": paymos.SanitizeForDisplay(err.Error(), extraSecrets...),
			})
		} else {
			_, _ = fmt.Fprintf(stderr, "INVALID PAYLOAD: %s\n", paymos.SanitizeForDisplay(err.Error(), extraSecrets...))
		}
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"valid":          true,
			"event_id":       paymos.SanitizeForDisplay(ev.EventID, extraSecrets...),
			"event_type":     paymos.SanitizeForDisplay(ev.EventType, extraSecrets...),
			"version":        ev.Version,
			"occurred_at":    ev.OccurredAt,
			"timestamp":      res.Timestamp,
			"matched_secret": res.MatchedSecret,
			"skew_seconds":   res.SkewSeconds,
		})
	} else {
		_, _ = fmt.Fprintf(
			stdout,
			"VALID event_id=%s event_type=%s version=%d matched_secret=%s skew_seconds=%d\n",
			paymos.SanitizeForDisplay(ev.EventID, extraSecrets...),
			paymos.SanitizeForDisplay(ev.EventType, extraSecrets...),
			ev.Version,
			res.MatchedSecret,
			res.SkewSeconds,
		)
	}
	return 0
}

func runCheckTime(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var flagErrBuf bytes.Buffer
	fs := flag.NewFlagSet("check-time", flag.ContinueOnError)
	fs.SetOutput(&flagErrBuf)

	baseURL := fs.String("base-url", paymos.CanonicalAPIBaseURL, "Paymos API base URL (locked to https://api.paymos.io)")
	allowLoopback := fs.Bool("allow-loopback", false, "Allow loopback http:// API base URL for testing")
	maxSkew := fs.Int64("max-skew", defaultCheckTimeMaxSkew, "Maximum acceptable clock skew in seconds")
	timeout := fs.Duration("timeout", 10*time.Second, "HTTP request timeout (100ms..60s)")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		writeSanitizedFlagError(stderr, &flagErrBuf)
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "check-time does not accept positional arguments")
		return 2
	}
	if *maxSkew < 0 || *maxSkew > paymos.MaxWebhookToleranceSeconds {
		_, _ = fmt.Fprintln(stderr, "max-skew must be between 0 and 86400 seconds")
		return 2
	}
	if err := bridge.ValidateHTTPTimeout(*timeout); err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid --timeout: %s\n", paymos.SanitizeForDisplay(err.Error()))
		return 2
	}

	cleanBase, err := paymos.ValidateAPIBaseURL(*baseURL, *allowLoopback)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid --base-url: %s\n", paymos.SanitizeForDisplay(err.Error()))
		return 2
	}

	// Strictly unsigned anonymous GET /v1/time request (NEVER sends Authorization or X-Request-Timestamp).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanBase+"/v1/time", nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "failed to create /v1/time request")
		return 1
	}
	req.Header.Set("User-Agent", paymos.UserAgent)
	req.Header.Set("Accept", "application/json")

	requireLoopbackOnly := strings.HasPrefix(cleanBase, "http://")
	transport := bridge.NewSSRFHardenedTransport(*allowLoopback, requireLoopbackOnly, *timeout)
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   *timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "request to /v1/time failed: %s\n", paymos.SanitizeForDisplay(err.Error()))
		return 1
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTimeResponseBytes+1))
	if err != nil || int64(len(body)) > maxTimeResponseBytes {
		_, _ = fmt.Fprintln(stderr, "failed to read bounded /v1/time response")
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "unexpected HTTP %d from /v1/time\n", resp.StatusCode)
		return 1
	}

	serverTime, err := paymos.CheckSystemTimeJSON(body)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid /v1/time response: %s\n", paymos.SanitizeForDisplay(err.Error()))
		return 1
	}

	localTime := time.Now().Unix()
	skew := localTime - serverTime
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}
	ok := absSkew <= *maxSkew

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"ok":               ok,
			"server_time":      serverTime,
			"local_time":       localTime,
			"skew_seconds":     skew,
			"abs_skew_seconds": absSkew,
			"max_skew_seconds": *maxSkew,
		})
	} else {
		status := "OK"
		if !ok {
			status = "SKEW_EXCEEDED"
		}
		_, _ = fmt.Fprintf(
			stdout,
			"%s server_time=%d local_time=%d skew_seconds=%d max_skew=%d\n",
			status, serverTime, localTime, skew, *maxSkew,
		)
	}
	if !ok {
		return 1
	}
	return 0
}

func collectNonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}
