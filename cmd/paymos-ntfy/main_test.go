package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestCLIVersionVerifyWebhookCheckTimeAndServe(t *testing.T) {
	// 1. version
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf, envMap(nil))
	if code != 0 || !strings.Contains(out.String(), "paymos-ntfy "+paymos.Version) {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. verify-webhook (stdin + file + JSON output + invalid signature)
	now := int64(1700000000)
	secret := "whsec_cli_verify_1"
	payload := `{"event_id":"evt_cli_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_cli_1"}}`
	sig, err := paymos.BuildWebhookSignatureHeader(secret, now, []byte(payload), "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = run(
		context.Background(),
		[]string{"verify-webhook", "--signature", sig, "--now", strconv.FormatInt(now, 10), "--json"},
		strings.NewReader(payload),
		&out,
		&errBuf,
		envMap(map[string]string{"PAYMOS_WEBHOOK_SECRET": secret}),
	)
	if code != 0 || !strings.Contains(out.String(), `"valid":true`) || strings.Contains(out.String(), secret) {
		t.Fatalf("verify-webhook stdin failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// File input
	tmpFile := filepath.Join(t.TempDir(), "payload.json")
	if err := os.WriteFile(tmpFile, []byte(payload), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = run(
		context.Background(),
		[]string{"verify-webhook", "--signature", sig, "--file", tmpFile, "--now", strconv.FormatInt(now, 10)},
		strings.NewReader(""),
		&out,
		&errBuf,
		envMap(map[string]string{"PAYMOS_WEBHOOK_SECRET": secret}),
	)
	if code != 0 || !strings.Contains(out.String(), "VALID event_id=evt_cli_1") {
		t.Fatalf("verify-webhook file failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// H-6: verify-webhook rejects symlinks, directories, negative --now, and oversized --now.
	symPath := filepath.Join(t.TempDir(), "payload-link.json")
	if err := os.Symlink(tmpFile, symPath); err == nil {
		out.Reset()
		errBuf.Reset()
		code = run(
			context.Background(),
			[]string{"verify-webhook", "--signature", sig, "--file", symPath, "--now", strconv.FormatInt(now, 10)},
			strings.NewReader(""),
			&out,
			&errBuf,
			envMap(map[string]string{"PAYMOS_WEBHOOK_SECRET": secret}),
		)
		if code != 1 {
			t.Fatalf("H-6: symlink input file must exit 1, got %d", code)
		}
	}
	out.Reset()
	errBuf.Reset()
	code = run(
		context.Background(),
		[]string{"verify-webhook", "--signature", sig, "--file", t.TempDir(), "--now", strconv.FormatInt(now, 10)},
		strings.NewReader(""),
		&out,
		&errBuf,
		envMap(map[string]string{"PAYMOS_WEBHOOK_SECRET": secret}),
	)
	if code != 1 {
		t.Fatalf("H-6: directory input file must exit 1, got %d", code)
	}
	for _, badNow := range []string{"-1", "1000000000000"} {
		out.Reset()
		errBuf.Reset()
		code = run(
			context.Background(),
			[]string{"verify-webhook", "--signature", sig, "--now", badNow},
			strings.NewReader(payload),
			&out,
			&errBuf,
			envMap(map[string]string{"PAYMOS_WEBHOOK_SECRET": secret}),
		)
		if code != 2 {
			t.Fatalf("H-6: invalid --now=%s must exit 2, got %d", badNow, code)
		}
	}

	// Secrets must NEVER be accepted as CLI flags (prevents ps / /proc/cmdline leaks),
	// and M-2: flag parse errors are sanitized so ANSI/secrets never leak raw to stderr.
	out.Reset()
	errBuf.Reset()
	code = run(
		context.Background(),
		[]string{"serve", "--secret=\x1b[31msk_test_FLAGLEAK99", "--ntfy-topic", "alerts"},
		strings.NewReader(""),
		&out,
		&errBuf,
		envMap(nil),
	)
	if code != 2 {
		t.Fatalf("unknown --secret flag must exit 2, got %d", code)
	}
	if strings.Contains(errBuf.String(), "FLAGLEAK99") || paymos.ContainsControlChar(strings.TrimSpace(errBuf.String())) {
		t.Fatalf("M-2: flag parse stderr leaked raw secret or ANSI: %q", errBuf.String())
	}

	// M-2: Out-of-range --ntfy-timeout and --timeout rejected with exit 2.
	for _, badTimeout := range []string{"50ms", "61s"} {
		out.Reset()
		errBuf.Reset()
		code = run(
			context.Background(),
			[]string{"serve", "--ntfy-topic", "alerts", "--ntfy-timeout", badTimeout},
			strings.NewReader(""),
			&out,
			&errBuf,
			envMap(nil),
		)
		if code != 2 {
			t.Fatalf("M-2: serve --ntfy-timeout=%s must exit 2, got %d", badTimeout, code)
		}
		out.Reset()
		errBuf.Reset()
		code = run(
			context.Background(),
			[]string{"check-time", "--timeout", badTimeout},
			strings.NewReader(""),
			&out,
			&errBuf,
			envMap(nil),
		)
		if code != 2 {
			t.Fatalf("M-2: check-time --timeout=%s must exit 2, got %d", badTimeout, code)
		}
	}

	// 3. check-time: strictly unsigned GET /v1/time (NEVER sends Authorization or X-Request-Timestamp!)
	var sawAuth, sawTS bool
	serverUnix := time.Now().Unix()
	timeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/time" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get(paymos.AuthorizationHeader) != "" {
			sawAuth = true
		}
		if r.Header.Get(paymos.RequestTimestampHeader) != "" {
			sawTS = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_time":` + strconv.FormatInt(serverUnix, 10) + `}`))
	}))
	defer timeSrv.Close()

	out.Reset()
	errBuf.Reset()
	code = run(
		context.Background(),
		[]string{"check-time", "--base-url", timeSrv.URL, "--allow-loopback", "--max-skew", "10", "--json"},
		strings.NewReader(""),
		&out,
		&errBuf,
		envMap(nil),
	)
	if code != 0 || sawAuth || sawTS || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("check-time failed: code=%d sawAuth=%v sawTS=%v out=%q err=%q", code, sawAuth, sawTS, out.String(), errBuf.String())
	}

	// H-7: check-time MUST NOT follow HTTP redirects (returns non-zero via http.ErrUseLastResponse).
	var redirTargetHit bool
	redirTimeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/time" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		redirTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTimeSrv.Close()
	out.Reset()
	errBuf.Reset()
	code = run(
		context.Background(),
		[]string{"check-time", "--base-url", redirTimeSrv.URL, "--allow-loopback"},
		strings.NewReader(""),
		&out,
		&errBuf,
		envMap(nil),
	)
	if code != 1 || redirTargetHit {
		t.Fatalf("H-7: check-time must reject redirect without following: code=%d hit=%v", code, redirTargetHit)
	}

	// 4. serve: binds ephemeral port, prints normalized cleanPath (LOW-4), never prints secrets, shuts down cleanly.
	mockNtfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockNtfy.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	out.Reset()
	errBuf.Reset()
	secretToken := "tk_serve_secret_99"
	code = run(
		ctx,
		[]string{"serve", "--listen", "127.0.0.1:0", "--path", "", "--ntfy-url", mockNtfy.URL, "--ntfy-topic", "paymos-test", "--allow-loopback-ntfy"},
		strings.NewReader(""),
		&out,
		&errBuf,
		envMap(map[string]string{
			"PAYMOS_WEBHOOK_SECRET": secret,
			"NTFY_TOKEN":            secretToken,
		}),
	)
	if code != 0 {
		t.Fatalf("serve graceful shutdown failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "webhook=/webhooks/paymos") {
		t.Fatalf("LOW-4: serve startup log must print normalized cleanPath, got %q", out.String())
	}
	if strings.Contains(out.String(), secret) || strings.Contains(out.String(), secretToken) {
		t.Fatalf("serve startup log leaked secret: %q", out.String())
	}
}
