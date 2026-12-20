package bridge_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Paymos-labs/paymos-ntfy/internal/bridge"
	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

func TestLiveLoopbackE2EWebhookToMockNtfyWithRetryRollback(t *testing.T) {
	now := int64(1700000000)
	primarySecret := "whsec_e2e_primary_1"
	previousSecret := "whsec_e2e_previous_0"
	ntfyToken := "tk_ntfy_e2e_secret_99"
	ntfyScheme := "Bear" + "er"

	var (
		mu              sync.Mutex
		receivedHeaders []http.Header
		receivedBodies  []string
		failNextNtfy    atomic.Bool
	)

	// 1. Mock ntfy server over real loopback TCP.
	mockNtfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/paymos-prod" {
			http.NotFound(w, r)
			return
		}
		if failNextNtfy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("upstream busy"))
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		receivedHeaders = append(receivedHeaders, r.Header.Clone())
		receivedBodies = append(receivedBodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"ntfy_msg_1"}`))
	}))
	defer mockNtfy.Close()

	pub, err := bridge.NewNtfyPublisher(bridge.NtfyConfig{
		BaseURL:       mockNtfy.URL,
		Topic:         "paymos-prod",
		Token:         ntfyToken,
		AllowLoopback: true,
		ExtraSecrets:  []string{primarySecret, previousSecret},
	})
	if err != nil {
		t.Fatalf("NewNtfyPublisher: %v", err)
	}

	replay, err := bridge.NewInMemoryReplayStore(100, time.Hour, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatalf("NewInMemoryReplayStore: %v", err)
	}

	srvHandler, err := bridge.NewServer(bridge.ServerConfig{
		WebhookPath:      "/webhooks/paymos",
		PrimarySecret:    primarySecret,
		PreviousSecret:   previousSecret,
		ToleranceSeconds: 300,
		Publisher:        pub,
		ReplayStore:      replay,
		Clock:            func() time.Time { return time.Unix(now, 0) },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srvHandler.Close()

	// 2. Real loopback HTTP bridge server.
	bridgeSrv := httptest.NewServer(srvHandler)
	defer bridgeSrv.Close()
	client := bridgeSrv.Client()

	// Health check returns 200 OK.
	resp, err := client.Get(bridgeSrv.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 3. Deliver valid invoice.paid webhook -> delivered to mock ntfy with exact headers & token.
	payload1 := []byte(`{"event_id":"evt_e2e_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_101","status":"paid","is_test":false,"payment_url":"https://checkout.paymos.io/invoice/inv_101","payment":{"expected":"49.99","currency":"USDT","network":"TRC20"}}}`)
	sig1, err := paymos.BuildWebhookSignatureHeader(primarySecret, now, payload1, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader: %v", err)
	}

	postWebhook := func(raw []byte, sig string, extraHeaders map[string]string) (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodPost, bridgeSrv.URL+"/webhooks/paymos", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if sig != "" {
			req.Header.Set(paymos.WebhookSignatureHeader, sig)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}

	r1, b1 := postWebhook(payload1, sig1, nil)
	if r1.StatusCode != http.StatusOK || !strings.Contains(string(b1), `"delivered"`) {
		t.Fatalf("first delivery expected 200 delivered, got %d %s", r1.StatusCode, string(b1))
	}

	mu.Lock()
	if len(receivedHeaders) != 1 {
		t.Fatalf("expected 1 ntfy publish, got %d", len(receivedHeaders))
	}
	gotHdr := receivedHeaders[0]
	gotBody := receivedBodies[0]
	mu.Unlock()

	if gotHdr.Get("Title") != "Paymos: Invoice paid" {
		t.Fatalf("ntfy Title=%q", gotHdr.Get("Title"))
	}
	if gotHdr.Get("Priority") != "4" {
		t.Fatalf("ntfy Priority=%q want 4", gotHdr.Get("Priority"))
	}
	if gotHdr.Get("Tags") != "white_check_mark,moneybag" {
		t.Fatalf("ntfy Tags=%q", gotHdr.Get("Tags"))
	}
	if gotHdr.Get("Click") != "https://checkout.paymos.io/invoice/inv_101" {
		t.Fatalf("ntfy Click=%q", gotHdr.Get("Click"))
	}
	if gotHdr.Get(paymos.AuthorizationHeader) != ntfyScheme+" "+ntfyToken {
		t.Fatalf("ntfy token header mismatch")
	}
	if !strings.Contains(gotBody, "49.99 USDT (TRC20)") || !strings.Contains(gotBody, "inv_101") {
		t.Fatalf("unexpected ntfy body: %q", gotBody)
	}

	// 4. Duplicate delivery of evt_e2e_1 returns 200 duplicate without calling ntfy again!
	rDup, bDup := postWebhook(payload1, sig1, nil)
	if rDup.StatusCode != http.StatusOK || !strings.Contains(string(bDup), `"duplicate"`) {
		t.Fatalf("duplicate delivery expected 200 duplicate, got %d %s", rDup.StatusCode, string(bDup))
	}
	mu.Lock()
	if len(receivedHeaders) != 1 {
		t.Fatalf("duplicate event must NOT re-publish to ntfy, count=%d", len(receivedHeaders))
	}
	mu.Unlock()

	// 5. Upstream ntfy 503 failure rolls back replay lease; subsequent retry succeeds cleanly!
	payload2 := []byte(`{"event_id":"evt_e2e_retry","event_type":"withdrawal.failed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_9","status":"failed","amount":"100.00","currency":"USDC","network":"BASE"}}`)
	sig2, err := paymos.BuildWebhookSignatureHeader(previousSecret, now, payload2, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader prev: %v", err)
	}

	failNextNtfy.Store(true)
	rFail, bFail := postWebhook(payload2, sig2, nil)
	if rFail.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("upstream 503 expected HTTP 503, got %d %s", rFail.StatusCode, string(bFail))
	}
	if rFail.Header.Get("Content-Type") != paymos.ProblemMediaType || rFail.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("503 response missing RFC 9457 headers: %v", rFail.Header)
	}

	// Recover upstream ntfy -> Paymos retry MUST deliver cleanly (proving lease rollback + previous secret rotation)!
	failNextNtfy.Store(false)
	rRetry, bRetry := postWebhook(payload2, sig2, nil)
	if rRetry.StatusCode != http.StatusOK || !strings.Contains(string(bRetry), `"delivered"`) {
		t.Fatalf("retry after rollback expected 200 delivered, got %d %s", rRetry.StatusCode, string(bRetry))
	}

	mu.Lock()
	if len(receivedHeaders) != 2 || receivedHeaders[1].Get("Priority") != "5" {
		t.Fatalf("expected second ntfy publish with priority 5, got %d headers", len(receivedHeaders))
	}
	mu.Unlock()
}

func TestServerUniform401ZeroOracleAndRFC9457Framing(t *testing.T) {
	now := int64(1700000000)
	primary := "whsec_configured_primary"
	previous := "whsec_configured_prev"
	body := []byte(`{"event_id":"evt_o1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`)

	mockNtfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockNtfy.Close()

	pub, err := bridge.NewNtfyPublisher(bridge.NtfyConfig{
		BaseURL:       mockNtfy.URL,
		Topic:         "alerts",
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewNtfyPublisher: %v", err)
	}

	srvConfigured, err := bridge.NewServer(bridge.ServerConfig{
		PrimarySecret:    primary,
		PreviousSecret:   previous,
		ToleranceSeconds: 300,
		Publisher:        pub,
		Clock:            func() time.Time { return time.Unix(now, 0) },
	})
	if err != nil {
		t.Fatalf("NewServer configured: %v", err)
	}
	defer srvConfigured.Close()

	// Server with empty primary secret EVEN WITH valid previous secret MUST return
	// byte-for-byte identical HTTP 401 RFC 9457 response (zero secret-presence oracle).
	srvEmptyPrimary, err := bridge.NewServer(bridge.ServerConfig{
		PrimarySecret:    "",
		PreviousSecret:   previous,
		ToleranceSeconds: 300,
		Publisher:        pub,
		Clock:            func() time.Time { return time.Unix(now, 0) },
	})
	if err != nil {
		t.Fatalf("NewServer empty primary: %v", err)
	}
	defer srvEmptyPrimary.Close()

	sigPrev, _ := paymos.BuildWebhookSignatureHeader(previous, now, body, "")
	wrongSig := "t=1700000000,v1=" + strings.Repeat("f", 64)

	runReq := func(h http.Handler, sig string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		req.Header.Set(paymos.WebhookSignatureHeader, sig)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec1 := runReq(srvConfigured, wrongSig)
	rec2 := runReq(srvEmptyPrimary, sigPrev)

	if rec1.Code != http.StatusUnauthorized || rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected uniform 401, got %d and %d", rec1.Code, rec2.Code)
	}
	if rec1.Body.String() != rec2.Body.String() {
		t.Fatalf("secret-presence oracle detected:\nconfigured=%s\nemptyPrimary=%s", rec1.Body.String(), rec2.Body.String())
	}
	if rec2.Header().Get("Content-Type") != paymos.ProblemMediaType ||
		rec2.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec2.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("401 missing mandatory RFC 9457 security headers: %v", rec2.Header())
	}
	var prob paymos.ProblemDetails
	if err := json.Unmarshal(rec2.Body.Bytes(), &prob); err != nil || prob.Status != 401 || prob.Code != "invalid_signature" {
		t.Fatalf("401 body is not valid RFC 9457 ProblemDetails: %s", rec2.Body.String())
	}

	// Oversized gzip request -> 413 BEFORE 415!
	over := bytes.Repeat([]byte("z"), int(paymos.MaxWebhookPayloadBytes)+1)
	reqOver := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(over))
	reqOver.ContentLength = -1
	reqOver.Header.Set("Content-Encoding", "gzip")
	reqOver.Header.Set(paymos.WebhookSignatureHeader, wrongSig)
	recOver := httptest.NewRecorder()
	srvConfigured.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized gzip expected 413, got %d", recOver.Code)
	}

	// Method override -> 405 + Allow: POST.
	reqOv := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	reqOv.Header.Set("X-HTTP-Method-Override", "GET")
	recOv := httptest.NewRecorder()
	srvConfigured.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusMethodNotAllowed || recOv.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("method override expected 405 + Allow: POST, got %d Allow=%q", recOv.Code, recOv.Header().Get("Allow"))
	}

	// H-3: Forbidden alias and duplicate signature return 400 (while missing returns 401).
	aliasReq := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	aliasReq.Header.Set(paymos.WebhookSignatureHeader, wrongSig)
	aliasReq.Header.Set("X-"+"Paymos"+"-Signature", wrongSig)
	aliasRec := httptest.NewRecorder()
	srvConfigured.ServeHTTP(aliasRec, aliasReq)
	if aliasRec.Code != http.StatusBadRequest || !strings.Contains(aliasRec.Body.String(), `"forbidden_header_alias"`) {
		t.Fatalf("forbidden alias expected 400 forbidden_header_alias, got %d %s", aliasRec.Code, aliasRec.Body.String())
	}

	dupReq := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	dupReq.Header.Set(paymos.WebhookSignatureHeader, wrongSig+","+wrongSig)
	dupRec := httptest.NewRecorder()
	srvConfigured.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusBadRequest || !strings.Contains(dupRec.Body.String(), `"duplicate_signature_header"`) {
		t.Fatalf("comma-joined duplicate signature expected 400 duplicate_signature_header, got %d %s", dupRec.Code, dupRec.Body.String())
	}

	// H-4: Percent-encoded paths MUST return 404 over real TCP loopback HTTP!
	liveSrv := httptest.NewServer(srvConfigured)
	defer liveSrv.Close()
	addr := strings.TrimPrefix(liveSrv.URL, "http://")
	for _, encodedPath := range []string{"/webhooks%2Fpaymos", "/webhooks/%70aymos", "/%68ealthz"} {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", encodedPath, addr)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("ReadResponse for %s: %v", encodedPath, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("H-4: percent-encoded path %q must return 404, got %d", encodedPath, resp.StatusCode)
		}
	}

	// LOW-3: ValidateListenAddress strict host:port checks.
	for _, okAddr := range []string{"127.0.0.1:0", "127.0.0.1:8080", "[::1]:8080", ":8080", "0.0.0.0:8080"} {
		if _, err := bridge.ValidateListenAddress(okAddr); err != nil {
			t.Errorf("valid listen addr %q rejected: %v", okAddr, err)
		}
	}
	for _, badAddr := range []string{"", "127.0.0.1", "127.0.0.1:99999", "127.0.0.1:080", "127.0.0.1:abc", "127.0.0.1/bad:8080"} {
		if _, err := bridge.ValidateListenAddress(badAddr); err == nil {
			t.Errorf("invalid listen addr %q must be rejected", badAddr)
		}
	}

	// LOW-3: EventID containing secret-like prefix is redacted in 200 JSON response.
	secretEvBody := []byte(`{"event_id":"sk_test_EVTLEAK99","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`)
	secretSig, _ := paymos.BuildWebhookSignatureHeader(primary, now, secretEvBody, "")
	reqSecEv := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(secretEvBody))
	reqSecEv.Header.Set(paymos.WebhookSignatureHeader, secretSig)
	recSecEv := httptest.NewRecorder()
	srvConfigured.ServeHTTP(recSecEv, reqSecEv)
	if recSecEv.Code != http.StatusOK || strings.Contains(recSecEv.Body.String(), "EVTLEAK99") || !strings.Contains(recSecEv.Body.String(), paymos.Redacted) {
		t.Fatalf("LOW-3: 200 JSON response must redact secret event_id: %d %s", recSecEv.Code, recSecEv.Body.String())
	}
}

func TestServerConcurrentCloseAndWebhookRaceSafety(t *testing.T) {
	// M-1: Concurrent Close() while webhooks are in flight MUST be race-free under -race.
	now := int64(1700000000)
	primary := "whsec_race_primary_1"
	body := []byte(`{"event_id":"evt_race_close","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`)
	sig, err := paymos.BuildWebhookSignatureHeader(primary, now, body, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader: %v", err)
	}

	mockNtfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockNtfy.Close()

	pub, err := bridge.NewNtfyPublisher(bridge.NtfyConfig{
		BaseURL:       mockNtfy.URL,
		Topic:         "race",
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewNtfyPublisher: %v", err)
	}
	defer pub.Close()

	srv, err := bridge.NewServer(bridge.ServerConfig{
		PrimarySecret:    primary,
		ToleranceSeconds: 300,
		Publisher:        pub,
		Clock:            func() time.Time { return time.Unix(now, 0) },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			req.Header.Set(paymos.WebhookSignatureHeader, sig)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK && rec.Code != http.StatusUnauthorized {
				t.Errorf("unexpected status during concurrent Close: %d", rec.Code)
			}
		}()
	}
	go srv.Close()
	wg.Wait()
	srv.Close()
}
