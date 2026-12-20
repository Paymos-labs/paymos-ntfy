package bridge_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Paymos-labs/paymos-ntfy/internal/bridge"
	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

func TestNtfyTopicAndBaseURLAndClickValidation(t *testing.T) {
	// Valid topics.
	for _, good := range []string{"paymos-alerts", "Paymos_Prod_01", "a", strings.Repeat("x", 64)} {
		if got, err := bridge.ValidateNtfyTopic(good); err != nil || got != good {
			t.Errorf("valid topic %q rejected: %v", good, err)
		}
	}
	// Invalid topics (traversal, query, fragment, percent, whitespace, controls, >64, secret prefix).
	for _, bad := range []string{
		"",
		strings.Repeat("x", 65),
		"../admin",
		"alerts/sub",
		"alerts?poll=1",
		"alerts#frag",
		"alerts%2fother",
		"alerts space",
		"alerts\r\nX-Injected: 1",
		"topic.dot",
		"pk_live_abc",
		"whsec_abc",
	} {
		if _, err := bridge.ValidateNtfyTopic(bad); err == nil {
			t.Errorf("bad topic %q must be rejected", bad)
		}
	}

	// Base URL validation.
	if got, err := bridge.ValidateNtfyBaseURL("https://ntfy.sh/", false); err != nil || got != "https://ntfy.sh" {
		t.Fatalf("https://ntfy.sh/ failed: %q %v", got, err)
	}
	if got, err := bridge.ValidateNtfyBaseURL("https://ntfy.example.com/push/", false); err != nil || got != "https://ntfy.example.com/push" {
		t.Fatalf("self-hosted ntfy path failed: %q %v", got, err)
	}
	// Default mode blocks HTTP and private/loopback/metadata IPs.
	for _, badBase := range []string{
		"http://ntfy.sh",
		"http://127.0.0.1:8080",
		"https://127.0.0.1",
		"https://localhost",
		"https://foo.localhost",
		"https://169.254.169.254",
		"https://10.0.0.1",
		"https://172.16.0.1",
		"https://192.168.1.1",
		"https://[::1]",
		"https://[fc00::1]",
		"https://[fe80::1]",
		"https://[::ffff:169.254.169.254]",
		"https://user:pass@ntfy.sh",
		"https://ntfy.sh?x=1",
	} {
		if _, err := bridge.ValidateNtfyBaseURL(badBase, false); err == nil {
			t.Errorf("unsafe ntfy base URL %q must be rejected when allowLoopback=false", badBase)
		}
	}
	// With allowLoopback=true, strict loopback http:// passes, while non-loopback http:// or metadata still fails!
	for _, lb := range []string{"http://127.0.0.1:8090", "http://localhost:8090", "http://[::1]:8090"} {
		if _, err := bridge.ValidateNtfyBaseURL(lb, true); err != nil {
			t.Errorf("loopback ntfy base URL %q should pass with opt-in: %v", lb, err)
		}
	}
	for _, stillBad := range []string{
		"http://169.254.169.254",
		"https://169.254.169.254",
		"http://10.0.0.1:80",
		"http://0177.0.0.1:80",
		"http://[::ffff:127.0.0.1]:80",
		// H-7: double slashes, empty trailing port colon, IPv4-mapped IPv6 even with allowLoopback=true.
		"https://ntfy.sh//push",
		"https://ntfy.sh:",
		"https://[::ffff:127.0.0.1]",
	} {
		if _, err := bridge.ValidateNtfyBaseURL(stillBad, true); err == nil {
			t.Errorf("non-loopback/metadata/malformed %q must STILL be rejected even with allowLoopback=true", stillBad)
		}
	}

	// SSRF IP matrix (incl. H-1 all 8 IPv6 bypass PoCs).
	blockedAlways := []string{
		"169.254.169.254", "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"fc00::1", "fd12:3456::1", "fe80::1", "::", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
		// H-1: NAT64 IMDS, NAT64 loopback, IPv4-compatible, IPv4-translated, 6to4, Teredo, site-local, zoned, RFC 9637 doc, non-2000::/3
		"64:ff9b::169.254.169.254",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::127.0.0.1",
		"::169.254.169.254",
		"::ffff:0:169.254.169.254",
		"2002:a9fe:a9fe::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
		"fec0::1",
		"3fff::1",
		"100::1%eth0",
		"2606:4700:4700::1111%eth0",
		"4000::1",
	}
	for _, ipStr := range blockedAlways {
		ip := netip.MustParseAddr(ipStr)
		if !bridge.IsBlockedSSRFIP(ip, false) || !bridge.IsBlockedSSRFIP(ip, true) {
			t.Errorf("IP %s must ALWAYS be blocked by SSRF filter", ipStr)
		}
	}
	// H-7: requireLoopbackOnly transport MUST refuse dialing public IP 1.1.1.1 even when allowLoopback=true!
	lbOnlyTransport := bridge.NewSSRFHardenedTransport(true, true, bridge.DefaultNtfyTimeout)
	if _, err := lbOnlyTransport.DialContext(context.Background(), "tcp", "1.1.1.1:80"); !errors.Is(err, bridge.ErrSSRFBlocked) {
		t.Fatalf("requireLoopbackOnly transport must block public IP 1.1.1.1 with ErrSSRFBlocked, got %v", err)
	}
	for _, lbIP := range []string{"127.0.0.1", "127.0.1.1", "::1", "::ffff:127.0.0.1"} {
		ip := netip.MustParseAddr(lbIP)
		if !bridge.IsBlockedSSRFIP(ip, false) {
			t.Errorf("loopback %s must be blocked when allowLoopback=false", lbIP)
		}
		if bridge.IsBlockedSSRFIP(ip, true) {
			t.Errorf("loopback %s should be allowed when allowLoopback=true", lbIP)
		}
	}
	for _, pubIP := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(pubIP)
		if bridge.IsBlockedSSRFIP(ip, false) {
			t.Errorf("public IP %s must not be blocked", pubIP)
		}
	}

	// Click URL allowlist.
	for _, okClick := range []string{
		"https://checkout.paymos.io/invoice/inv_123",
		"https://pay.paymos.io/i/inv_orders_live_1",
		"https://paymos.io",
		"https://paymos.io/docs/webhooks",
	} {
		if _, err := bridge.ValidateNtfyClickURL(okClick); err != nil {
			t.Errorf("valid Click URL %q rejected: %v", okClick, err)
		}
	}
	for _, badClick := range []string{
		"javascript:alert(1)",
		"http://checkout.paymos.io/invoice/inv_1",
		"https://evil.example/invoice/inv_1",
		"https://checkout.paymos.io/invoice/inv_1\r\nX-Evil: 1",
		"https://checkout.paymos.io/invoice/pk_",
		"https://paymos.io/docs/webhooks?utm_source=x",
	} {
		if _, err := bridge.ValidateNtfyClickURL(badClick); err == nil {
			t.Errorf("bad Click URL %q must be rejected", badClick)
		}
	}
}

func TestNtfyAll18EventsFormattingAndHeaderInjection(t *testing.T) {
	// Every single one of the 18 canonical Paymos webhook events formats cleanly.
	for _, evType := range paymos.WebhookEventTypes() {
		ev := &paymos.WebhookEvent{
			EventID:    "evt_" + strings.ReplaceAll(evType, ".", "_"),
			EventType:  evType,
			Version:    1,
			OccurredAt: 1700000000,
			Data: map[string]any{
				"invoice_id":    "inv_123",
				"withdrawal_id": "wdr_123",
				"id":            "pcd_123",
				"status":        "paid",
				"amount":        "25.00",
				"currency":      "USDT",
				"network":       "TRC20",
				"is_test":       true,
				"payment_url":   "https://checkout.paymos.io/invoice/inv_123",
			},
		}
		msg := bridge.FormatNotification(ev, "")
		if !strings.Contains(msg.Title, "[SANDBOX]") {
			t.Errorf("%s: expected [SANDBOX] indicator in title %q", evType, msg.Title)
		}
		if msg.Priority != "3" && msg.Priority != "4" && msg.Priority != "5" {
			t.Errorf("%s: invalid priority %q", evType, msg.Priority)
		}
		if msg.Click != "https://checkout.paymos.io/invoice/inv_123" {
			t.Errorf("%s: unexpected Click URL %q", evType, msg.Click)
		}
	}

	// Verify exact priority levels for key events.
	checkPrio := func(evType, want string) {
		t.Helper()
		msg := bridge.FormatNotification(&paymos.WebhookEvent{
			EventID:   "evt_p",
			EventType: evType,
			Data:      map[string]any{},
		}, "")
		if msg.Priority != want {
			t.Errorf("%s priority=%q want %q", evType, msg.Priority, want)
		}
	}
	checkPrio("invoice.paid", "4")
	checkPrio("invoice.paid_over", "4")
	checkPrio("withdrawal.completed", "4")
	checkPrio("invoice.underpaid", "5")
	checkPrio("withdrawal.failed", "5")
	checkPrio("invoice.expired", "3")

	// Header injection, non-ASCII, Bidi/ZWSP (unicode.Cf), and secret scrubbing on Title / Tags / Actions (H-5).
	secretTok := "ntfy_super_secret_token_99"
	sanTitle := bridge.SanitizeHeaderValue("Paymos\r\nX-Injected: evil\x1b[31m \u202eRLO\u200b café 🚀 "+secretTok+" sk_test_LEAK99", 160, secretTok)
	if strings.ContainsAny(sanTitle, "\r\n\x1b") || strings.Contains(sanTitle, secretTok) || strings.Contains(sanTitle, "LEAK99") {
		t.Fatalf("header injection or secret leak in Title: %q", sanTitle)
	}
	for _, r := range sanTitle {
		if r < 0x20 || r > 0x7E {
			t.Fatalf("H-5: SanitizeHeaderValue must emit printable ASCII only, found rune %U in %q", r, sanTitle)
		}
	}
	sanTags := bridge.SanitizeTags([]string{"moneybag", "bad\r\ntag", "UPPER_OK", "evil,inject", "white_check_mark"})
	if sanTags != "moneybag,upper_ok,white_check_mark" {
		t.Fatalf("SanitizeTags got %q", sanTags)
	}

	// H-5: ValidateNtfyActions allows ONLY single "view, <safe ASCII label>, <allowlisted Paymos URL>".
	okAct, err := bridge.ValidateNtfyActions("view, Open Invoice, https://checkout.paymos.io/invoice/inv_123")
	if err != nil || okAct != "view, Open Invoice, https://checkout.paymos.io/invoice/inv_123" {
		t.Fatalf("valid view action rejected: (%q, %v)", okAct, err)
	}
	for _, badAct := range []string{
		"http, Call Webhook, https://paymos.io",
		"broadcast, Ping, https://paymos.io",
		"view, Evil, https://evil.example/phish",
		"view, Chained, https://paymos.io; http, Evil, https://evil.example",
		"view, Bad=Label, https://paymos.io",
		"view, Bidi\u202eLabel, https://paymos.io",
		"view, Café, https://paymos.io",
		"view, Secret sk_test_ACT99, https://paymos.io",
	} {
		if _, err := bridge.ValidateNtfyActions(badAct); err == nil {
			t.Errorf("H-5: unsafe Actions header %q must be rejected", badAct)
		}
	}

	// LOW-1: FormatNotification nil guard + refund detection via withdrawal.* + invoice_id.
	nilMsg := bridge.FormatNotification(nil, "")
	if nilMsg.Title == "" || nilMsg.Body == "" || nilMsg.Priority != "3" {
		t.Fatalf("LOW-1: nil event FormatNotification unexpected: %+v", nilMsg)
	}
	refundEv := &paymos.WebhookEvent{
		EventID:   "evt_ref_raw",
		EventType: "withdrawal.completed",
		Data: map[string]any{
			"withdrawal_id": "wdr_2",
			"invoice_id":    "inv_1",
			"amount":        "10.50",
			"currency":      "USDT",
			"network":       "TON",
		},
	}
	refundMsg := bridge.FormatNotification(refundEv, "")
	if refundMsg.Title != "Paymos: Refund completed" || !strings.Contains(refundMsg.Body, "refund=wdr_2") {
		t.Fatalf("LOW-1: withdrawal with invoice_id must format as refund: %+v", refundMsg)
	}
}

func TestNtfyPublisherRedirectBlockedNoTokenLeakAndBoundedDrain(t *testing.T) {
	var redirectTargetHit atomic.Bool
	secretToken := "tk_ntfy_secret_token_42"

	mux := http.NewServeMux()
	mux.HandleFunc("/paymos-alerts", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/leaked-target", http.StatusFound)
	})
	mux.HandleFunc("/leaked-target", func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/huge-resp", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("A", 64*1024)))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Redirect MUST fail closed via http.ErrUseLastResponse (302 status, zero redirect
	//    following, zero Bearer token leak to /leaked-target, zero Location URL in error).
	pub, err := bridge.NewNtfyPublisher(bridge.NtfyConfig{
		BaseURL:       ts.URL,
		Topic:         "paymos-alerts",
		Token:         secretToken,
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewNtfyPublisher: %v", err)
	}
	defer pub.Close()
	err = pub.Publish(context.Background(), bridge.NtfyMessage{Title: "Test", Body: "Body", Priority: "3"})
	if err == nil {
		t.Fatal("redirect from ntfy MUST fail closed")
	}
	if redirectTargetHit.Load() {
		t.Fatal("ntfy client followed redirect and risked leaking Bearer token")
	}
	var pubErr *bridge.NtfyPublishError
	if !errors.As(err, &pubErr) || pubErr.Retryable || pubErr.StatusCode != http.StatusFound || strings.Contains(pubErr.Message, "/leaked-target") {
		t.Fatalf("redirect error should be non-retryable 302 NtfyPublishError without Location leak, got %T %+v", err, pubErr)
	}

	// H-5: Publish fails closed on invalid Actions header.
	if err := pub.Publish(context.Background(), bridge.NtfyMessage{
		Title:   "BadAction",
		Body:    "Body",
		Actions: "http, Evil, https://evil.example",
	}); err == nil {
		t.Fatal("Publish must reject disallowed http Actions header")
	}

	// 2. Large response body (>16 KiB) succeeds cleanly with bounded drain.
	pubHuge, err := bridge.NewNtfyPublisher(bridge.NtfyConfig{
		BaseURL:       ts.URL,
		Topic:         "huge-resp",
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewNtfyPublisher huge: %v", err)
	}
	defer pubHuge.Close()
	if err := pubHuge.Publish(context.Background(), bridge.NtfyMessage{Title: "OK", Body: "Body", Priority: "3"}); err != nil {
		t.Fatalf("bounded drain failed: %v", err)
	}

	// LOW-2: Close is idempotent and safe to call multiple times.
	pub.Close()
	pub.Close()
}
