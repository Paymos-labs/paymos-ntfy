package paymos_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

const expectedContractSHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"

type contractDoc struct {
	Schema  int    `json:"schema"`
	BaseURL string `json:"base_url"`
	Vectors struct {
		PostSigning          signingVector `json:"post_signing"`
		PostEmptyBodySigning signingVector `json:"post_empty_body_signing"`
		GetQuerySigning      signingVector `json:"get_query_signing"`
		Webhook              struct {
			Secret           string `json:"secret"`
			Timestamp        int64  `json:"timestamp"`
			Now              int64  `json:"now"`
			ToleranceSeconds int64  `json:"tolerance_seconds"`
			RawBody          string `json:"raw_body"`
			Signature        string `json:"signature"`
			Header           string `json:"header"`
		} `json:"webhook"`
		TonWebhooks struct {
			Secret  string `json:"secret"`
			Now     int64  `json:"now"`
			Vectors []struct {
				Name      string `json:"name"`
				EventID   string `json:"event_id"`
				EventType string `json:"event_type"`
				Version   int    `json:"version"`
				Header    string `json:"header"`
				RawBody   string `json:"raw_body"`
				Expect    []struct {
					Path  []string `json:"path"`
					Value any      `json:"value"`
				} `json:"expect"`
			} `json:"vectors"`
		} `json:"ton_webhooks"`
		ProblemDetails struct {
			Flat  paymos.ProblemDetails `json:"flat"`
			Multi paymos.ProblemDetails `json:"multi"`
		} `json:"problem_details"`
		Invoices struct {
			CreateSingleProduct struct {
				Response struct {
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"create_single_product"`
			CreateMultiProduct struct {
				Response struct {
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"create_multi_product"`
			LegacyWithoutProducts struct {
				Response struct {
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"legacy_without_products"`
			NullProducts struct {
				Response struct {
					PaymentURL string `json:"payment_url"`
				} `json:"response"`
			} `json:"null_products"`
		} `json:"invoices"`
	} `json:"vectors"`
}

type signingVector struct {
	APIKey        string `json:"api_key"`
	APISecret     string `json:"api_secret"`
	Timestamp     string `json:"timestamp"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Query         string `json:"query"`
	Body          string `json:"body"`
	BodySHA256    string `json:"body_sha256"`
	Signature     string `json:"signature"`
	Authorization string `json:"authorization"`
}

func loadContract(t *testing.T) contractDoc {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "contract.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("failed to read pinned testdata/contract.json: %v", err)
	}
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(normalized)
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != expectedContractSHA256 {
		t.Fatalf("testdata/contract.json SHA-256 drift: got %s want %s", gotHash, expectedContractSHA256)
	}
	var doc contractDoc
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("failed to parse contract.json: %v", err)
	}
	return doc
}

func TestConformanceAll20ContractVectors(t *testing.T) {
	doc := loadContract(t)
	if doc.BaseURL != paymos.CanonicalAPIBaseURL {
		t.Fatalf("contract base_url=%q want %q", doc.BaseURL, paymos.CanonicalAPIBaseURL)
	}

	// Pinned vector expectations (3 signing + 1 webhook + 16 TON webhooks = 20/20).
	const (
		pinnedPostSig      = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
		pinnedPostEmptySig = "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
		pinnedGetQuerySig  = "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
		pinnedWebhookHex   = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
	)

	vectorCount := 0

	// 1. post_signing
	t.Run("post_signing", func(t *testing.T) {
		v := doc.Vectors.PostSigning
		ts, _ := strconv.ParseInt(v.Timestamp, 10, 64)
		signed, err := paymos.SignRequest(v.APIKey, v.APISecret, ts, v.Method, v.Path, v.Query, []byte(v.Body))
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if signed.BodySHA256 != v.BodySHA256 {
			t.Fatalf("body_sha256=%q want %q", signed.BodySHA256, v.BodySHA256)
		}
		if signed.Signature != v.Signature || signed.Signature != pinnedPostSig {
			t.Fatalf("signature=%q want %q", signed.Signature, pinnedPostSig)
		}
		if signed.Authorization != v.Authorization {
			t.Fatalf("authorization=%q want %q", signed.Authorization, v.Authorization)
		}
		if signed.Headers[paymos.RequestTimestampHeader] != v.Timestamp {
			t.Fatalf("timestamp header=%q want %q", signed.Headers[paymos.RequestTimestampHeader], v.Timestamp)
		}
	})
	vectorCount++

	// 2. post_empty_body_signing
	t.Run("post_empty_body_signing", func(t *testing.T) {
		v := doc.Vectors.PostEmptyBodySigning
		ts, _ := strconv.ParseInt(v.Timestamp, 10, 64)
		signed, err := paymos.SignRequest(v.APIKey, v.APISecret, ts, v.Method, v.Path, v.Query, []byte(v.Body))
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if signed.BodySHA256 != "" {
			t.Fatalf("empty body hash must be empty string, got %q", signed.BodySHA256)
		}
		if signed.Signature != v.Signature || signed.Signature != pinnedPostEmptySig {
			t.Fatalf("signature=%q want %q", signed.Signature, pinnedPostEmptySig)
		}
		if signed.Authorization != v.Authorization {
			t.Fatalf("authorization=%q want %q", signed.Authorization, v.Authorization)
		}
	})
	vectorCount++

	// 3. get_query_signing
	t.Run("get_query_signing", func(t *testing.T) {
		v := doc.Vectors.GetQuerySigning
		ts, _ := strconv.ParseInt(v.Timestamp, 10, 64)
		signed, err := paymos.SignRequest(v.APIKey, v.APISecret, ts, v.Method, v.Path, v.Query, nil)
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if signed.Signature != v.Signature || signed.Signature != pinnedGetQuerySig {
			t.Fatalf("signature=%q want %q", signed.Signature, pinnedGetQuerySig)
		}
	})
	vectorCount++

	// 4. canonical webhook vector
	t.Run("webhook", func(t *testing.T) {
		w := doc.Vectors.Webhook
		computed, err := paymos.SignWebhookPayload(w.Secret, w.Timestamp, []byte(w.RawBody))
		if err != nil {
			t.Fatalf("SignWebhookPayload failed: %v", err)
		}
		if computed != w.Signature || computed != pinnedWebhookHex {
			t.Fatalf("webhook sig=%q want %q", computed, pinnedWebhookHex)
		}
		ev, err := paymos.ConstructWebhookEvent([]byte(w.RawBody), w.Header, w.Secret, paymos.VerifyOptions{
			MaxAgeSeconds:        paymos.Int64Ptr(w.ToleranceSeconds),
			MaxFutureSkewSeconds: paymos.Int64Ptr(w.ToleranceSeconds),
			NowUnix:              paymos.Int64Ptr(w.Now),
		})
		if err != nil {
			t.Fatalf("ConstructWebhookEvent failed: %v", err)
		}
		if ev.EventID != "evt_123" || ev.EventType != "invoice.paid" || ev.Version != 1 || ev.OccurredAt != 1700000000 {
			t.Fatalf("unexpected envelope: %+v", ev)
		}
	})
	vectorCount++

	// 5..20. All 16 TON webhook vectors
	if len(doc.Vectors.TonWebhooks.Vectors) != 16 {
		t.Fatalf("expected 16 TON webhook vectors, got %d", len(doc.Vectors.TonWebhooks.Vectors))
	}
	for _, tv := range doc.Vectors.TonWebhooks.Vectors {
		t.Run("ton_"+tv.Name, func(t *testing.T) {
			ev, err := paymos.ConstructWebhookEvent([]byte(tv.RawBody), tv.Header, doc.Vectors.TonWebhooks.Secret, paymos.VerifyOptions{
				NowUnix: paymos.Int64Ptr(doc.Vectors.TonWebhooks.Now),
			})
			if err != nil {
				t.Fatalf("ConstructWebhookEvent(%s) failed: %v", tv.Name, err)
			}
			if ev.EventID != tv.EventID || ev.EventType != tv.EventType || ev.Version != tv.Version {
				t.Fatalf("envelope mismatch: got (%s, %s, %d)", ev.EventID, ev.EventType, ev.Version)
			}
			for _, exp := range tv.Expect {
				got := lookupPath(ev.Data, exp.Path)
				if !jsonValuesEqual(got, exp.Value) {
					t.Fatalf("%s path %v = %#v (%T), want %#v (%T)", tv.Name, exp.Path, got, got, exp.Value, exp.Value)
				}
			}
		})
		vectorCount++
	}

	if vectorCount != 20 {
		t.Fatalf("expected exactly 20 contract conformance vectors, ran %d", vectorCount)
	}

	// Verify ProblemDetails fixtures sanitize cleanly without data loss.
	flat := paymos.SanitizeProblemDetails(doc.Vectors.ProblemDetails.Flat)
	if flat.Type != "about:blank" || flat.Status != 409 || flat.Code != "conflict" || flat.Field != "client_request_id" {
		t.Fatalf("flat problem mismatch: %+v", flat)
	}
	multi := paymos.SanitizeProblemDetails(doc.Vectors.ProblemDetails.Multi)
	if multi.Type != "about:blank" || multi.Status != 400 || multi.Code != "validation_failed" || len(multi.Errors) != 1 {
		t.Fatalf("multi problem mismatch: %+v", multi)
	}
	for i, fe := range multi.Errors {
		if i == 0 && (fe.Code != "field_required" || fe.Field != "address") {
			t.Fatalf("multi field error mismatch: %+v", fe)
		}
	}

	// Verify all contract invoice payment_url values pass ValidateCheckoutURL.
	for _, u := range []string{
		doc.Vectors.Invoices.CreateSingleProduct.Response.PaymentURL,
		doc.Vectors.Invoices.CreateMultiProduct.Response.PaymentURL,
		doc.Vectors.Invoices.LegacyWithoutProducts.Response.PaymentURL,
		doc.Vectors.Invoices.NullProducts.Response.PaymentURL,
	} {
		if !paymos.IsValidCheckoutURL(u) {
			t.Fatalf("contract payment_url %q rejected by ValidateCheckoutURL", u)
		}
	}
}

func lookupPath(m map[string]any, path []string) any {
	var cur any = m
	for _, seg := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[seg]
	}
	return cur
}

func jsonValuesEqual(a, b any) bool {
	na, aIsNum := a.(json.Number)
	nb, bIsNum := b.(json.Number)
	if aIsNum && bIsNum {
		return na.String() == nb.String()
	}
	return a == b
}

func TestCatalogInvariantsAndTransitions(t *testing.T) {
	// 4 stablecoins (2dp) strictly separate from gold-backed XAUT (6dp).
	if len(paymos.Stablecoins()) != 4 {
		t.Fatalf("expected 4 stablecoins, got %d", len(paymos.Stablecoins()))
	}
	gold := "XAUT"
	if paymos.IsStablecoin(gold) {
		t.Fatal("XAUT must NEVER be classified as a stablecoin")
	}
	if !paymos.IsGoldBackedAsset(gold) || paymos.AssetKind(gold) != "gold_backed" {
		t.Fatal("XAUT must be classified as gold_backed")
	}
	if dec, ok := paymos.CurrencyMinorUnits(gold); !ok || dec != 6 {
		t.Fatalf("XAUT minor units = (%d,%v), want (6,true)", dec, ok)
	}
	for _, sc := range paymos.Stablecoins() {
		if !paymos.IsStablecoin(sc) || paymos.AssetKind(sc) != "stablecoin" {
			t.Fatalf("%s must be a stablecoin", sc)
		}
		if dec, ok := paymos.CurrencyMinorUnits(sc); !ok || dec != 2 {
			t.Fatalf("%s minor units = (%d,%v), want (2,true)", sc, dec, ok)
		}
	}

	// 13 deposit networks vs 11 withdrawal/Payment Channel networks (NEAR/SUI deposit-only).
	if len(paymos.DepositNetworks()) != 13 {
		t.Fatalf("expected 13 deposit networks, got %d", len(paymos.DepositNetworks()))
	}
	if len(paymos.WithdrawalNetworks()) != 11 || len(paymos.PaymentChannelNetworks()) != 11 {
		t.Fatalf("expected 11 withdrawal & payment channel networks")
	}
	for _, depOnly := range []string{"NEAR", "SUI"} {
		if !paymos.IsDepositNetwork(depOnly) || !paymos.IsDepositOnlyNetwork(depOnly) ||
			paymos.IsWithdrawalNetwork(depOnly) || paymos.IsPaymentChannelNetwork(depOnly) {
			t.Fatalf("%s must be deposit-only", depOnly)
		}
	}

	// 45 ISO 4217 fiats (4 zero-dp, 2 three-dp, 39 two-dp).
	if len(paymos.FiatCurrencies()) != 45 || len(paymos.FiatMinorUnitsMap()) != 45 {
		t.Fatalf("expected 45 fiats, got %d", len(paymos.FiatCurrencies()))
	}
	var c0, c2, c3 int
	for _, code := range paymos.FiatCurrencies() {
		dp, ok := paymos.FiatMinorUnits(code)
		if !ok {
			t.Fatalf("missing fiat %s", code)
		}
		switch dp {
		case 0:
			c0++
		case 2:
			c2++
		case 3:
			c3++
		default:
			t.Fatalf("unexpected decimals %d for %s", dp, code)
		}
	}
	if c0 != 4 || c3 != 2 || c2 != 39 {
		t.Fatalf("fiat decimal distribution 0dp=%d 2dp=%d 3dp=%d, want 4/39/2", c0, c2, c3)
	}

	// Exact 9 wire InvoiceStatus + monotonic transition helper.
	if len(paymos.InvoiceStatuses()) != 9 || len(paymos.TerminalInvoiceStatuses()) != 5 {
		t.Fatalf("expected 9 invoice statuses (5 terminal)")
	}
	if len(paymos.WebhookEventTypes()) != 18 {
		t.Fatalf("expected 18 webhook events, got %d", len(paymos.WebhookEventTypes()))
	}

	// Valid monotonic transitions.
	for _, pair := range [][2]paymos.InvoiceStatus{
		{paymos.InvoiceAwaitingClient, paymos.InvoiceAwaitingPayment},
		{paymos.InvoiceAwaitingClient, paymos.InvoiceCancelled},
		{paymos.InvoiceAwaitingPayment, paymos.InvoiceConfirming},
		{paymos.InvoiceAwaitingPayment, paymos.InvoicePaid},
		{paymos.InvoiceConfirming, paymos.InvoiceUnderpaidWaiting},
		{paymos.InvoiceUnderpaidWaiting, paymos.InvoiceConfirming},
		{paymos.InvoiceUnderpaidWaiting, paymos.InvoicePaidOver},
		{paymos.InvoiceConfirming, paymos.InvoiceExpired},
		{paymos.InvoicePaid, paymos.InvoicePaid}, // idempotent
	} {
		if !paymos.CanTransitionInvoiceStatus(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be allowed", pair[0], pair[1])
		}
	}
	// Disallowed regressions & terminal escapes.
	for _, pair := range [][2]paymos.InvoiceStatus{
		{paymos.InvoiceAwaitingPayment, paymos.InvoiceAwaitingClient},
		{paymos.InvoiceConfirming, paymos.InvoiceAwaitingPayment},
		{paymos.InvoiceUnderpaidWaiting, paymos.InvoiceAwaitingClient},
		{paymos.InvoicePaid, paymos.InvoiceConfirming},
		{paymos.InvoicePaid, paymos.InvoicePaidOver},
		{paymos.InvoiceExpired, paymos.InvoicePaid},
		{paymos.InvoiceCancelled, paymos.InvoiceAwaitingPayment},
		{paymos.InvoiceUnderpaid, paymos.InvoicePaid},
		{"unknown", paymos.InvoicePaid},
		{paymos.InvoiceAwaitingPayment, "unknown"},
	} {
		if paymos.CanTransitionInvoiceStatus(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be rejected", pair[0], pair[1])
		}
	}
}

func TestCheckoutURLAllowlistAndSigningValidation(t *testing.T) {
	// Valid English-word IDs MUST pass on both Hosted Checkout hosts.
	for _, id := range []string{"inv_orders_live_1", "orders_live_1", "task_live_1", "inv_desk_live_1", "inv_74BPZFhr9qy9Uz2fbRkdJX"} {
		u1, err := paymos.BuildCheckoutURL(id, false)
		if err != nil || !paymos.IsValidCheckoutURL(u1) {
			t.Fatalf("valid checkout ID %q rejected: %v", id, err)
		}
		u2, err := paymos.BuildCheckoutURL(id, true)
		if err != nil || !paymos.IsValidCheckoutURL(u2) {
			t.Fatalf("valid short checkout ID %q rejected: %v", id, err)
		}
	}

	// Anchored secret prefixes (even bare 3-char pk_/rk_/sk_/rs_) MUST be rejected.
	for _, bad := range []string{
		"https://checkout.paymos.io/invoice/pk_",
		"https://checkout.paymos.io/invoice/rk_",
		"https://checkout.paymos.io/invoice/sk_",
		"https://checkout.paymos.io/invoice/rs_",
		"https://checkout.paymos.io/invoice/whsec_",
		"https://checkout.paymos.io/invoice/wgt_",
		"https://pay.paymos.io/i/inv-pk_",
		"https://pay.paymos.io/i/inv_sk_test_1",
		"http://checkout.paymos.io/invoice/inv_1",
		"https://checkout.paymos.io:443/invoice/inv_1",
		"https://checkout.paymos.io./invoice/inv_1",
		"https://checkout.paymos.io/invoice/inv_1?x=1",
		"https://checkout.paymos.io/invoice/inv_1#frag",
		paymos.HomepageURL + "/i/inv_1",
		"https://evil.example/invoice/inv_1",
	} {
		if paymos.IsValidCheckoutURL(bad) {
			t.Errorf("bad checkout URL %q must be rejected", bad)
		}
	}

	// API Base URL origin lock + strict loopback opt-in.
	if got, err := paymos.ValidateAPIBaseURL("https://api.paymos.io/", false); err != nil || got != paymos.CanonicalAPIBaseURL {
		t.Fatalf("canonical base URL failed: %q %v", got, err)
	}
	for _, lb := range []struct {
		in, want string
	}{
		{"http://localhost", "http://localhost"},
		{"http://localhost:8080/", "http://localhost:8080"},
		{"http://127.0.0.1", "http://127.0.0.1"},
		{"http://127.0.1.2:9000", "http://127.0.1.2:9000"},
		{"http://127.255.255.254:80", "http://127.255.255.254:80"},
		{"http://[::1]", "http://[::1]"},
		{"http://[::1]:8443/", "http://[::1]:8443"},
	} {
		if _, err := paymos.ValidateAPIBaseURL(lb.in, false); err == nil {
			t.Errorf("loopback %q must fail when allowInsecureLoopback=false", lb.in)
		}
		if got, err := paymos.ValidateAPIBaseURL(lb.in, true); err != nil || got != lb.want {
			t.Errorf("loopback %q with opt-in: got (%q, %v) want %q", lb.in, got, err, lb.want)
		}
	}
	for _, badBase := range []string{
		"http://api.paymos.io",
		"https://api.paymos.io:443",
		"https://api.paymos.io/v1",
		"http://0177.0.0.1:8080",       // octal
		"http://127.00.0.1:8080",       // leading zero
		"http://0x7f.0.0.1:8080",       // hex
		"http://2130706433:8080",       // integer IP
		"http://127.1:8080",            // shorthand
		"http://[::ffff:127.0.0.1]:80", // IPv4-mapped IPv6
		"http://[0:0:0:0:0:0:0:1]:80",  // expanded IPv6
		"http://user@127.0.0.1:8080",   // userinfo
		"http://127.0.0.1:0",           // port 0
		"http://127.0.0.1:080",         // leading zero port
		"http://127.0.0.1:70000",       // port > 65535
		"http://127.0.0.1:8080/v1",     // non-root path
		"http://127.0.0.1:",            // empty port
	} {
		if _, err := paymos.ValidateAPIBaseURL(badBase, true); err == nil {
			t.Errorf("bad base URL %q must be rejected", badBase)
		}
	}

	// RFC 3986 encode-before-sort query canonicalization.
	vals := url.Values{}
	vals.Add("a-b", "1")
	vals.Add("a/b", "2")
	q, err := paymos.CanonicalQuery(vals)
	if err != nil || q != "?a%2Fb=2&a-b=1" {
		t.Fatalf("encode-before-sort query = (%q, %v), want ?a%%2Fb=2&a-b=1", q, err)
	}

	// Route, role, env, 6-pass percent-decoded path checks.
	ts := int64(1700000000)
	for _, unsignedTime := range []string{
		"/v1/time",
		"/v1/time/",
		"/v1/%74ime",
		"/v1/%2574ime",
		"/v1/sandbox/time",
		"/v1/sandbox/time/",
		"/v1/%73andbox/%74ime",
		"/v1/%2573andbox/%2574ime",
	} {
		isUnsigned, err := paymos.IsUnsignedTimeRoute(unsignedTime)
		if err != nil || !isUnsigned {
			t.Fatalf("IsUnsignedTimeRoute(%q) = (%v, %v), want (true, nil)", unsignedTime, isUnsigned, err)
		}
		if _, err := paymos.SignRequest("pk_test_k", "sk_test_s", ts, "GET", unsignedTime, "", nil); err == nil {
			t.Errorf("SignRequest must refuse unsigned time route %q", unsignedTime)
		}
	}

	// Reject ';', '//', wgt_*, foreign anchored prefixes, live/test mismatch.
	for _, badPath := range []string{
		"/v1/invoices;a=1",
		"/v1/invoices/%3bfoo",
		"/v1//invoices",
		"/v1/invoices/pk_",
		"/v1/invoices/sk_test_leak1",
		"/v1/invoices/%73k_test_leak1",
		"/v1/invoices/whsec_leak1",
		"/v1/invoices/wgt_leak1",
		"/v1/invoices/%2525252525252561", // >6 passes
	} {
		if _, err := paymos.SignRequest("pk_test_k", "sk_test_s", ts, "GET", badPath, "", nil); err == nil {
			t.Errorf("SignRequest must reject path %q", badPath)
		}
	}
	if _, err := paymos.SignRequest("wgt_pub1", "sk_test_s", ts, "GET", "/v1/invoices", "", nil); err == nil {
		t.Fatal("wgt_* key must be rejected")
	}
	if _, err := paymos.SignRequest("pk_live_k", "sk_test_s", ts, "GET", "/v1/invoices", "", nil); err == nil {
		t.Fatal("live/test mismatch must be rejected")
	}
	if _, err := paymos.SignRequest("pk_test_k", "rs_test_s", ts, "GET", "/v1/invoices", "", nil); err == nil {
		t.Fatal("rs_* secret with pk_* key must be rejected")
	}

	// /v1/sandbox/balances -> rk_test_* ONLY.
	if _, err := paymos.SignRequest("rk_test_k", "sk_test_s", ts, "GET", "/v1/sandbox/balances", "", nil); err != nil {
		t.Fatalf("rk_test_k + sk_test_s on /v1/sandbox/balances must pass: %v", err)
	}
	if _, err := paymos.SignRequest("rk_test_k", "rs_test_s", ts, "GET", "/v1/sandbox/balances", "", nil); err != nil {
		t.Fatalf("rk_test_k + rs_test_s on /v1/sandbox/balances must pass: %v", err)
	}
	if _, err := paymos.SignRequest("pk_test_k", "sk_test_s", ts, "GET", "/v1/sandbox/balances", "", nil); err == nil {
		t.Fatal("pk_test_* on /v1/sandbox/balances must be rejected")
	}
	if _, err := paymos.SignRequest("rk_live_k", "sk_live_"+"a1", ts, "GET", "/v1/sandbox/balances", "", nil); err == nil {
		t.Fatal("rk_live_* on /v1/sandbox/balances must be rejected")
	}
	if _, err := paymos.SignRequest("pk_test_k", "sk_test_s", ts, "GET", "/v1/%73andbox/%62alances", "", nil); err == nil {
		t.Fatal("percent-encoded /v1/sandbox/balances with pk_test_* must be rejected")
	}
}
