package paymos_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

func TestWebhookVerificationPrimaryFailClosedAndRotation(t *testing.T) {
	now := int64(1700000000)
	primary := []byte("whsec_primary_secret_1")
	previous := []byte("whsec_previous_secret_0")
	body := []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","completed_at":null}}`)

	hdrPrimary, err := paymos.BuildWebhookSignatureHeader(string(primary), now, body, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader: %v", err)
	}
	hdrPrev, err := paymos.BuildWebhookSignatureHeader(string(previous), now, body, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader prev: %v", err)
	}

	// Tolerance 0 passes exact second and rejects 1s drift.
	res0 := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrimary, primary, previous, paymos.VerifyOptions{
		MaxAgeSeconds:        paymos.Int64Ptr(0),
		MaxFutureSkewSeconds: paymos.Int64Ptr(0),
		NowUnix:              paymos.Int64Ptr(now),
	})
	if !res0.Valid || res0.MatchedSecret != "primary" {
		t.Fatalf("tolerance=0 exact second failed: %+v", res0)
	}
	resDrift := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrimary, primary, previous, paymos.VerifyOptions{
		MaxAgeSeconds:        paymos.Int64Ptr(0),
		MaxFutureSkewSeconds: paymos.Int64Ptr(0),
		NowUnix:              paymos.Int64Ptr(now + 1),
	})
	if resDrift.Valid || resDrift.Reason != paymos.ReasonTimestampExpired {
		t.Fatalf("tolerance=0 1s drift must fail: %+v", resDrift)
	}

	// Rotation with valid primary + valid previous succeeds.
	resPrev := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrev, primary, previous, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(now),
	})
	if !resPrev.Valid || resPrev.MatchedSecret != "previous" {
		t.Fatalf("rotation previous secret failed: %+v", resPrev)
	}

	// CRITICAL: Fail closed whenever primary secret is empty OR invalid — EVEN IF previous is valid!
	// Result reason & message MUST be uniform ReasonSignatureMismatch (zero secret-presence oracle).
	badPrimaries := [][]byte{nil, {}, []byte("not_a_whsec"), []byte("whsec_"), []byte("pk_live_wrong")}
	for _, bp := range badPrimaries {
		res := paymos.VerifyWebhookSignatureDetailedBytes(body, hdrPrev, bp, previous, paymos.VerifyOptions{
			NowUnix: paymos.Int64Ptr(now),
		})
		if res.Valid {
			t.Fatalf("empty/invalid primary %q MUST fail closed even when previous matches", string(bp))
		}
		if res.Reason != paymos.ReasonSignatureMismatch {
			t.Fatalf("empty/invalid primary %q leaked oracle reason=%q (want %q)", string(bp), res.Reason, paymos.ReasonSignatureMismatch)
		}
	}

	// Non-prefixed dummy key can never authenticate even if someone signs with it.
	wrongHdr := "t=1700000000,v1=" + strings.Repeat("0", 64)
	resWrong := paymos.VerifyWebhookSignatureDetailedBytes(body, wrongHdr, primary, nil, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(now),
	})
	resNoSec := paymos.VerifyWebhookSignatureDetailedBytes(body, wrongHdr, nil, nil, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(now),
	})
	if resWrong.Reason != resNoSec.Reason || resWrong.Message != resNoSec.Message {
		t.Fatalf("secret-presence oracle detected: configured=%+v unconfigured=%+v", resWrong, resNoSec)
	}
}

func TestWebhookHTTPFramingOrder405_400_413Before415_401(t *testing.T) {
	sig := "t=1700000000,v1=" + strings.Repeat("a", 64)
	body := []byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`)

	// 1. Non-POST and method overrides -> 405 + Allow: POST.
	t.Run("method_and_overrides_405", func(t *testing.T) {
		rGet := httptest.NewRequest(http.MethodGet, "/webhooks/paymos", nil)
		_, _, ferr := paymos.ReadAndValidateWebhookHTTP(rGet, paymos.MaxWebhookPayloadBytes)
		if ferr == nil || ferr.Status != http.StatusMethodNotAllowed || ferr.ExtraHeaders["Allow"] != http.MethodPost {
			t.Fatalf("GET expected 405 + Allow: POST, got %+v", ferr)
		}
		for _, ovHdr := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"} {
			r := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			r.Header.Set(ovHdr, "DELETE")
			r.Header.Set(paymos.WebhookSignatureHeader, sig)
			_, _, ferr := paymos.ReadAndValidateWebhookHTTP(r, paymos.MaxWebhookPayloadBytes)
			if ferr == nil || ferr.Status != http.StatusMethodNotAllowed || ferr.ExtraHeaders["Allow"] != http.MethodPost {
				t.Fatalf("header %s expected 405 + Allow: POST, got %+v", ovHdr, ferr)
			}
		}
		// H-2: Method-override header MUST return 405 + Allow: POST even alongside a bad control header!
		rOvWithBadCtrl := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		rOvWithBadCtrl.Header["A-Bad"] = []string{"\x01"}
		rOvWithBadCtrl.Header.Set("X-Method-Override", "GET")
		rOvWithBadCtrl.Header.Set(paymos.WebhookSignatureHeader, sig)
		_, _, ferr = paymos.ReadAndValidateWebhookHTTP(rOvWithBadCtrl, paymos.MaxWebhookPayloadBytes)
		if ferr == nil || ferr.Status != http.StatusMethodNotAllowed || ferr.ExtraHeaders["Allow"] != http.MethodPost {
			t.Fatalf("A-Bad ctrl + X-Method-Override expected 405 + Allow: POST, got %+v", ferr)
		}
		// H-2: _method query param via '&', ';', multi-pass percent-encoding, and >6-pass over-nested escapes.
		for _, qURL := range []string{
			"/webhooks/paymos?_method=PUT",
			"/webhooks/paymos?a=1;_method=DELETE",
			"/webhooks/paymos?%5fmethod=GET",
			"/webhooks/paymos?%255fmethod=DELETE",
			"/webhooks/paymos?%252525252525255fmethod=GET",
		} {
			rQuery := httptest.NewRequest(http.MethodPost, qURL, bytes.NewReader(body))
			rQuery.Header.Set(paymos.WebhookSignatureHeader, sig)
			_, _, ferr = paymos.ReadAndValidateWebhookHTTP(rQuery, paymos.MaxWebhookPayloadBytes)
			if ferr == nil || ferr.Status != http.StatusMethodNotAllowed || ferr.ExtraHeaders["Allow"] != http.MethodPost {
				t.Fatalf("query %s expected 405 + Allow: POST, got %+v", qURL, ferr)
			}
		}
	})

	// 2. Framing conflicts: CL+TE, duplicate/comma/non-chunked TE, duplicate/comma/non-canonical/mismatched CL -> 400.
	t.Run("framing_conflicts_400", func(t *testing.T) {
		// CL + TE
		rCLTE := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		rCLTE.Header.Set("Content-Length", "10")
		rCLTE.Header.Set("Transfer-Encoding", "chunked")
		if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(rCLTE, paymos.MaxWebhookPayloadBytes); ferr == nil || ferr.Status != http.StatusBadRequest {
			t.Fatalf("CL+TE expected 400, got %+v", ferr)
		}
		// Non-chunked / comma / duplicate TE
		for _, teVals := range [][]string{{"gzip"}, {"chunked, chunked"}, {"chunked", "chunked"}, {""}} {
			r := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			r.ContentLength = -1
			r.Header["Transfer-Encoding"] = teVals
			if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(r, paymos.MaxWebhookPayloadBytes); ferr == nil || ferr.Status != http.StatusBadRequest {
				t.Fatalf("TE=%v expected 400, got %+v", teVals, ferr)
			}
		}
		// Valid single chunked TE passes framing!
		rChunked := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		rChunked.ContentLength = -1
		rChunked.TransferEncoding = []string{"chunked"}
		rChunked.Header.Set(paymos.WebhookSignatureHeader, sig)
		if gotBody, gotSig, ferr := paymos.ReadAndValidateWebhookHTTP(rChunked, paymos.MaxWebhookPayloadBytes); ferr != nil || string(gotBody) != string(body) || gotSig != sig {
			t.Fatalf("valid chunked request rejected: ferr=%+v", ferr)
		}
		// Duplicate / comma / non-canonical / mismatched CL
		for _, clVals := range [][]string{{"10", "10"}, {"10, 10"}, {"010"}, {"+10"}, {"-1"}, {"abc"}, {"999"}} {
			r := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			r.ContentLength = -1
			r.Header["Content-Length"] = clVals
			r.Header.Set(paymos.WebhookSignatureHeader, sig)
			if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(r, paymos.MaxWebhookPayloadBytes); ferr == nil || ferr.Status != http.StatusBadRequest {
				t.Fatalf("CL=%v expected 400, got %+v", clVals, ferr)
			}
		}
	})

	// 3. 413 streaming cap MUST fire BEFORE 415 Content-Encoding!
	t.Run("413_before_415", func(t *testing.T) {
		over := bytes.Repeat([]byte("x"), int(paymos.MaxWebhookPayloadBytes)+1)
		r := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(over))
		r.ContentLength = -1 // streaming body, not declared CL!
		r.Header.Set("Content-Encoding", "gzip")
		r.Header.Set(paymos.WebhookSignatureHeader, sig)
		_, _, ferr := paymos.ReadAndValidateWebhookHTTP(r, paymos.MaxWebhookPayloadBytes)
		if ferr == nil || ferr.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized gzip body must return 413 BEFORE 415, got %+v", ferr)
		}
	})

	// 4. 415 Content-Encoding: reject empty, comma, duplicate, non-identity; allow absent or single "identity".
	t.Run("content_encoding_415", func(t *testing.T) {
		for _, badCE := range [][]string{{""}, {"   "}, {"gzip"}, {"br"}, {"identity, identity"}, {"identity", "identity"}} {
			r := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			r.Header["Content-Encoding"] = badCE
			r.Header.Set(paymos.WebhookSignatureHeader, sig)
			_, _, ferr := paymos.ReadAndValidateWebhookHTTP(r, paymos.MaxWebhookPayloadBytes)
			if ferr == nil || ferr.Status != http.StatusUnsupportedMediaType {
				t.Fatalf("Content-Encoding=%v expected 415, got %+v", badCE, ferr)
			}
		}
		rOK := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		rOK.Header.Set("Content-Encoding", "IDENTITY")
		rOK.Header.Set(paymos.WebhookSignatureHeader, sig)
		if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(rOK, paymos.MaxWebhookPayloadBytes); ferr != nil {
			t.Fatalf("single identity Content-Encoding should pass: %+v", ferr)
		}
	})

	// 5. H-3: Forbidden aliases (400), duplicate signature headers (400, incl. comma-joined
	//    with or without spaces in O(N)), and missing signature (401).
	t.Run("forbidden_aliases_and_duplicates", func(t *testing.T) {
		vendor := "Paymos"
		aliases := []string{
			"X-" + vendor + "-Signature",
			"Webhook-Signature",
			"X-Webhook-Signatures",
			"Webhook-Signatures",
			vendor + "-Webhook-Signature",
			vendor + "-Signature",
		}
		for _, alias := range aliases {
			r := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			r.Header.Set(paymos.WebhookSignatureHeader, sig)
			r.Header.Set(alias, sig)
			_, _, ferr := paymos.ReadAndValidateWebhookHTTP(r, paymos.MaxWebhookPayloadBytes)
			if ferr == nil || ferr.Status != http.StatusBadRequest || ferr.Code != string(paymos.ReasonForbiddenAlias) {
				t.Fatalf("alias %s expected 400 forbidden_header_alias, got %+v", alias, ferr)
			}
		}
		rDup := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		rDup.Header[paymos.WebhookSignatureHeader] = []string{sig, sig}
		if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(rDup, paymos.MaxWebhookPayloadBytes); ferr == nil || ferr.Status != http.StatusBadRequest || ferr.Code != string(paymos.ReasonDuplicateSignature) {
			t.Fatalf("multi-header duplicate expected 400 duplicate_signature_header, got %+v", ferr)
		}
		for _, joined := range []string{sig + "," + sig, sig + ", " + sig} {
			rJoined := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
			rJoined.Header.Set(paymos.WebhookSignatureHeader, joined)
			if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(rJoined, paymos.MaxWebhookPayloadBytes); ferr == nil || ferr.Status != http.StatusBadRequest || ferr.Code != string(paymos.ReasonDuplicateSignature) {
				t.Fatalf("comma-joined duplicate %q expected 400 duplicate_signature_header, got %+v", joined, ferr)
			}
		}
		rMissing := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		if _, _, ferr := paymos.ReadAndValidateWebhookHTTP(rMissing, paymos.MaxWebhookPayloadBytes); ferr == nil || ferr.Status != http.StatusUnauthorized || ferr.Code != "invalid_signature" {
			t.Fatalf("missing signature expected 401 invalid_signature, got %+v", ferr)
		}
		// Comma-joined duplicate header without spaces also rejected by O(N) parser.
		if _, err := paymos.ParseWebhookSignatureHeader(sig + "," + sig); err == nil {
			t.Fatal("comma-joined duplicate signature header without spaces must be rejected")
		}
	})
}

func TestStrictRFC8259JSONEnvelopeParser(t *testing.T) {
	// Preserves JSON null inside data!
	withNull := []byte(`{"event_id":"evt_null","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","completed_at":null,"nested":{"note":null}}}`)
	ev, err := paymos.ParseWebhookEvent(withNull, true)
	if err != nil {
		t.Fatalf("valid payload with null failed: %v", err)
	}
	if val, exists := ev.Data["completed_at"]; !exists || val != nil {
		t.Fatalf("JSON null in data was not preserved: exists=%v val=%#v", exists, val)
	}
	if nested, ok := ev.Data["nested"].(map[string]any); !ok {
		t.Fatal("nested object missing")
	} else if val, exists := nested["note"]; !exists || val != nil {
		t.Fatalf("nested JSON null was not preserved: exists=%v val=%#v", exists, val)
	}

	// Rejects duplicate keys (raw AND \uXXXX escaped), depth > 32, numeric > 64 / exponent DoS,
	// trailing garbage, control/whitespace/U+2028/U+2029 in event_id/event_type, occurred_at bounds.
	deep33 := `{"event_id":"evt_d","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":` +
		strings.Repeat(`{"a":`, 32) + `1` + strings.Repeat(`}`, 32) + `}`
	longNum := `{"event_id":"evt_n","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":` +
		strings.Repeat("9", 65) + `}}`
	expDoS := `{"event_id":"evt_e","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":1e999999}}`

	badPayloads := []struct {
		name string
		raw  string
	}{
		{"dup_key_raw", `{"event_id":"a","event_id":"b","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`},
		{"dup_key_unicode", `{"event_id":"a","event_\u0069d":"b","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`},
		{"dup_key_nested", `{"event_id":"a","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"k":1,"\u006b":2}}`},
		{"depth_33", deep33},
		{"num_over_64", longNum},
		{"exp_dos", expDoS},
		{"trailing_garbage", `{"event_id":"a","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}} {}`},
		{"lone_surrogate", `{"event_id":"a","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"s":"\uD800"}}`},
		{"event_id_space", `{"event_id":"evt 1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`},
		{"event_id_ctrl", `{"event_id":"evt\n1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`},
		{"event_id_u2028", "{\"event_id\":\"evt\u20281\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"},
		{"event_type_u2029", "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\u2029\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"},
		{"occurred_at_zero", `{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":0,"data":{}}`},
		{"occurred_at_huge", `{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1000000000000,"data":{}}`},
		{"data_null", `{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":null}`},
		{"bom_prefix", "\xef\xbb\xbf" + `{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`},
		// M-3: Reject >256 byte event_id and unicode.Cf (Bidi RLO U+202E, ZWSP U+200B, BOM U+FEFF).
		{"event_id_over_256", `{"event_id":"` + strings.Repeat("e", 257) + `","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`},
		{"event_id_bidi_rlo", "{\"event_id\":\"evt_\u202e1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"},
		{"event_id_zwsp", "{\"event_id\":\"evt_\u200b1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"},
		{"event_type_cf", "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.\u200bpaid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"},
	}
	for _, tc := range badPayloads {
		if _, err := paymos.ParseWebhookEvent([]byte(tc.raw), false); err == nil {
			t.Errorf("%s: expected RFC 8259 parser to reject payload", tc.name)
		}
	}

	// M-3: Valid 256-byte event_id MUST be accepted!
	maxID := strings.Repeat("e", paymos.MaxWebhookIdentifierLength)
	ok256 := []byte(`{"event_id":"` + maxID + `","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`)
	if ev256, err := paymos.ParseWebhookEvent(ok256, true); err != nil || ev256.EventID != maxID {
		t.Fatalf("256-byte event_id should be accepted: err=%v", err)
	}
}
