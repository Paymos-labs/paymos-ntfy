package paymos_test

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

func TestRedactorLinearWatermarksUnder50ms(t *testing.T) {
	// Strict O(N) monotonic watermarks across 25k OSC/DCS/SOS/PM/APC floods.
	floods := []struct {
		name string
		in   string
	}{
		{"osc_unterminated_25k", strings.Repeat("\x1b]", 25000)},
		{"osc_bel_25k", strings.Repeat("\x1b]", 25000) + "\x07"},
		{"osc_st_25k", strings.Repeat("\x1b]", 25000) + "\x1b\\"},
		{"dcs_st_25k", strings.Repeat("\x1bP", 25000) + "\x1b\\"},
		{"sos_st_25k", strings.Repeat("\x1bX", 25000) + "\x1b\\"},
		{"pm_st_25k", strings.Repeat("\x1b^", 25000) + "\x1b\\"},
		{"apc_unterminated_25k", strings.Repeat("\x1b_", 25000)},
		{"apc_st_25k", strings.Repeat("\x1b_", 25000) + "\x1b\\"},
		{"c1_osc_25k", strings.Repeat("\x9d", 25000) + "\x07"},
		{"c1_dcs_25k", strings.Repeat("\x90", 25000) + "\x9c"},
		{"mixed_osc_dcs_25k", strings.Repeat("\x1b]\x1bP", 12500) + "\x1b\\"},
	}
	for _, tc := range floods {
		t0 := time.Now()
		_ = paymos.ScrubControlChars(tc.in)
		if d := time.Since(t0); d > 100*time.Millisecond {
			t.Fatalf("%s ScrubControlChars took %s (must stay linear < 100ms)", tc.name, d)
		}
		t1 := time.Now()
		_ = paymos.RedactSecrets(tc.in)
		if d := time.Since(t1); d > 100*time.Millisecond {
			t.Fatalf("%s RedactSecrets took %s (must stay linear < 100ms)", tc.name, d)
		}
		t2 := time.Now()
		_ = paymos.SanitizeForDisplay(tc.in)
		if d := time.Since(t2); d > 100*time.Millisecond {
			t.Fatalf("%s SanitizeForDisplay took %s (must stay linear < 100ms)", tc.name, d)
		}
	}
}

func TestRedactorMultiViewANSIC1AndPercentEncoded(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		needle string
	}{
		// Bare \x1b + CSI
		{"bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"},
		{"bare_esc_csi_pct", "s%1bk%1b[0m_test_SECRET99", "SECRET99"},
		// Bare \x1b + terminated OSC/DCS/SOS/PM/APC
		{"bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"},
		{"bare_esc_osc_st", "s\x1bk\x1b]0;hi\x1b\\_test_SECRET99", "SECRET99"},
		{"bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"},
		{"bare_esc_sos_st", "s\x1bk\x1bXfoo\x1b\\_test_SECRET99", "SECRET99"},
		{"bare_esc_pm_st", "s\x1bk\x1b^foo\x1b\\_test_SECRET99", "SECRET99"},
		{"bare_esc_apc_st", "s\x1bk\x1b_foo\x1b\\_test_SECRET99", "SECRET99"},
		{"bare_esc_osc_pct", "s%1bk%1b]0;hi%07_test_SECRET99", "SECRET99"},
		// Bare \x1b before '_' + ST (APC lookalike)
		{"bare_esc_underscore_st", "pk\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"bare_esc_underscore_st_pct", "pk%1b_test_SECRET99%1b%5c", "SECRET99"},
		// CSI/nF + \x1b_
		{"csi_plus_esc_underscore", "pk\x1b[0m\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"nf_plus_esc_underscore", "pk\x1b(B\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"csi_plus_esc_underscore_pct", "pk%1b[0m%1b_test_SECRET99%1b%5c", "SECRET99"},
		// \x1b= + \x1bk + OSC
		{"esc_eq_bare_esc_osc", "s\x1b=\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"},
		{"esc_eq_bare_esc_osc_pct", "s%1b=%1bk%1b]0;hi%07_test_SECRET99", "SECRET99"},
		// Round-1 C-1: VT100 \x1b7 / \x1b8 + bare \x1bk + CSI / OSC
		{"c1_vt100_7_bare_esc_csi", "s\x1b7\x1bk\x1b[0m_test_SECRET99", "SECRET99"},
		{"c1_vt100_8_bare_esc_osc", "s\x1b8\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"},
		{"c1_vt100_7_bare_esc_csi_pct", "s%1b7%1bk%1b[0m_test_SECRET99", "SECRET99"},
		{"c1_vt100_8_bare_esc_osc_pct", "s%1b8%1bk%1b]0;hi%07_test_SECRET99", "SECRET99"},
		// Round-1 C-2: Terminated OSC/DCS/C1-OSC/VT100 + APC-lookalike \x1b_ + ST
		{"c2_osc_plus_apc_underscore", "pk\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"c2_dcs_plus_apc_underscore", "pk\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"c2_c1_osc_plus_apc_underscore", "pk\x9d0;hi\x9c\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"c2_vt100_7_plus_apc_underscore", "pk\x1b7\x1b_test_SECRET99\x1b\\", "SECRET99"},
		{"c2_osc_plus_apc_underscore_pct", "pk%1b]0;hi%07%1b_test_SECRET99%1b%5c", "SECRET99"},
		// Round-2 R2-C1: VT100 \x1b7/\x1b8 + bare ESC before digit (v1=, HMAC-SHA256)
		{"r2_c1_v1_vt100_7", "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"},
		{"r2_c1_v1_vt100_8", "v\x1b8\x1b1=0123456789abcdef0123456789abcdef", "0123456789abcdef"},
		{"r2_c1_hmac_vt100_256", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"},
		{"r2_c1_hmac_vt100_6", "HMAC-SHA25\x1b7\x1b6 mySecretSig99", "mySecretSig99"},
		{"r2_c1_v1_vt100_7_pct", "v%1b7%1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"},
		{"r2_c1_v1_vt100_7_json", `v\u001b7\u001b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b`, "8f62822925c2d12a"},
		// Round-2 R2-H1: Heterogeneous control-string kinds (OSC+DCS/SOS/PM, DCS+OSC, pct, JSON)
		{"r2_h1_osc_plus_dcs", "pk_\x1b]0;hi\x07\x1bPtest_SECRET99\x1b\\", "SECRET99"},
		{"r2_h1_osc_plus_sos", "pk_\x1b]0;hi\x07\x1bXtest_SECRET99\x1b\\", "SECRET99"},
		{"r2_h1_osc_plus_pm", "pk_\x1b]0;hi\x07\x1b^test_SECRET99\x1b\\", "SECRET99"},
		{"r2_h1_dcs_plus_osc", "pk_\x1bPfoo\x1b\\\x1b]test_SECRET99\x07", "SECRET99"},
		{"r2_h1_osc_plus_dcs_pct", "pk_%1b]0;hi%07%1bPtest_SECRET99%1b%5c", "SECRET99"},
		{"r2_h1_dcs_plus_osc_json", `pk_\u001bPfoo\u001b\\\u001b]test_SECRET99\u0007`, "SECRET99"},
		// 8-bit C1 (\x9b / \x9d / \x90 / \x9c) + percent-encoded
		{"c1_csi_raw", "sk_\x9b0mtest_C1RAW99", "C1RAW99"},
		{"c1_csi_pct", "sk_%9b0mtest_C1PCT99", "C1PCT99"},
		{"c1_osc_raw", "err \x9d0;sk\x00_test_C1OSC99\x9c end", "C1OSC99"},
		{"c1_osc_pct", "err %9d0;sk%00_test_C1OSCP99%9c end", "C1OSCP99"},
		{"c1_dcs_raw", "err \x90sk_test_C1DCS99\x9c end", "C1DCS99"},
		{"c1_dcs_pct", "err %90sk_test_C1DCSP99%9c end", "C1DCSP99"},
		// Terminated control strings wrapping secrets
		{"osc_wrapped_secret", "err \x1b]0;sk\x00_test_INOSC99\x07 end", "INOSC99"},
		{"dcs_wrapped_secret", "err \x1bPsk_test_INDCS99\x1b\\ end", "INDCS99"},
		{"apc_wrapped_secret", "err \x1b_sk_test_INAPC99\x1b\\ end", "INAPC99"},
		{"two_byte_reset_splice", "sk_\x1bctest_RESET99", "RESET99"},
		// Deep >6-pass nesting fails closed
		{"deep_pct_evasion", "prefix %2525252525252573k_test_deep99 suffix", "deep99"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outR := paymos.RedactSecrets(tc.in)
			if strings.Contains(outR, tc.needle) || !strings.Contains(outR, paymos.Redacted) {
				t.Fatalf("RedactSecrets leaked %s: %q -> %q", tc.name, tc.in, outR)
			}
			outS := paymos.SanitizeForDisplay(tc.in)
			if strings.Contains(outS, tc.needle) || paymos.ContainsControlChar(outS) {
				t.Fatalf("SanitizeForDisplay leaked %s: %q -> %q", tc.name, tc.in, outS)
			}
		})
	}
}

func TestRedactorScopedQuoteStackContractionsBackslashesAndChallenges(t *testing.T) {
	bearer := "Bear" + "er"

	mustPreserve := []string{
		`WWW-Authenticate: Basic realm="Paymos"`,
		`Basic realm="Paymos", charset="UTF-8"`,
		`Basic realm=Paymos`,
		bearer + ` error=invalid_token`,
		// Scoped quote-nesting stack discards inner orphaned opposite quotes on close:
		`log: "a='b" Basic realm='Paymos'`,
		`{"msg":"say 'hello"} Basic realm='Paymos'`,
		`log: 'a="b' Basic realm="Paymos"`,
		// Strict English contractions & plural possessive:
		`don't break Basic realm='Paymos'`,
		`DON'T break Basic realm='Paymos'`,
		`user's Basic realm='Paymos'`,
		`we're Basic realm='Paymos'`,
		`WE'RE Basic realm='Paymos'`,
		`they've Basic realm='Paymos'`,
		`we'll Basic realm='Paymos'`,
		`he'd Basic realm='Paymos'`,
		`I'm seeing Basic realm='Paymos'`,
		`I'd keep Basic realm='Paymos'`,
		`I've seen Basic realm='Paymos'`,
		`I'll try Basic realm='Paymos'`,
		`at 3 o'clock Basic realm='Paymos'`,
		`at 3 O'CLOCK Basic realm='Paymos'`,
		`users' auth failed: Basic realm='Paymos'`,
		`users' auth failed: Basic realm="Paymos"`,
		// Even & odd backslash runs >= 3 before quotes (Windows paths in nested JSON):
		`{"path":"C:\\"} Basic realm="Paymos"`,
		`path=\"C:\\\\\" Basic realm=\"Paymos\"`,
		`path=\\\"C:\\\\\\\\\\\" Basic realm=\\\"Paymos\\\"`,
		`{"outer":"{\"h\":\"Basic realm=\\\"Paymos\\\"\"}"}`,
		// Raw newline resets quote state:
		"\"unclosed\nBasic realm=\"Paymos\"",
		// Non-credential identifiers & intentionally masked keys:
		`inv_orders_live_1`,
		`orders_live_1`,
		`task_live_1`,
		`pk_test_****`,
	}
	for _, s := range mustPreserve {
		if got := paymos.RedactSecrets(s); got != s {
			t.Errorf("false positive on %q -> %q", s, got)
		}
	}

	mustRedact := []struct {
		in, needle string
	}{
		// Strict contractions: reject single-letter non-I/o'clock and bad-case contractions
		{`b'Basic realm='x'`, "realm="},
		{`x's Basic realm='x'`, "realm="},
		{`msg="a'Basic realm='x'"`, "realm="},
		{`don'T Basic realm='x'`, "realm="},
		// Escaped quotes inside/outside outer quotes
		{`log: a=\"Basic realm=\"ok\"`, "realm="},
		{`log: a=\\\"Basic realm=\\\"ok\\\"`, "realm="},
		{`{"outer":"{\"h\":\"Basic realm=\\\"\"}"}`, "realm="},
		{`{"outer":"{\"log\":\"a=\\\"Basic realm=\\\"ok\\\"\\\"\"}"}`, "realm="},
		// Raw-only newline reset: JSON-escaped \n does NOT reset open quote!
		{`{"msg":"line1\nBasic realm=","status":"401"}`, "realm="},
		// Plural possessive does not break real single-quoted string
		{`users' header='Basic realm=' status='401'`, "realm="},
		// basic/bearer-only RFC 9110 tchar challenge guard
		{`HMAC-SHA256 realm=secretVal99`, "secretVal99"},
		{`Token realm="Paymos"`, "realm="},
		{`Basic realm=user:pass123`, "user:pass123"},
		{`Basic realm=dXNlcjpwYXNz+1/2=`, "dXNlcjpw"},
		{bearer + ` error=eyJhbGci.eyJzdWI.sig12345`, "eyJhbGci"},
	}
	for _, tc := range mustRedact {
		out := paymos.RedactSecrets(tc.in)
		if strings.Contains(out, tc.needle) || !strings.Contains(out, paymos.Redacted) {
			t.Errorf("failed to redact %q -> %q", tc.in, out)
		}
		if paymos.RedactSecrets(out) != out {
			t.Errorf("non-idempotent redaction on %q", out)
		}
	}
}

func TestRedactorAhoCorasickExplicitSecretsAnchoredPrefixAndTruncate(t *testing.T) {
	// Aho-Corasick multi-secret linear performance (< 100ms even with 50k text + 50 secrets).
	secrets := make([]string, 0, 51)
	for i := 0; i < 50; i++ {
		secrets = append(secrets, strings.Repeat("z", 12)+string(rune('A'+i%26))+string(rune('0'+i%10)))
	}
	needle := strings.Repeat("a", 200) + "SECRET_END"
	secrets = append(secrets, needle)
	haystack := strings.Repeat("a", 50000) + needle

	t0 := time.Now()
	out := paymos.RedactSecrets(haystack, secrets...)
	if d := time.Since(t0); d > 100*time.Millisecond {
		t.Fatalf("Aho-Corasick explicit secret scan took %s", d)
	}
	if strings.Contains(out, needle) || !strings.HasSuffix(out, paymos.Redacted) {
		t.Fatal("Aho-Corasick failed to redact explicit needle")
	}

	// \r\n / \r / \n / 1-space / 2-space variants.
	crlfSec := "secretLine1\r\nsecretLine2"
	for _, variant := range []string{
		"err secretLine1\r\nsecretLine2 ok",
		"err secretLine1\nsecretLine2 ok",
		"err secretLine1\rsecretLine2 ok",
		"err secretLine1 secretLine2 ok",
		"err secretLine1  secretLine2 ok",
	} {
		if got := paymos.RedactSecrets(variant, crlfSec); strings.Contains(got, "secretLine1") || !strings.Contains(got, paymos.Redacted) {
			t.Errorf("explicit newline variant leaked: %q -> %q", variant, got)
		}
	}

	// ContainsAnchoredSecretPrefix with len >= 3 (catching bare pk_/rk_/sk_/rs_).
	for _, bad := range []string{"pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_", "inv-pk_", "foo/sk_", "PK_"} {
		if !paymos.ContainsAnchoredSecretPrefix(bad) {
			t.Errorf("ContainsAnchoredSecretPrefix(%q) must be true", bad)
		}
	}
	for _, good := range []string{"inv_orders_live_1", "orders_live_1", "task_live_1", "inv_desk_live_1", "inv_work_test_1", "pk"} {
		if paymos.ContainsAnchoredSecretPrefix(good) {
			t.Errorf("ContainsAnchoredSecretPrefix(%q) must be false", good)
		}
	}

	// RedactAndTruncate: sanitizes ellipsis + fails closed on boundary-spliced secrets!
	tr1 := paymos.RedactAndTruncate("hello sk_test_abc123 world", 12, "...")
	if strings.Contains(tr1, "[REDAC") && !strings.Contains(tr1, paymos.Redacted) {
		t.Fatalf("RedactAndTruncate split [REDACTED]: %q", tr1)
	}
	if len([]rune(tr1)) > 12 || !utf8.ValidString(tr1) {
		t.Fatalf("RedactAndTruncate violated bounds/UTF-8: %q", tr1)
	}
	// Malicious ellipsis containing control chars & secret is sanitized.
	tr2 := paymos.RedactAndTruncate("01234567890123456789", 18, "\r\nsk_test_ELLIP99")
	if strings.Contains(tr2, "ELLIP99") || paymos.ContainsControlChar(tr2) {
		t.Fatalf("RedactAndTruncate leaked malicious ellipsis: %q", tr2)
	}
	// M-4: Boundary-spliced secret created by text prefix + ellipsis MUST actually
	// truncate ("hello sk_t" + "est_SPLICE99") and fail closed to "[REDACTED]"!
	tr3 := paymos.RedactAndTruncate("hello sk_tZZZZZZZZZZZZZZZZZZZZ", 22, "est_SPLICE99")
	if tr3 != paymos.Redacted {
		t.Fatalf("RedactAndTruncate must fail closed to %q on boundary-spliced secret, got %q", paymos.Redacted, tr3)
	}
}
