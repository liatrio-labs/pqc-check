package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseTargetAccepts(t *testing.T) {
	cases := map[string]struct {
		host string
		port int
	}{
		"google.com":                     {"google.com", 443},
		"  Example.COM  ":                {"example.com", 443},
		"https://www.wikipedia.org/wiki": {"www.wikipedia.org", 443},
		"http://example.com":             {"example.com", 443},
		"example.com.":                   {"example.com", 443},
		"example.com:8443":               {"example.com", 8443},
		"https://example.com:443/":       {"example.com", 443},
		"xn--bcher-kva.example":          {"", 0}, // .example is reserved, see reject table
		"xn--bcher-kva.ch":               {"xn--bcher-kva.ch", 443},
		"a.xn--p1ai":                     {"a.xn--p1ai", 443},
		"example.com?x=1#y":              {"example.com", 443},
	}
	for in, want := range cases {
		if want.host == "" {
			continue
		}
		h, p, err := parseTarget(in)
		if err != nil || h != want.host || p != want.port {
			t.Errorf("parseTarget(%q) = %q,%d,%v; want %q,%d", in, h, p, err, want.host, want.port)
		}
	}
}

func TestParseTargetRejects(t *testing.T) {
	bad := []string{
		"", "   ", strings.Repeat("a", 301),
		// IP literals in every spelling
		"127.0.0.1", "169.254.169.254", "http://169.254.169.254/latest/meta-data/",
		"2130706433", "http://2130706433", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "127.1", "127.0.1",
		"0", "0.0.0.0", "10.0.0.1:443", "1.1.1.1", "[::1]", "http://[::ffff:127.0.0.1]/", "[64:ff9b::a9fe:a9fe]",
		"[2002:a9fe:a9fe::]", "[::ffff:169.254.169.254]:443", "[fd00:ec2::254]",
		// metadata and internal names
		"metadata.google.internal", "metadata", "localhost", "foo.localhost", "printer.local",
		"svc.cluster.local", "db.corp", "x.home.arpa", "1.0.0.127.in-addr.arpa", "a.test", "a.invalid", "x.onion",
		"localhost.", "single",
		// userinfo, schemes, tricks
		"user@evil.com", "https://user:pass@example.com", "https://example.com@169.254.169.254",
		"example.com\\@evil.com", "ftp://example.com", "file:///etc/passwd", "gopher://x.com", "javascript:alert(1)",
		"//example.com", "https:///example.com", "https://:443",
		// unicode and IDN look-alikes must be given as punycode
		"bücher.ch", "ｅxample.com", "exa\u200bmple.com", "example.com\u202e", "例え.jp",
		// control characters and spaces
		"exa mple.com", "example.com\r\nHost: evil", "example.com\x00",
		// ports
		"example.com:22", "example.com:80", "example.com:6379", "example.com:0", "example.com:65536",
		"example.com:443443", "example.com:+443", "example.com:-1", "example.com:", "example.com:0443x",
		// shape
		"example..com", ".example.com", "example.com..", "-bad.com", "bad-.com", "a_b.com",
		strings.Repeat("a", 64) + ".com", strings.Repeat("abcdefghi.", 26) + "com",
		"example.123", "example.c0m1",
	}
	for _, in := range bad {
		if h, p, err := parseTarget(in); err == nil {
			t.Errorf("parseTarget(%q) accepted as %q:%d", in, h, p)
		}
	}
}

func TestPublicIP(t *testing.T) {
	good := []string{"8.8.8.8", "1.1.1.1", "142.250.80.46", "2606:4700::6810:84e5", "2a00:1450:4001:82a::200e"}
	bad := []string{
		"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.100.100.200", "127.0.0.1", "127.255.255.254",
		"169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.170", "192.0.2.1", "192.88.99.1",
		"192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1",
		"240.0.0.1", "255.255.255.255",
		"::", "::1", "::127.0.0.1", "::a9fe:a9fe", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
		"::ffff:0:a9fe:a9fe", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1",
		"2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:db8::1", "2002:a9fe:a9fe::1", "2002:7f00:1::",
		"3fff::1", "5f00::1", "fc00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1", "fe80::1%eth0",
	}
	for _, s := range good {
		if !publicIP(netip.MustParseAddr(s)) {
			t.Errorf("publicIP(%s) = false, want true", s)
		}
	}
	for _, s := range bad {
		if a := netip.MustParseAddr(s); devAllowBenchmarkNet && benchmarkNet.Contains(a) {
			continue // dev builds only
		}
		if publicIP(netip.MustParseAddr(s)) {
			t.Errorf("publicIP(%s) = true, want false", s)
		}
	}
}

func TestResolvePublicRefusesMixedAnswers(t *testing.T) {
	old := lookupNetIP
	defer func() { lookupNetIP = old }()
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("169.254.169.254")}, nil
	}
	if _, err := resolvePublic(context.Background(), "rebind.example.org"); !errors.Is(err, errPrivateDNS) {
		t.Fatalf("mixed answers: err=%v, want errPrivateDNS", err)
	}
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::ffff:8.8.4.4"), netip.MustParseAddr("2606:4700::1")}, nil
	}
	ip, err := resolvePublic(context.Background(), "ok.example.org")
	if err != nil || ip.String() != "8.8.4.4" {
		t.Fatalf("got %v %v, want unmapped 8.8.4.4", ip, err)
	}
}

func TestDialControlBlocks(t *testing.T) {
	for _, a := range []string{"127.0.0.1:443", "169.254.169.254:443", "[::1]:443", "[::ffff:10.0.0.1]:443", "8.8.8.8:22", "garbage"} {
		if dialControl("tcp", a, nil) == nil {
			t.Errorf("dialControl allowed %s", a)
		}
	}
	if err := dialControl("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("dialControl blocked public 8.8.8.8:443: %v", err)
	}
}

func TestClean(t *testing.T) {
	in := "<script>alert(1)</script>\u202eevil\u200b\x00\x1b[31m" + strings.Repeat("x", 500)
	got := clean(in)
	if strings.ContainsAny(got, "\u202e\u200b\x00\x1b") {
		t.Errorf("clean kept control or bidi characters: %q", got)
	}
	if n := len([]rune(got)); n > maxFieldRunes+3 {
		t.Errorf("clean did not cap length: %d", n)
	}
	if c := clean("\xff\xfeok"); !utf8.ValidString(c) || !strings.HasSuffix(c, "ok") {
		t.Errorf("clean did not repair invalid UTF-8: %q", clean("\xff\xfeok"))
	}
}

func TestTrustMessageIsFixed(t *testing.T) {
	evil := "<img src=x onerror=alert(1)>"
	msgs := []string{
		trustMessage(x509.HostnameError{Certificate: &x509.Certificate{}, Host: evil}),
		trustMessage(x509.UnknownAuthorityError{}),
		trustMessage(x509.CertificateInvalidError{Reason: x509.Expired, Detail: evil}),
		trustMessage(errors.New(evil)),
	}
	for _, m := range msgs {
		if strings.Contains(m, "<") || strings.Contains(m, "onerror") {
			t.Errorf("trust message leaks attacker text: %q", m)
		}
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "169.254.1.1:5555"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9, 35.191.0.1")
	if got := clientIP(r); got != "203.0.113.9" {
		t.Errorf("clientIP = %s, want the LB-appended client 203.0.113.9 (not the spoofed 6.6.6.6)", got)
	}
	r.Header.Set("X-Forwarded-For", "garbage, also-garbage")
	if got := clientIP(r); got != "169.254.1.1" {
		t.Errorf("clientIP with junk XFF = %s, want RemoteAddr", got)
	}
}

func TestClientKeyIgnoresUnsignedEmailHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Goog-Authenticated-User-Email", "accounts.google.com:attacker@example.com")
	r.Header.Set("X-Goog-IAP-JWT-Assertion", "e30.e30.AAAA")
	if k := clientKey(r); strings.HasPrefix(k, "u:") {
		t.Errorf("clientKey trusted an unverified identity: %s", k)
	}
}

func TestHTTPSurface(t *testing.T) {
	h := newHandler()
	do := func(method, target string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	w := do("GET", "/", nil)
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "require-trusted-types-for 'script'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Errorf("CSP allows unsafe sources: %s", csp)
	}
	for _, k := range []string{"Strict-Transport-Security", "Permissions-Policy", "Referrer-Policy", "X-Content-Type-Options", "Cross-Origin-Opener-Policy"} {
		if w.Header().Get(k) == "" {
			t.Errorf("missing header %s", k)
		}
	}
	if strings.Contains(w.Body.String(), "<style") || strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), "style=") {
		t.Errorf("index.html still has inline script or style")
	}

	if w := do("POST", "/api/check?url=google.com", nil); w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Errorf("POST: %d allow=%q", w.Code, w.Header().Get("Allow"))
	}
	if w := do("GET", "/api/check?url=google.com", map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != 403 {
		t.Errorf("cross-site: %d", w.Code)
	}
	if w := do("GET", "/api/check?url=google.com", map[string]string{"Sec-Fetch-Site": "same-site"}); w.Code != 403 {
		t.Errorf("same-site: %d", w.Code)
	}
	if w := do("GET", "/api/check?url=google.com", map[string]string{"Origin": "https://evil.example"}); w.Code != 403 {
		t.Errorf("foreign Origin: %d", w.Code)
	}
	// Grok Build rewrites Host to the platform address, so a same-origin
	// fetch's Origin does not match r.Host. That must not be a 403.
	// 169.254.169.254 is rejected by the SSRF guard (400) before any dial.
	for _, site := range []string{"same-origin", "none"} {
		if w := do("GET", "/api/check?url=169.254.169.254", map[string]string{
			"Sec-Fetch-Site": site,
			"Origin":         "https://pqc-check.example",
		}); w.Code != 400 {
			t.Errorf("Sec-Fetch-Site %s with Host mismatch: %d, want 400", site, w.Code)
		}
	}
	if w := do("GET", "/api/check?url="+strings.Repeat("a", 2000), nil); w.Code != 414 {
		t.Errorf("long query: %d", w.Code)
	}
	if w := do("GET", "/api/check?url=a.com&url=b.com", nil); w.Code != 400 {
		t.Errorf("duplicate param: %d", w.Code)
	}
	w = do("GET", "/api/check?url=169.254.169.254", nil)
	if w.Code != 400 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("metadata IP: %d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/static/", "/static", "/static/fonts/", "/static/../main.go", "/main.go", "/index.html", "/.env"} {
		if w := do("GET", p, nil); w.Code == 200 {
			t.Errorf("%s served with 200", p)
		}
	}
	for _, p := range []string{"/static/app.js", "/static/app.css", "/static/liatrio-logo.svg", "/favicon.svg"} {
		if w := do("GET", p, nil); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if ct := do("GET", "/static/app.js", nil).Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("app.js content type %q", ct)
	}
	if w := do("DELETE", "/", nil); w.Code != 405 {
		t.Errorf("DELETE /: %d", w.Code)
	}
}

func TestStaticJSHasNoHTMLSinks(t *testing.T) {
	b, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, sink := range []string{".innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if strings.Contains(src, sink) {
			t.Errorf("app.js uses HTML or code sink %s", sink)
		}
	}
}

func TestRecovererHidesPanics(t *testing.T) {
	h := recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret internal detail") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "goroutine") {
		t.Errorf("panic leaked: %d %s", w.Code, w.Body.String())
	}
}
