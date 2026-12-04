package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

//go:embed favicon.svg
var faviconSVG []byte

//go:embed static
var staticFS embed.FS

var allowedPorts = map[int]bool{443: true, 444: true, 4443: true, 8443: true, 9443: true, 10443: true}

type CertInfo struct {
	Role      string `json:"role"`
	Subject   string `json:"subject"`
	Issuer    string `json:"issuer"`
	KeyAlg    string `json:"keyAlg"`
	SigAlg    string `json:"sigAlg"`
	NotBefore string `json:"notBefore"`
	NotAfter  string `json:"notAfter"`
	DaysLeft  int    `json:"daysLeft"`
	P256      bool   `json:"p256"`
	PQ        bool   `json:"pq"`
	Sent      bool   `json:"sent"`
}

type Result struct {
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	IP            string     `json:"ip"`
	TLSVersion    string     `json:"tlsVersion"`
	Cipher        string     `json:"cipher"`
	Group         string     `json:"group"`
	GroupIsPQ     bool       `json:"groupIsPQ"`
	PQSupported   bool       `json:"pqSupported"`
	PQDetail      string     `json:"pqDetail"`
	Trusted       bool       `json:"trusted"`
	TrustError    string     `json:"trustError,omitempty"`
	Chain         []CertInfo `json:"chain"`
	CAP256        bool       `json:"caP256"`
	LeafP256      bool       `json:"leafP256"`
	CertPQ        bool       `json:"certPQ"`
	CheckedAt     string     `json:"checkedAt"`
	ElapsedMillis int64      `json:"elapsedMs"`
}

type apiErr struct {
	Error string `json:"error"`
}

// ---------- input validation ----------

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func parseTarget(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("Enter a website, like example.com")
	}
	if len(s) > 300 {
		return "", 0, errors.New("That input is too long")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", 0, errors.New("That does not look like a valid URL or hostname")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", 0, errors.New("Only https URLs or bare hostnames are supported")
	}
	if u.User != nil {
		return "", 0, errors.New("URLs with credentials are not supported")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := 443
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || !allowedPorts[n] {
			return "", 0, errors.New("Port not allowed. Use 443 or one of 444, 4443, 8443, 9443, 10443")
		}
		port = n
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", 0, errors.New("Enter a hostname rather than an IP address")
	}
	if len(host) > 253 || !strings.Contains(host, ".") {
		return "", 0, errors.New("Enter a full public hostname, like example.com")
	}
	for _, l := range strings.Split(host, ".") {
		if !labelRE.MatchString(l) {
			return "", 0, errors.New("That hostname has invalid characters")
		}
	}
	for _, bad := range []string{".local", ".internal", ".localhost", ".lan", ".home", ".corp", ".intranet", ".svc", ".cluster.local"} {
		if strings.HasSuffix(host, bad) || host == strings.TrimPrefix(bad, ".") {
			return "", 0, errors.New("Internal hostnames are not allowed")
		}
	}
	return host, port, nil
}

// devAllow198 is only for local testing on a box whose DNS maps to 198.18/15 egress proxies.
var devAllow198 = os.Getenv("PQC_DEV_ALLOW_198_18") == "1"

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if devAllow198 && p.String() == "198.18.0.0/15" {
			continue
		}
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func resolvePublic(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, errors.New("Could not resolve that hostname")
	}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if !publicIP(a) {
			// any internal answer means refuse the whole name (rebinding / split-horizon guard)
			return netip.Addr{}, errors.New("That hostname points to a private or internal address, which is not allowed")
		}
		if a.Unmap().Is4() {
			v4 = append(v4, a.Unmap())
		} else {
			v6 = append(v6, a)
		}
	}
	if len(v4) > 0 {
		return v4[0], nil
	}
	return v6[0], nil
}

// ---------- algorithm naming ----------

var (
	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

func pqOIDName(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidMLDSA44):
		return "ML-DSA-44"
	case oid.Equal(oidMLDSA65):
		return "ML-DSA-65"
	case oid.Equal(oidMLDSA87):
		return "ML-DSA-87"
	}
	s := oid.String()
	if strings.HasPrefix(s, "2.16.840.1.101.3.4.3.") {
		n, _ := strconv.Atoi(strings.TrimPrefix(s, "2.16.840.1.101.3.4.3."))
		if n >= 20 && n <= 31 {
			return "SLH-DSA (" + s + ")"
		}
	}
	return ""
}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type rawCert struct {
	TBS       asn1.RawValue
	SigAlg    pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

func keyAlg(c *x509.Certificate) (name string, p256, pq bool) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen()), false, false
	case *ecdsa.PublicKey:
		n := k.Curve.Params().Name
		return "ECDSA " + n, n == "P-256", false
	case ed25519.PublicKey:
		return "Ed25519", false, false
	}
	var s spki
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &s); err == nil {
		if n := pqOIDName(s.Algorithm.Algorithm); n != "" {
			return n, false, true
		}
		return "Unknown (" + s.Algorithm.Algorithm.String() + ")", false, false
	}
	return "Unknown", false, false
}

func sigAlg(c *x509.Certificate) (string, bool) {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String(), false
	}
	var rc rawCert
	if _, err := asn1.Unmarshal(c.Raw, &rc); err == nil {
		if n := pqOIDName(rc.SigAlg.Algorithm); n != "" {
			return n, true
		}
		return "Unknown (" + rc.SigAlg.Algorithm.String() + ")", false
	}
	return "Unknown", false
}

func name(n pkix.Name) string {
	if n.CommonName != "" {
		if len(n.Organization) > 0 && !strings.Contains(n.CommonName, n.Organization[0]) {
			return n.CommonName + " (" + n.Organization[0] + ")"
		}
		return n.CommonName
	}
	if len(n.Organization) > 0 {
		return n.Organization[0]
	}
	return n.String()
}

func groupIsPQ(id tls.CurveID) bool {
	s := strings.ToUpper(id.String())
	return strings.Contains(s, "MLKEM") || strings.Contains(s, "KYBER")
}

func groupName(id tls.CurveID) string {
	if id == 0 {
		return "n/a"
	}
	s := id.String()
	if strings.HasPrefix(s, "CurveID(") {
		return fmt.Sprintf("0x%04x", uint16(id))
	}
	return s
}

// ---------- the check ----------

func handshake(ctx context.Context, ip netip.Addr, port int, host string, curves []tls.CurveID, minV uint16) (*tls.ConnectionState, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // verified manually below so problems can be reported, not hidden
		MinVersion:         minV,
		CurvePreferences:   curves,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	td := tls.Dialer{NetDialer: &d, Config: cfg}
	hctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	c, err := td.DialContext(hctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	return &st, nil
}

func friendlyNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "The site did not respond in time"
	case strings.Contains(s, "refused"):
		return "The connection was refused on that port"
	case strings.Contains(s, "unreachable"):
		return "The site is unreachable from the checker"
	case strings.Contains(s, "handshake failure") || strings.Contains(s, "protocol version"):
		return "TLS handshake failed: the server rejected every option offered"
	}
	return "Could not complete a TLS handshake with that site"
}

func check(ctx context.Context, host string, port int) (*Result, error) {
	start := time.Now()
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	ip, err := resolvePublic(rctx, host)
	cancel()
	if err != nil {
		return nil, err
	}

	// 1) Browser-like handshake: Go offers X25519MLKEM768 first, then classical groups.
	st, err := handshake(ctx, ip, port, host, nil, tls.VersionTLS10)
	if err != nil {
		return nil, errors.New(friendlyNetErr(err))
	}

	r := &Result{Host: host, Port: port, IP: ip.String(), CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	r.TLSVersion = tls.VersionName(st.Version)
	r.Cipher = tls.CipherSuiteName(st.CipherSuite)
	r.Group = groupName(st.CurveID)
	r.GroupIsPQ = groupIsPQ(st.CurveID)

	// 2) Dedicated PQ test: offer ONLY X25519MLKEM768 over TLS 1.3.
	switch {
	case r.GroupIsPQ:
		r.PQSupported = true
		r.PQDetail = "Negotiated " + r.Group + " by default."
	case st.Version != tls.VersionTLS13:
		r.PQDetail = "Server negotiated " + r.TLSVersion + ". Hybrid ML-KEM requires TLS 1.3."
		if _, err := handshake(ctx, ip, port, host, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13); err == nil {
			r.PQSupported = true
			r.PQDetail = "Accepted X25519MLKEM768 when offered alone, but prefers " + r.TLSVersion + " otherwise."
		}
	default:
		if pst, err := handshake(ctx, ip, port, host, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13); err == nil && groupIsPQ(pst.CurveID) {
			r.PQSupported = true
			r.PQDetail = "Accepted X25519MLKEM768 when offered alone, but chose " + r.Group + " when classical groups were also offered."
		} else {
			r.PQDetail = "Rejected a handshake offering only X25519MLKEM768."
		}
	}

	// 3) Certificate chain, verified against the container's root store.
	certs := st.PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("The server sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	chain := certs
	chains, verr := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if verr == nil && len(chains) > 0 {
		r.Trusted = true
		chain = chains[0]
	} else if verr != nil {
		r.TrustError = verr.Error()
	}
	sent := map[string]bool{}
	for _, c := range certs {
		sent[string(c.Raw)] = true
	}
	now := time.Now()
	for i, c := range chain {
		k, p256, kpq := keyAlg(c)
		sa, spq := sigAlg(c)
		role := "Intermediate CA"
		if i == 0 {
			role = "Leaf"
		} else if i == len(chain)-1 && r.Trusted {
			role = "Root CA"
		}
		ci := CertInfo{
			Role: role, Subject: name(c.Subject), Issuer: name(c.Issuer), KeyAlg: k, SigAlg: sa,
			NotBefore: c.NotBefore.UTC().Format("2006-01-02"), NotAfter: c.NotAfter.UTC().Format("2006-01-02"),
			DaysLeft: int(c.NotAfter.Sub(now).Hours() / 24), P256: p256, PQ: kpq || spq, Sent: sent[string(c.Raw)],
		}
		if role == "Root CA" {
			// a root's self-signature is not used for trust; only its key matters
			ci.SigAlg = sa + " (self-signed)"
		}
		r.Chain = append(r.Chain, ci)
		if i == 0 {
			r.LeafP256 = p256
			r.CertPQ = kpq && spq
		} else if p256 {
			r.CAP256 = true
		}
	}
	// Also flag any CA certificate the server itself sent, in case a client builds a different path.
	for _, c := range certs[1:] {
		if _, p256, _ := keyAlg(c); p256 && c.IsCA {
			r.CAP256 = true
		}
	}
	r.ElapsedMillis = time.Since(start).Milliseconds()
	return r, nil
}

// ---------- rate limiting ----------

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	m     map[string]*bucket
	rate  float64 // tokens per second
	burst float64
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) > 10000 {
			l.m = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

var (
	perClient = &limiter{m: map[string]*bucket{}, rate: 12.0 / 60, burst: 6}
	global    = &limiter{m: map[string]*bucket{}, rate: 2, burst: 20}
	inflight  = make(chan struct{}, 4)
)

func clientKey(r *http.Request) string {
	if e := r.Header.Get("X-Goog-Authenticated-User-Email"); e != "" {
		return e
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, apiErr{"Method not allowed"})
		return
	}
	host, port, err := parseTarget(r.URL.Query().Get("url"))
	if err != nil {
		writeJSON(w, 400, apiErr{err.Error()})
		return
	}
	if !perClient.allow(clientKey(r)) || !global.allow("all") {
		w.Header().Set("Retry-After", "10")
		writeJSON(w, 429, apiErr{"Too many checks. Wait a few seconds and try again"})
		return
	}
	select {
	case inflight <- struct{}{}:
		defer func() { <-inflight }()
	case <-time.After(5 * time.Second):
		writeJSON(w, 503, apiErr{"The checker is busy. Try again in a moment"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := check(ctx, host, port)
	if err != nil {
		log.Printf("check %s:%d err=%v", host, port, err)
		writeJSON(w, 422, apiErr{err.Error()})
		return
	}
	log.Printf("check %s:%d group=%s pq=%v caP256=%v", host, port, res.Group, res.PQSupported, res.CAP256)
	writeJSON(w, 200, res)
}

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		h.ServeHTTP(w, r)
	})
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cli" {
		for _, a := range os.Args[2:] {
			h, p, err := parseTarget(a)
			if err != nil {
				fmt.Printf("%s -> INPUT ERROR: %v\n", a, err)
				continue
			}
			res, err := check(context.Background(), h, p)
			if err != nil {
				fmt.Printf("%s -> ERROR: %v\n", a, err)
				continue
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Printf("%s -> %s\n", a, b)
		}
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/check", apiCheck)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(faviconSVG)
	})
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(indexHTML)
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{
		Addr: ":" + port, Handler: secHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Printf("listening on :%s", port)
	log.Fatal(srv.ListenAndServe())
}
