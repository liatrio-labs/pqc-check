package main

// The TLS check itself. All certificate content is attacker controlled, so
// every string that leaves this file goes through clean(), and trust errors
// are mapped to fixed messages instead of echoing x509 error text.

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	dialTimeout      = 5 * time.Second
	handshakeTimeout = 7 * time.Second
	maxReadBytes     = 256 << 10 // per connection; a TLS handshake is normally under 16 KiB
	maxChainCerts    = 10
	maxFieldRunes    = 160
)

var errHandshake = errors.New("Could not complete a TLS handshake with that host on that port")

type CertInfo struct {
	Role      string `json:"role"`
	Label     string `json:"label"`
	Name      string `json:"name"`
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
	ChainCapped   bool       `json:"chainCapped,omitempty"`
	CAP256        bool       `json:"caP256"`
	LeafP256      bool       `json:"leafP256"`
	CertPQ        bool       `json:"certPQ"`
	GroupAdvice   string     `json:"groupAdvice"`
	GovLevel      string     `json:"govLevel"`
	GovTitle      string     `json:"govTitle"`
	GovDetail     string     `json:"govDetail"`
	Findings      []Finding  `json:"findings,omitempty"`
	CNSADetail    string     `json:"cnsaDetail"`
	CheckedAt     string     `json:"checkedAt"`
	ElapsedMillis int64      `json:"elapsedMs"`
}

// clean makes attacker-controlled text safe to display and log: valid UTF-8,
// no control or bidi-override characters, bounded length.
func clean(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxFieldRunes {
			b.WriteString("...")
			break
		}
		switch {
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r): // includes bidi overrides and zero-width chars
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// limitConn caps how many bytes a remote server can make us read.
type limitConn struct {
	net.Conn
	left int
}

func (c *limitConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errors.New("response too large")
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

// handshake dials the vetted IP (never the hostname) and completes one TLS
// handshake. SNI carries the validated hostname only.
func handshake(ctx context.Context, ip netip.Addr, port int, host string, curves []tls.CurveID, minV uint16) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	d := net.Dialer{Timeout: dialTimeout, Control: dialControl}
	raw, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(&limitConn{Conn: raw, left: maxReadBytes}, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // verified below with x509 so problems are reported, not fatal
		MinVersion:         minV,
		CurvePreferences:   curves,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

func check(ctx context.Context, host string, port int, ip netip.Addr) (*Result, error) {
	start := time.Now()

	// 1) Browser-like handshake: Go offers X25519MLKEM768 first, then classical groups.
	st, err := handshake(ctx, ip, port, host, nil, tls.VersionTLS10)
	if err != nil {
		// One message for refused, timeout, reset, alert or oversize, so the
		// API cannot be used to tell closed ports from filtered ones.
		return nil, errHandshake
	}

	r := &Result{Host: host, Port: port, IP: ip.String(), CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	r.TLSVersion = tls.VersionName(st.Version)
	r.Cipher = tls.CipherSuiteName(st.CipherSuite)
	r.Group = groupName(st.CurveID)
	r.GroupIsPQ = groupIsPQ(st.CurveID)

	// 2) Dedicated PQ test: offer only X25519MLKEM768 over TLS 1.3.
	switch {
	case r.GroupIsPQ:
		r.PQSupported = true
		r.PQDetail = "Negotiated " + r.Group + " by default."
	case st.Version != tls.VersionTLS13:
		r.PQDetail = "Server negotiated " + r.TLSVersion + ". Hybrid ML-KEM requires TLS 1.3."
		if pst, err := handshake(ctx, ip, port, host, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13); err == nil && groupIsPQ(pst.CurveID) {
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

	// 3) Certificate chain, verified against the image's root store.
	certs := st.PeerCertificates
	if len(certs) == 0 {
		return nil, errHandshake
	}
	if len(certs) > maxChainCerts {
		certs = certs[:maxChainCerts]
		r.ChainCapped = true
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
		r.TrustError = trustMessage(verr)
	}
	if len(chain) > maxChainCerts {
		chain = chain[:maxChainCerts]
		r.ChainCapped = true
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
			sa += " (self-signed)" // a root's self-signature is not used for trust
		}
		r.Chain = append(r.Chain, CertInfo{
			Role: role, Name: displayName(c.Subject), Subject: clean(name(c.Subject)), Issuer: clean(name(c.Issuer)), KeyAlg: k, SigAlg: sa,
			NotBefore: c.NotBefore.UTC().Format("2006-01-02"), NotAfter: c.NotAfter.UTC().Format("2006-01-02"),
			DaysLeft: int(c.NotAfter.Sub(now).Hours() / 24), P256: p256, PQ: kpq || spq, Sent: sent[string(c.Raw)],
		})
		if i == 0 {
			r.LeafP256 = p256
			r.CertPQ = kpq && spq
		} else if p256 {
			r.CAP256 = true
		}
	}
	// Also flag any CA the server itself sent, in case a client builds a different path.
	for _, c := range certs[1:] {
		if _, p256, _ := keyAlg(c); p256 && c.IsCA {
			r.CAP256 = true
		}
	}
	assessGuidance(r)
	r.ElapsedMillis = time.Since(start).Milliseconds()
	return r, nil
}

// trustMessage maps x509 verification errors to fixed text. The raw error
// strings embed names from the attacker's certificate.
func trustMessage(err error) string {
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ua):
		return "Issued by an unknown or untrusted authority"
	case errors.As(err, &he):
		return "Certificate does not match the hostname"
	case errors.As(err, &ci):
		switch ci.Reason {
		case x509.Expired:
			return "Certificate is expired or not yet valid"
		case x509.NameConstraintsWithoutSANs, x509.CANotAuthorizedForThisName, x509.CANotAuthorizedForExtKeyUsage:
			return "Certificate chain violates CA constraints"
		}
		return "Certificate chain is invalid"
	}
	return "Certificate chain did not validate"
}

// ---------- algorithm naming ----------

// pqOIDName names NIST post-quantum signature OIDs that Go's x509 does not parse.
func pqOIDName(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if !strings.HasPrefix(s, "2.16.840.1.101.3.4.3.") {
		return ""
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(s, "2.16.840.1.101.3.4.3."))
	switch {
	case n == 17:
		return "ML-DSA-44"
	case n == 18:
		return "ML-DSA-65"
	case n == 19:
		return "ML-DSA-87"
	case n >= 20 && n <= 31:
		return "SLH-DSA"
	}
	return ""
}

func keyAlg(c *x509.Certificate) (string, bool, bool) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen()), false, false
	case *ecdsa.PublicKey:
		n := k.Curve.Params().Name
		return "ECDSA " + n, n == "P-256", false
	case ed25519.PublicKey:
		return "Ed25519", false, false
	case *dsa.PublicKey:
		return "DSA", false, false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
		if n := pqOIDName(spki.Algorithm.Algorithm); n != "" {
			return n, false, true
		}
		return clean("Unknown (" + spki.Algorithm.Algorithm.String() + ")"), false, false
	}
	return "Unknown", false, false
}

func sigAlg(c *x509.Certificate) (string, bool) {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String(), false
	}
	var raw struct {
		TBS       asn1.RawValue
		SigAlg    pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &raw); err == nil {
		if n := pqOIDName(raw.SigAlg.Algorithm); n != "" {
			return n, true
		}
		return clean("Unknown (" + raw.SigAlg.Algorithm.String() + ")"), false
	}
	return "Unknown", false
}

// displayName is the short certificate name used in findings and the chain
// list: common name, then organization, then the full subject.
func displayName(n pkix.Name) string {
	switch {
	case n.CommonName != "":
		return clean(n.CommonName)
	case len(n.Organization) > 0 && n.Organization[0] != "":
		return clean(n.Organization[0])
	}
	return clean(n.String())
}

func name(n pkix.Name) string {
	switch {
	case n.CommonName != "" && len(n.Organization) > 0 && !strings.Contains(n.CommonName, n.Organization[0]):
		return n.CommonName + " (" + n.Organization[0] + ")"
	case n.CommonName != "":
		return n.CommonName
	case len(n.Organization) > 0:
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
	if s := id.String(); !strings.HasPrefix(s, "CurveID(") {
		return s
	}
	return fmt.Sprintf("0x%04x", uint16(id))
}
