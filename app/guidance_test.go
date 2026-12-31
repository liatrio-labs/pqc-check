package main

import (
	"crypto/dsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
)

func TestGroupAdvice(t *testing.T) {
	pq := groupAdvice("X25519MLKEM768", true, "TLS 1.3")
	if !strings.Contains(pq, "post-quantum") || !strings.Contains(pq, "ML-KEM hybrid") {
		t.Fatalf("hybrid advice: %s", pq)
	}
	p256 := groupAdvice("CurveP256", false, "TLS 1.3")
	if !strings.Contains(p256, "deprecated now") || !strings.Contains(p256, "December 31, 2027") || !strings.Contains(p256, "interim fallback") {
		t.Fatalf("P-256 advice: %s", p256)
	}
	p384 := groupAdvice("CurveP384", false, "TLS 1.3")
	if !strings.Contains(p384, "interim fallback") || strings.Contains(p384, "deprecated now") {
		t.Fatalf("P-384 advice: %s", p384)
	}
	x := groupAdvice("X25519", false, "TLS 1.3")
	if !strings.Contains(x, "X25519") || !strings.Contains(x, "not the P-384 or P-521 interim fallback") {
		t.Fatalf("X25519 advice: %s", x)
	}
	if strings.Contains(x, "deprecated now") {
		t.Fatalf("X25519 advice claimed a NIST deprecation the timeline does not state: %s", x)
	}
}

func TestAssessChainP256Leaf(t *testing.T) {
	level, _, _, findings := assessChain([]CertInfo{
		{Role: "Leaf", Name: "github.com", KeyAlg: "ECDSA P-256", SigAlg: "ECDSA-SHA384", NotAfter: "2027-03-27"},
		{Role: "Intermediate CA", Name: "YE2", KeyAlg: "ECDSA P-384", SigAlg: "ECDSA-SHA384", NotAfter: "2028-09-02"},
		{Role: "Root CA", Name: "ISRG Root X2", KeyAlg: "ECDSA P-384", SigAlg: "ECDSA-SHA384 (self-signed)", NotAfter: "2040-09-17"},
	})
	if level != "warn" {
		t.Fatalf("level %s, want warn", level)
	}
	joined := joinFindings(findings)
	if !strings.Contains(joined, "1. Leaf: github.com") || !strings.Contains(joined, "P-256 on:") || !strings.Contains(joined, "before December 31, 2027") {
		t.Fatalf("missing named P-256 leaf note: %s", joined)
	}
	if strings.Contains(joined, "past December 31, 2027") {
		t.Fatalf("leaf expiring before the cutoff was warned as lasting past it: %s", joined)
	}
	if !strings.Contains(joined, "P-384 on:") || !strings.Contains(joined, "2. Intermediate 1: YE2") || !strings.Contains(joined, "3. Root: ISRG Root X2") {
		t.Fatalf("P-384 certificates were not named together: %s", joined)
	}
	if !strings.Contains(joined, "3. Root: ISRG Root X2 stays valid until 2040-09-17, past December 31, 2028.") {
		t.Fatalf("root past 2028 was not a separate named finding: %s", joined)
	}
	if strings.Count(joined, "NIST keeps this acceptable through December 31, 2028") != 1 {
		t.Fatalf("P-384 status was repeated: %s", joined)
	}
}

func TestAssessChainPastCutoffAndEd25519(t *testing.T) {
	level, _, _, findings := assessChain([]CertInfo{
		{Role: "Leaf", KeyAlg: "Ed25519", SigAlg: "Ed25519", NotAfter: "2028-06-01"},
		{Role: "Intermediate CA", KeyAlg: "ECDSA P-256", SigAlg: "ECDSA-SHA256", NotAfter: "2030-01-01"},
	})
	if level != "bad" {
		t.Fatalf("level %s, want bad", level)
	}
	joined := joinFindings(findings)
	if !strings.Contains(joined, "Ed25519") || !strings.Contains(joined, "stays valid until 2028-06-01, past December 31, 2027") {
		t.Fatalf("Ed25519 cutoff: %s", joined)
	}
	if !strings.Contains(joined, "2. Intermediate 1:") || !strings.Contains(joined, "P-256") {
		t.Fatalf("chain P-256 not flagged: %s", joined)
	}
	if findings[0].Level != "bad" {
		t.Fatalf("higher severity was not first: %s", joined)
	}
}

func TestAssessChainP384Only(t *testing.T) {
	level, title, _, findings := assessChain([]CertInfo{
		{Role: "Leaf", Name: "www.iana.org", KeyAlg: "ECDSA P-384", SigAlg: "ECDSA-SHA384", NotAfter: "2027-03-01"},
		{Role: "Root CA", Name: "GTS Root R4", KeyAlg: "ECDSA P-384", SigAlg: "ECDSA-SHA384 (self-signed)", NotAfter: "2040-09-17"},
	})
	if level != "info" {
		t.Fatalf("level %s, want info (%s)", level, title)
	}
	joined := joinFindings(findings)
	if strings.Contains(joined, "deprecated now") || strings.Contains(joined, "P-256") {
		t.Fatalf("P-384 chain treated as a small curve: %s", joined)
	}
	if !strings.Contains(joined, "P-384 on: 1. Leaf: www.iana.org; 2. Root: GTS Root R4.") {
		t.Fatalf("P-384 chain was not grouped and named: %s", joined)
	}
	if !strings.Contains(joined, "2. Root: GTS Root R4 stays valid until 2040-09-17, past December 31, 2028.") {
		t.Fatalf("root past 2028 not noted: %s", joined)
	}
	if strings.Contains(joined, "1. Leaf: www.iana.org stays valid until") {
		t.Fatalf("leaf expiring before 2028 got a past-cutoff note: %s", joined)
	}
}

func TestAssessChainRSAAndDSA(t *testing.T) {
	level, _, _, findings := assessChain([]CertInfo{
		{Role: "Leaf", KeyAlg: "RSA-2048", SigAlg: "SHA256-RSA", NotAfter: "2027-06-08"},
		{Role: "Root CA", KeyAlg: "RSA-4096", SigAlg: "SHA384-RSA (self-signed)", NotAfter: "2046-03-20"},
	})
	if level != "info" {
		t.Fatalf("RSA level %s, want info", level)
	}
	if !strings.Contains(joinFindings(findings), "December 31, 2028") {
		t.Fatalf("RSA 2028 note missing: %s", joinFindings(findings))
	}

	level, _, _, findings = assessChain([]CertInfo{
		{Role: "Leaf", KeyAlg: "DSA", SigAlg: "DSA-SHA256", NotAfter: "2027-01-01"},
	})
	if level != "bad" {
		t.Fatalf("DSA level %s, want bad", level)
	}
	if !strings.Contains(joinFindings(findings), "mitigated immediately") || !strings.Contains(joinFindings(findings), "1. Leaf:") {
		t.Fatalf("DSA warning: %s", joinFindings(findings))
	}

	level, _, _, findings = assessChain([]CertInfo{
		{Role: "Leaf", KeyAlg: "RSA-1024", SigAlg: "SHA256-RSA", NotAfter: "2027-01-01"},
	})
	if level != "bad" || !strings.Contains(joinFindings(findings), "disallowed") {
		t.Fatalf("short RSA: %s %s", level, joinFindings(findings))
	}
}

func TestDSAKeyIsNamed(t *testing.T) {
	params := new(dsa.Parameters)
	if err := dsa.GenerateParameters(params, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	priv := new(dsa.PrivateKey)
	priv.Parameters = *params
	if err := dsa.GenerateKey(priv, rand.Reader); err != nil {
		t.Fatal(err)
	}
	// This Go release parses DSA public keys but cannot sign a certificate
	// with them, so name the key from the parsed public key directly.
	cert := &x509.Certificate{PublicKey: &priv.PublicKey}
	name, p256, pq := keyAlg(cert)
	if name != "DSA" || p256 || pq {
		t.Fatalf("keyAlg = %q p256=%v pq=%v", name, p256, pq)
	}
}

func TestCNSADoesNotNeedToPass(t *testing.T) {
	r := &Result{Group: "X25519MLKEM768", Cipher: "TLS_AES_128_GCM_SHA256", Chain: []CertInfo{
		{Role: "Leaf", KeyAlg: "ECDSA P-256", SigAlg: "ECDSA-SHA256"},
	}}
	got := cnsaDetail(r)
	if !strings.Contains(got, "does not change the verdict") || !strings.Contains(got, "ML-KEM-1024") {
		t.Fatalf("cnsa: %s", got)
	}
	if strings.Contains(got, "matches CNSA 2.0") {
		t.Fatalf("ordinary connection marked CNSA ready: %s", got)
	}
}

func TestDisplayNameFallback(t *testing.T) {
	if got := displayName(pkix.Name{CommonName: "example.com", Organization: []string{"Example"}}); got != "example.com" {
		t.Fatalf("common name: %q", got)
	}
	if got := displayName(pkix.Name{Organization: []string{"Example Org"}}); got != "Example Org" {
		t.Fatalf("organization: %q", got)
	}
}

func joinFindings(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Level)
		b.WriteByte(' ')
		b.WriteString(f.Text)
		b.WriteByte('\n')
	}
	return b.String()
}
