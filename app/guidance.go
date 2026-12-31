package main

// Government guidance assessment. Dates and statuses come from the NIST
// transition timeline updated December 30, 2026, the same-day joint statement
// from ODNI, ONCD, NSA, CISA and NIST, and the NSA advisory on immediate
// post-quantum actions. Chrome's March 15, 2027 P-256 CA rule stays a
// separate verdict.

import (
	"strconv"
	"strings"
)

// Finding is one government-guidance note. Text is built only from algorithm
// names and dates this program produced, never from raw certificate strings.
type Finding struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

const (
	cutoffSmallCurve = "2027-12-31"
	cutoffClassical  = "2028-12-31"
)

func assessGuidance(r *Result) {
	r.GroupAdvice = groupAdvice(r.Group, r.GroupIsPQ, r.TLSVersion)
	level, title, detail, findings := assessChain(r.Chain)
	r.GovLevel = level
	r.GovTitle = title
	r.GovDetail = detail
	r.Findings = findings
	r.CNSADetail = cnsaDetail(r)
}

func groupAdvice(group string, pq bool, tlsVersion string) string {
	if pq {
		return "Negotiated " + group + ". The ML-KEM half is post-quantum. NIST allows the classical half of an approved ML-KEM hybrid, including after that classical algorithm would otherwise be disallowed on its own."
	}
	switch group {
	case "CurveP256", "P-256", "secp256r1":
		return "Negotiated " + group + ". P-256 key exchange is deprecated now and disallowed after December 31, 2027, except as the classical half of an approved ML-KEM hybrid. P-384 and P-521 stay acceptable through December 31, 2028 as an interim fallback only. Enable X25519MLKEM768 on TLS 1.3."
	case "CurveP224", "P-224", "secp224r1":
		return "Negotiated " + group + ". P-224 key exchange is deprecated now and disallowed after December 31, 2027, except as the classical half of an approved ML-KEM hybrid. P-384 and P-521 stay acceptable through December 31, 2028 as an interim fallback only. Enable X25519MLKEM768 on TLS 1.3."
	case "CurveP384", "P-384", "secp384r1", "CurveP521", "P-521", "secp521r1":
		return "Negotiated " + group + ". This is classical key exchange. NIST still accepts P-384 and P-521 through December 31, 2028, as an interim fallback only. It does not protect recorded traffic from later decryption. Enable X25519MLKEM768 on TLS 1.3."
	case "X25519":
		return "Negotiated X25519. This is classical key exchange. It is not the P-384 or P-521 interim fallback, and NIST's December 30, 2026 timeline does not list X25519. Recorded traffic can be decrypted later. Enable X25519MLKEM768 on TLS 1.3."
	default:
		where := group
		if tlsVersion != "" {
			where += " over " + tlsVersion
		}
		return "Negotiated " + where + ". This key exchange is not post-quantum. Recorded traffic can be decrypted later. Enable X25519MLKEM768 on TLS 1.3."
	}
}

func assessChain(chain []CertInfo) (string, string, string, []Finding) {
	var findings []Finding
	worst := "ok"
	raise := func(level string) {
		if rank(level) > rank(worst) {
			worst = level
		}
	}
	for _, c := range chain {
		sig := strings.TrimSuffix(c.SigAlg, " (self-signed)")
		role := c.Role
		if role == "" {
			role = "Certificate"
		}
		if c.KeyAlg == "DSA" || strings.HasPrefix(sig, "DSA") {
			findings = append(findings, Finding{"bad", role + " uses DSA. The December 30, 2026 joint statement says DSA should be mitigated immediately. NIST lists DSA signing as disallowed."})
			raise("bad")
		}
		curve := curveName(c.KeyAlg)
		if curve == "" {
			curve = curveName(sig)
		}
		switch curve {
		case "P-224", "P-256", "Ed25519":
			text := role + " uses " + curve + ". NIST deprecated curves under 384 bits, including P-224, P-256 and Ed25519, on December 30, 2026."
			if c.NotAfter > cutoffSmallCurve {
				text += " This certificate stays valid past December 31, 2027, when those curves are disallowed except for legacy use."
				findings = append(findings, Finding{"bad", text})
				raise("bad")
			} else {
				text += " It expires on " + c.NotAfter + ", before December 31, 2027. Replace it at the next renewal."
				findings = append(findings, Finding{"warn", text})
				raise("warn")
			}
		case "P-384", "P-521", "Ed448":
			text := role + " uses " + curve + ". NIST keeps this acceptable through December 31, 2028 and deprecates it after that."
			if c.NotAfter > cutoffClassical {
				text += " This certificate stays valid past December 31, 2028."
			}
			findings = append(findings, Finding{"info", text})
			raise("info")
		}
		if bits, ok := rsaBits(c.KeyAlg); ok {
			if bits < 2048 {
				findings = append(findings, Finding{"bad", role + " uses RSA-" + strconv.Itoa(bits) + ". RSA under 2048 bits is disallowed."})
				raise("bad")
			} else {
				text := role + " uses RSA-" + strconv.Itoa(bits) + ". NIST keeps RSA of 2048 bits or more acceptable through December 31, 2028 and deprecates it after that."
				if c.NotAfter > cutoffClassical {
					text += " This certificate stays valid past December 31, 2028."
				}
				findings = append(findings, Finding{"info", text})
				raise("info")
			}
		}
	}
	switch worst {
	case "bad":
		return worst, "Government guidance: act now", "The chain uses an algorithm the December 30, 2026 guidance says to replace now, or a deprecated curve on a certificate that stays valid past December 31, 2027.", findings
	case "warn":
		return worst, "Government guidance: deprecated curve", "A certificate in this chain uses P-224, P-256 or Ed25519. Those curves are deprecated now. This chain does not keep such a certificate valid past December 31, 2027.", findings
	case "info":
		return worst, "Government guidance: classical, later dates", "No P-224, P-256, Ed25519 or DSA key was found. RSA and P-384 or P-521 stay acceptable through December 31, 2028 and are deprecated after that. Quantum-vulnerable public-key algorithms are planned to be disallowed after December 31, 2032.", findings
	default:
		return "ok", "Government guidance: no classical warning", "This chain does not use the classical algorithms named in the December 30, 2026 guidance.", findings
	}
}

func rank(level string) int {
	switch level {
	case "bad":
		return 3
	case "warn":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func curveName(alg string) string {
	switch {
	case strings.Contains(alg, "P-224"):
		return "P-224"
	case strings.Contains(alg, "P-256"):
		return "P-256"
	case strings.Contains(alg, "P-384"):
		return "P-384"
	case strings.Contains(alg, "P-521"):
		return "P-521"
	case strings.Contains(alg, "Ed25519"):
		return "Ed25519"
	case strings.Contains(alg, "Ed448"):
		return "Ed448"
	}
	return ""
}

func rsaBits(alg string) (int, bool) {
	if !strings.HasPrefix(alg, "RSA-") {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(alg, "RSA-"))
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// cnsaDetail is a separate view. It does not change the default verdict.
func cnsaDetail(r *Result) string {
	kem := strings.Contains(strings.ToUpper(r.Group), "MLKEM1024")
	aes := strings.Contains(r.Cipher, "AES_256")
	certs := len(r.Chain) > 0
	for _, c := range r.Chain {
		sig := strings.TrimSuffix(c.SigAlg, " (self-signed)")
		if c.KeyAlg != "ML-DSA-87" || sig != "ML-DSA-87" {
			certs = false
			break
		}
	}
	if kem && aes && certs {
		return "This connection matches CNSA 2.0: ML-KEM-1024, ML-DSA-87 and AES-256. That view does not change the verdict above."
	}
	var missing []string
	if !kem {
		missing = append(missing, "key exchange was "+r.Group+", not ML-KEM-1024")
	}
	if !aes {
		missing = append(missing, "cipher was "+r.Cipher+", not AES-256")
	}
	if !certs {
		missing = append(missing, "the certificate chain is not ML-DSA-87")
	}
	return "CNSA 2.0 asks for ML-KEM-1024, ML-DSA-87 and AES-256. Here, " + strings.Join(missing, "; ") + ". This view does not change the verdict above."
}
