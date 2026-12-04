package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func signJWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	in := enc(map[string]string{"alg": "ES256", "kid": kid}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestIAPEmailVerification(t *testing.T) {
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	evil, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oldFetch, oldKeys := fetchIAPKeys, iapKeys
	defer func() { fetchIAPKeys, iapKeys = oldFetch, oldKeys }()
	fetchIAPKeys = func() (map[string]*ecdsa.PublicKey, error) {
		return map[string]*ecdsa.PublicKey{"k1": &good.PublicKey}, nil
	}
	iapKeys = &iapKeySet{}
	now := time.Now().Unix()
	ok := map[string]any{"iss": iapIssuer, "email": "Someone@Example.com", "exp": now + 300, "iat": now}

	if got := iapEmail(signJWT(t, good, "k1", ok)); got != "someone@example.com" {
		t.Fatalf("valid token: got %q", got)
	}
	bad := map[string]string{
		"wrong key":    signJWT(t, evil, "k1", ok),
		"unknown kid":  signJWT(t, good, "k2", ok),
		"wrong issuer": signJWT(t, good, "k1", map[string]any{"iss": "https://evil", "email": "a@b.c", "exp": now + 300, "iat": now}),
		"expired":      signJWT(t, good, "k1", map[string]any{"iss": iapIssuer, "email": "a@b.c", "exp": now - 600, "iat": now - 900}),
		"no email":     signJWT(t, good, "k1", map[string]any{"iss": iapIssuer, "exp": now + 300, "iat": now}),
		"alg none":     base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://cloud.google.com/iap","email":"a@b.c","exp":9999999999}`)) + ".",
		"garbage":      "x.y.z",
		"empty":        "",
	}
	for name, tok := range bad {
		if got := iapEmail(tok); got != "" {
			t.Errorf("%s: accepted as %q", name, got)
		}
	}
}
