package main

// Abuse controls: who is asking (identity), how often (token buckets per
// user, per target and globally), how much at once (concurrency), and a
// short result cache so repeated checks never reach the target.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ---------- token buckets ----------

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	m     map[string]*bucket
	rate  float64 // tokens per second
	burst float64
	max   int // entries before the map is reset, bounds memory
}

func newLimiter(perMinute, burst float64) *limiter {
	return &limiter{m: map[string]*bucket{}, rate: perMinute / 60, burst: burst, max: 20000}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.max {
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
	perUser   = newLimiter(12, 6)  // per signed-in user (or client IP)
	perTarget = newLimiter(6, 4)   // per target IP:port and per hostname:port
	global    = newLimiter(60, 15) // whole app
	inflight  = make(chan struct{}, 4)
)

// ---------- result cache ----------

type cached struct {
	res *Result
	err error
	exp time.Time
}

type resultCache struct {
	mu sync.Mutex
	m  map[string]cached
}

var results = &resultCache{m: map[string]cached{}}

const (
	cacheOK   = 60 * time.Second
	cacheFail = 30 * time.Second
	cacheMax  = 1000
)

func (c *resultCache) get(key string) (cached, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	if !ok || time.Now().After(v.exp) {
		return cached{}, false
	}
	return v, true
}

func (c *resultCache) put(key string, res *Result, err error) {
	ttl := cacheOK
	if err != nil {
		ttl = cacheFail
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= cacheMax {
		now := time.Now()
		for k, v := range c.m {
			if now.After(v.exp) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= cacheMax {
			c.m = map[string]cached{}
		}
	}
	c.m[key] = cached{res: res, err: err, exp: time.Now().Add(ttl)}
}

// ---------- caller identity ----------

// clientKey identifies the caller for rate limiting. A signed-in user is
// identified by the email in a verified IAP JWT; the plain
// X-Goog-Authenticated-User-Email header is never trusted on its own.
// Without a verified JWT the key is the client IP as appended by the Google
// load balancer, not the spoofable first X-Forwarded-For entry.
func clientKey(r *http.Request) string {
	if email := iapEmail(r.Header.Get("X-Goog-IAP-JWT-Assertion")); email != "" {
		return "u:" + email
	}
	return "ip:" + clientIP(r)
}

// clientIP reads the address the Google front end appended. Google's load
// balancer writes "X-Forwarded-For: <client supplied>, <client ip>, <lb ip>",
// so the trustworthy client address is the second from the right.
func clientIP(r *http.Request) string {
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		var parts []string
		for _, v := range xff {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					parts = append(parts, p)
				}
			}
		}
		idx := len(parts) - 2
		if idx < 0 {
			idx = len(parts) - 1
		}
		if idx >= 0 {
			if a, err := netip.ParseAddr(parts[idx]); err == nil {
				return a.Unmap().String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	return host
}

// ---------- IAP JWT verification ----------

const (
	iapKeysURL = "https://www.gstatic.com/iap/verify/public_key-jwk"
	iapIssuer  = "https://cloud.google.com/iap"
)

type iapKeySet struct {
	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time
	tried   time.Time
}

var iapKeys = &iapKeySet{}

// fetchKeys is swappable in tests.
var fetchIAPKeys = func() (map[string]*ecdsa.PublicKey, error) {
	client := &http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(iapKeysURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("iap keys: bad status")
	}
	var set struct {
		Keys []struct {
			Kid, Kty, Crv, Alg, X, Y string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			continue
		}
		// ParseUncompressedPublicKey rejects points that are not on the curve.
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("iap keys: none usable")
	}
	return out, nil
}

func (s *iapKeySet) get(kid string) *ecdsa.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	stale := time.Since(s.fetched) > time.Hour
	_, known := s.keys[kid]
	if (stale || !known) && time.Since(s.tried) > 30*time.Second {
		s.tried = time.Now()
		if keys, err := fetchIAPKeys(); err == nil {
			s.keys, s.fetched = keys, time.Now()
		}
	}
	return s.keys[kid]
}

// iapEmail verifies an IAP JWT (ES256, Google issuer, not expired) and
// returns its email claim, or "" if anything is off.
func iapEmail(token string) string {
	if token == "" || len(token) > 4096 {
		return ""
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	var hdr struct{ Alg, Kid string }
	if !decodeSeg(parts[0], &hdr) || hdr.Alg != "ES256" || hdr.Kid == "" {
		return ""
	}
	var claims struct {
		Iss   string `json:"iss"`
		Email string `json:"email"`
		Exp   int64  `json:"exp"`
		Iat   int64  `json:"iat"`
	}
	if !decodeSeg(parts[1], &claims) {
		return ""
	}
	now := time.Now().Unix()
	if claims.Iss != iapIssuer || claims.Email == "" || claims.Exp < now-30 || claims.Iat > now+60 {
		return ""
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return ""
	}
	pub := iapKeys.get(hdr.Kid)
	if pub == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return ""
	}
	return strings.ToLower(claims.Email)
}

func decodeSeg(seg string, v any) bool {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil || len(b) > 4096 {
		return false
	}
	return json.Unmarshal(b, v) == nil
}
