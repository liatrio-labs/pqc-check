// pqc-check: tells you whether a public website negotiates post-quantum key
// exchange, how its certificate chain stands against current government
// guidance, and whether the chain relies on an ECDSA P-256 CA.
// See SECURITY.md for the threat model and controls.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

//go:embed index.html
var indexHTML []byte

//go:embed favicon.svg
var faviconSVG []byte

//go:embed og.png
var ogPNG []byte

//go:embed static
var staticFS embed.FS

type apiErr struct {
	Error string `json:"error"`
}

const maxQueryLen = 1024

var errBusy = errors.New("The checker is busy. Try again in a moment")

func writeJSON(w http.ResponseWriter, code int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// crossSite reports a request initiated by another site. The API is
// read-only and has no cookies or state, so CSRF has nothing to forge, but
// refusing cross-site calls stops other pages from using visitors' browsers
// as a scanner.
//
// Browsers set Sec-Fetch-Site and a document cannot spoof it. same-origin
// (this app's own fetch) and none (a user-typed navigation) are allowed
// without comparing Origin to Host. Grok Build sets Host to the platform
// address, not the public app host, so that comparison would refuse the
// app's own pages. When Sec-Fetch-Site is absent, a foreign Origin is still
// refused.
func crossSite(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	case "same-origin", "none":
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Host != r.Host {
			return true
		}
	}
	return false
}

func apiCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, apiErr{"Method not allowed"})
		return
	}
	if crossSite(r) {
		writeJSON(w, http.StatusForbidden, apiErr{"Cross-site requests are not allowed"})
		return
	}
	if len(r.URL.RawQuery) > maxQueryLen {
		writeJSON(w, http.StatusRequestURITooLong, apiErr{errTooLong.Error()})
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["url"]) != 1 {
		writeJSON(w, http.StatusBadRequest, apiErr{errEmpty.Error()})
		return
	}
	host, port, err := parseTarget(q.Get("url"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiErr{err.Error()})
		return
	}
	if !perUser.allow(clientKey(r)) || !global.allow("all") {
		tooMany(w)
		return
	}
	key := fmt.Sprintf("%s:%d", host, port)
	if c, ok := results.get(key); ok {
		respond(w, key, c.res, c.err, true)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ip, err := resolvePublic(ctx, host)
	if err != nil {
		log.Printf("check %s refused=%s", key, category(err))
		writeJSON(w, http.StatusUnprocessableEntity, apiErr{err.Error()})
		return
	}
	if !perTarget.allow("h:"+key) || !perTarget.allow(fmt.Sprintf("ip:%s:%d", ip, port)) {
		tooMany(w)
		return
	}
	select {
	case inflight <- struct{}{}:
		defer func() { <-inflight }()
	case <-time.After(5 * time.Second):
		writeJSON(w, http.StatusServiceUnavailable, apiErr{errBusy.Error()})
		return
	case <-ctx.Done():
		return
	}
	res, err := check(ctx, host, port, ip)
	results.put(key, res, err)
	respond(w, key, res, err, false)
}

func tooMany(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "10")
	writeJSON(w, http.StatusTooManyRequests, apiErr{"Too many checks. Wait a few seconds and try again"})
}

func respond(w http.ResponseWriter, key string, res *Result, err error, hit bool) {
	if err != nil {
		log.Printf("check %s err=%s cached=%v", key, category(err), hit)
		writeJSON(w, http.StatusUnprocessableEntity, apiErr{err.Error()})
		return
	}
	log.Printf("check %s group=%s pq=%v caP256=%v trusted=%v cached=%v", key, res.Group, res.PQSupported, res.CAP256, res.Trusted, hit)
	writeJSON(w, http.StatusOK, res)
}

// category gives logs a fixed label instead of raw error text.
func category(err error) string {
	switch {
	case errors.Is(err, errResolve):
		return "dns"
	case errors.Is(err, errPrivateDNS):
		return "non-public"
	case errors.Is(err, errHandshake):
		return "handshake"
	}
	return "other"
}

// ---------- static assets: explicit allowlist, no directory listing ----------

type asset struct {
	body  []byte
	ctype string
	cache string
}

func loadAssets() map[string]asset {
	m := map[string]asset{
		"/":            {indexHTML, "text/html; charset=utf-8", "no-cache"},
		"/favicon.svg": {faviconSVG, "image/svg+xml", "public, max-age=86400"},
		"/og.png":      {ogPNG, "image/png", "public, max-age=86400"},
	}
	_ = fs.WalkDir(staticFS, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := staticFS.ReadFile(p)
		if err != nil {
			return err
		}
		ct := mime.TypeByExtension(path.Ext(p))
		switch path.Ext(p) {
		case ".js":
			ct = "text/javascript; charset=utf-8"
		case ".css":
			ct = "text/css; charset=utf-8"
		case ".woff2":
			ct = "font/woff2"
		case ".svg":
			ct = "image/svg+xml"
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		m["/"+p] = asset{b, ct, "public, max-age=3600"}
		return nil
	})
	return m
}

func serveAssets(assets map[string]asset) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		a, ok := assets[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", a.ctype)
		w.Header().Set("Cache-Control", a.cache)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(a.body)
	}
}

// ---------- headers and hardening middleware ----------

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; trusted-types 'none'"

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", csp)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("X-Permitted-Cross-Domain-Policies", "none")
		h.ServeHTTP(w, r)
	})
}

// recoverer turns a panic into a generic 500 with no stack trace in the response.
func recoverer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Printf("panic path=%s", r.URL.Path)
				writeJSON(w, http.StatusInternalServerError, apiErr{"Something went wrong"})
			}
		}()
		h.ServeHTTP(w, r)
	})
}

func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/check", apiCheck)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/", serveAssets(loadAssets()))
	return recoverer(secHeaders(mux))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cli" {
		for _, a := range os.Args[2:] {
			h, p, err := parseTarget(a)
			if err == nil {
				var ip = mustResolve(h)
				if !ip.IsValid() {
					fmt.Printf("%s -> ERROR: %v\n", a, errPrivateDNS)
					continue
				}
				res, err := check(context.Background(), h, p, ip)
				if err == nil {
					b, _ := json.MarshalIndent(res, "", "  ")
					fmt.Printf("%s -> %s\n", a, b)
					continue
				}
				fmt.Printf("%s -> ERROR: %v\n", a, err)
				continue
			}
			fmt.Printf("%s -> INPUT ERROR: %v\n", a, err)
		}
		return
	}
	port := os.Getenv("PORT")
	if port == "" || strings.Trim(port, "0123456789") != "" {
		port = "8080"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           newHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("listening on :%s", port)
	log.Fatal(srv.ListenAndServe())
}
