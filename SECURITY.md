# Security

PQC Check opens TLS connections to hosts that visitors type in, so it is built
to resist being turned into a scanner, an SSRF proxy, or an XSS vector.

## Reporting

Please report issues through the repository's private security advisory
feature rather than a public issue.

## Controls

### Target validation and SSRF (app/target.go)
- Only public DNS hostnames. IP literals are refused in every spelling
  (dotted, decimal, octal, hex, short forms, IPv6, IPv4-mapped). The last label
  must be alphabetic or `xn--` punycode, which rules out numeric hosts.
- Printable ASCII only. International names must be entered in punycode, so
  Unicode look-alikes, zero-width and bidi characters never reach the resolver.
- No userinfo, no backslashes, only `https`/`http` input forms, one trailing dot
  allowed, 253 character and 63 character label limits.
- Internal suffixes are refused (`localhost`, `.local`, `.internal`, `.corp`,
  `.arpa`, `.test`, `.onion` and similar, including `metadata.google.internal`).
- Ports are limited to 443, 444, 4443, 8443, 9443 and 10443.
- Every DNS answer must be public unicast. If any answer is internal the name is
  refused. Blocked ranges include 0/8, 10/8, 100.64/10, 127/8, 169.254/16
  (cloud metadata), 172.16/12, 192.168/16, 198.18/15, documentation and
  multicast ranges, `::/96`, `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and
  `64:ff9b:1::/48`, Teredo and other `2001::/23` space, 6to4 `2002::/16`,
  ULA `fc00::/7` (including `fd00:ec2::254`), link-local and site-local.
- DNS rebinding: the checker dials the exact vetted IP and never resolves
  again. A dialer `Control` hook re-checks the socket destination before
  connect. SNI is the validated hostname only.

### Abuse limits (app/limit.go)
- Per caller: 12 checks per minute, burst 6. The caller is the email in a
  cryptographically verified IAP JWT (ES256, Google issuer, expiry checked).
  The unsigned email header is ignored. Without a valid JWT the key is the
  client IP appended by the Google load balancer, not the spoofable first
  X-Forwarded-For entry.
- Per target: 6 checks per minute per hostname:port and per IP:port.
- Global: 60 checks per minute and at most 4 checks in flight.
- Results are cached for 60 seconds (failures for 30), so repeated requests
  never reach the target.
- Each connection has a 5 second dial and 7 second handshake deadline, reads
  are capped at 256 KiB, the chain is capped at 10 certificates, and the whole
  request is capped at 20 seconds. No HTTP request is ever sent to the target,
  so there are no redirects to follow.

### Information leaks
- All connection and handshake failures return one fixed message, so the API
  cannot distinguish closed, filtered or reset ports.
- Certificate trust errors are mapped to fixed messages instead of echoing
  x509 error text, which contains attacker-chosen names.
- Logs record only host, port and an outcome category. No identities, headers
  or raw errors. Panics return a generic 500.

### Browser side (app/static/app.js, app/main.go)
- Certificate fields are attacker controlled. They are rendered with
  `textContent` and text nodes only. `innerHTML` is not used anywhere, and a
  test fails the build if an HTML sink appears.
- Server-side, certificate strings are stripped of control and bidi characters
  and length capped.
- History in localStorage is schema-validated on load; invalid entries are
  dropped.
- The agent prompt only accepts a plain hostname, IPv4 or bracketed IPv6 with
  an optional port. Anything else shows a placeholder and disables Copy.
- Headers: CSP `default-src 'none'` with `script-src 'self'` and
  `style-src 'self'` (no inline, no eval), Trusted Types enforced with no
  policies, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`,
  HSTS, Referrer-Policy no-referrer, Permissions-Policy, COOP and CORP
  same-origin, nosniff.

### API surface
- `GET /api/check?url=` only (405 with `Allow: GET` otherwise), query under
  1 KiB, one `url` parameter, JSON responses with `no-store`.
- No CORS headers. `Sec-Fetch-Site` of `cross-site` or `same-site` gets 403.
  `same-origin` and `none` are allowed without comparing `Origin` to `Host`:
  browsers set that header and a page cannot spoof it, and on Grok Build
  `Host` is the platform address rather than the public app host. When
  `Sec-Fetch-Site` is absent, a present `Origin` whose host does not match
  `Host` still gets 403. There are no cookies, sessions or state-changing
  endpoints, so CSRF has nothing to forge.
- Static files come from an explicit embedded allowlist with no directory
  listing. Headers are capped at 16 KiB with read, write and idle timeouts.

### Build and container
- `go vet` and the test suite run inside the Docker build; a failure stops the
  image. `staticcheck` and `govulncheck` are run before release.
- Go 1.27.4 and distroless static `nonroot`, both pinned by digest. No shell
  or package manager in the image.

## Known limits
- The hosting platform decides the runtime user and does not offer a
  read-only root filesystem setting.
- Response timing still differs between fast and slow targets.
- `?url=` links start a check when opened. They are rate limited like any
  other check.
