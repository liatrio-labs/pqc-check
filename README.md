# PQC Check

Live at https://pqc-check.lab.liatr.io, private behind Liatrio Google sign-in.

Check a public website's TLS for post-quantum readiness. The server opens a live connection, offers hybrid ML-KEM key exchange (X25519MLKEM768), and reads the certificate chain. Verdicts keep quantum-safe key exchange separate from quantum-safe certificates, and flag CA keys affected by Chrome's March 15, 2027 ECDSA P-256 distrust.

For hosts the server cannot reach, the Prompt for your agent tab offers a short prompt you can copy to your own coding agent.

## Local development

Needs Go 1.25 or newer (the image builds with Go 1.27.4).

```sh
cd app
go test ./...                    # SSRF, header and XSS-sink tests
go run .                         # listens on $PORT, or 8080
go run . cli google.com github.com
```

Some sandboxes route all egress through 198.18.0.0/15, which production blocks.
For local use only, build with `-tags dev` to allow that range. Production
images never include the tag.

## Redeploy to the Lab

Package only the app directory:

```sh
tar --exclude-vcs --exclude=.env -czf app.tar.gz -C app .
```

Then, with the Liatrio Lab MCP tools: call `deploy("pqc-check")`, PUT the tarball to the returned upload URL with `Content-Type: application/gzip`, call `deploy_finalize`, and poll `deploy_status` until it reports live.

## Source

- `app/main.go`: HTTP routes, headers, API
- `app/target.go`: input validation and SSRF guard
- `app/check.go`: TLS checker and output sanitizing
- `app/limit.go`: rate limits, IAP JWT identity, result cache
- `app/*_test.go`: security tests
- `app/index.html`, `app/static/app.js`, `app/static/app.css`: UI, embedded in the binary
- `app/static/`: official Liatrio wordmarks and self-hosted DM Sans and Space Grotesk from liatrio.ai
- `app/Dockerfile`: pinned Go build, vet and tests, distroless nonroot image
- `xss.mjs`: browser test for XSS and prompt-host validation (needs Chrome and puppeteer-core)

See [SECURITY.md](SECURITY.md) for the controls.

Chrome date source: [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (Dec 3, 2026).
