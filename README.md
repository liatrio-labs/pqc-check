# PQC Check

Live at https://pqc-check.lab.liatr.io. The same server can also run on
Grok Build: `app/vercel.json` selects the Go framework preset, and `main.go`
already listens on `$PORT`. That file is not used by the Lab image.

Check a public website's TLS for post-quantum readiness. The server opens a live connection, offers hybrid ML-KEM key exchange (X25519MLKEM768), and reads the certificate chain. Verdicts keep quantum-safe key exchange separate from the certificate chain. The chain is checked against the December 30, 2026 government guidance: DSA, and curves under 384 bits such as P-256 and Ed25519, with the December 31, 2027 cutoff, plus the later RSA and P-384 dates. Chrome's March 15, 2027 ECDSA P-256 CA rule is a separate verdict. A CNSA 2.0 note is shown and does not change that verdict.

For hosts the server cannot reach, the Prompt for your agent tab offers a short prompt you can copy to your own coding agent.

## Local development

Needs Go 1.25 or newer (the image builds with Go 1.27.5).

```sh
cd app
go test ./...                    # SSRF, header and XSS-sink tests
go run .                         # listens on $PORT, or 8080
go run . cli google.com github.com
```

Some sandboxes route all egress through 198.18.0.0/15, which production blocks.
For local use only, build with `-tags dev` to allow that range. Production
images never include the tag.

## Source

- `app/main.go`: HTTP routes, headers, API
- `app/target.go`: input validation and SSRF guard
- `app/check.go`: TLS checker and output sanitizing
- `app/limit.go`: rate limits (signed-in identity when present, otherwise client IP), result cache
- `app/*_test.go`: security tests
- `app/index.html`, `app/static/app.js`, `app/static/app.css`: UI, embedded in the binary
- `app/static/`: official Liatrio wordmarks and self-hosted DM Sans and Space Grotesk from liatrio.ai
- `app/Dockerfile`: pinned Go build, vet and tests, distroless nonroot image
- `xss.mjs`: browser test for XSS and prompt-host validation (needs Chrome and puppeteer-core)

See [SECURITY.md](SECURITY.md) for the controls.

Chrome date source: [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (Dec 3, 2026).

Government guidance: [NIST transition timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines) (updated Dec 30, 2026; it supersedes NIST IR 8547) and the [US government joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) (Dec 30, 2026).

## License

MIT. See [LICENSE](LICENSE).
