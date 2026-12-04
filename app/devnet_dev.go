//go:build dev

package main

// devAllowBenchmarkNet lets a local dev build reach 198.18.0.0/15, which some
// sandboxes use for egress proxies. Only compiled with -tags dev; production
// images never include it.
const devAllowBenchmarkNet = true
