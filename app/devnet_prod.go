//go:build !dev

package main

// devAllowBenchmarkNet is always false in production builds.
const devAllowBenchmarkNet = false
