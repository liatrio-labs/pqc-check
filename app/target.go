package main

// Input validation and SSRF defenses.
//
// Rules:
//   - Only public DNS hostnames are accepted, never IP literals in any encoding
//     (dotted, decimal, octal, hex, IPv6, IPv4-mapped). The last label must be
//     alphabetic or punycode, which rejects every numeric IP spelling.
//   - Only printable ASCII is accepted. International names must be given in
//     their punycode (xn--) form, so there are no Unicode normalization tricks.
//   - Userinfo, backslashes and non-https schemes are refused.
//   - Only a short allowlist of TLS ports is reachable.
//   - Every address the name resolves to must be public. If any answer is
//     internal the whole name is refused.
//   - The checker dials the exact vetted IP (no second lookup, so DNS
//     rebinding cannot swap the target), and a dialer Control hook re-checks
//     the socket's real destination before connect as defense in depth.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var allowedPorts = map[int]bool{443: true, 444: true, 4443: true, 8443: true, 9443: true, 10443: true}

const maxInputLen = 300

var (
	errEmpty      = errors.New("Enter a website, like example.com")
	errTooLong    = errors.New("That input is too long")
	errBadURL     = errors.New("That does not look like a valid URL or hostname")
	errScheme     = errors.New("Only https URLs or bare hostnames are supported")
	errUserinfo   = errors.New("URLs with credentials are not supported")
	errNonASCII   = errors.New("Use the ASCII form of the hostname. International names start with xn--")
	errPort       = errors.New("Port not allowed. Use 443 or one of 444, 4443, 8443, 9443, 10443")
	errIPLiteral  = errors.New("Enter a hostname rather than an IP address")
	errNotPublic  = errors.New("Enter a full public hostname, like example.com")
	errBadChars   = errors.New("That hostname has invalid characters")
	errInternal   = errors.New("Internal hostnames are not allowed")
	errResolve    = errors.New("Could not resolve that hostname")
	errPrivateDNS = errors.New("That hostname does not resolve to a public address")
)

var (
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// The top-level label must be alphabetic or punycode. This alone rejects
	// 2130706433, 0x7f000001, 0177.0.0.1, 127.1 and every other numeric form.
	tldRE = regexp.MustCompile(`^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
)

var internalSuffixes = []string{
	"localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp",
	"private", "svc", "cluster.local", "home.arpa", "arpa", "test", "example", "invalid", "onion",
}

// parseTarget turns user input into a validated lowercase hostname and port.
func parseTarget(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errEmpty
	}
	if len(s) > maxInputLen {
		return "", 0, errTooLong
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return "", 0, errNonASCII
		}
	}
	if strings.ContainsAny(s, `\@`) {
		if strings.Contains(s, "@") {
			return "", 0, errUserinfo
		}
		return "", 0, errBadURL
	}
	if i := strings.Index(s, "://"); i >= 0 {
		scheme := strings.ToLower(s[:i])
		if scheme != "https" && scheme != "http" {
			return "", 0, errScheme
		}
	} else {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", 0, errBadURL
	}
	if u.User != nil {
		return "", 0, errUserinfo
	}

	port := 443
	if p := u.Port(); p != "" {
		if len(p) > 5 {
			return "", 0, errPort
		}
		n, err := strconv.Atoi(p)
		if err != nil || !allowedPorts[n] {
			return "", 0, errPort
		}
		port = n
	} else if strings.HasSuffix(u.Host, ":") {
		return "", 0, errPort
	}

	host := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil || strings.ContainsAny(host, "[]:") {
		return "", 0, errIPLiteral
	}
	host = strings.TrimSuffix(host, ".") // one trailing dot is the DNS root
	if host == "" || len(host) > 253 || strings.HasSuffix(host, ".") {
		return "", 0, errNotPublic
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", 0, errNotPublic
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return "", 0, errBadChars
		}
	}
	if !tldRE.MatchString(labels[len(labels)-1]) {
		// numeric or hex last label: an IP address in disguise
		return "", 0, errIPLiteral
	}
	for _, suf := range internalSuffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return "", 0, errInternal
		}
	}
	return host, port, nil
}

// blockedPrefixes covers everything that is not ordinary public unicast,
// including the special IPv6 ranges that embed or translate IPv4 addresses.
var blockedPrefixes = mustPrefixes(
	// IPv4
	"0.0.0.0/8",       // this network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // carrier-grade NAT (also Alibaba metadata 100.100.100.200)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, cloud metadata 169.254.169.254
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relay anycast
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved and broadcast
	// IPv6
	"::/96",           // unspecified, loopback, IPv4-compatible
	"::ffff:0:0/96",   // IPv4-mapped (checked after Unmap as well)
	"::ffff:0:0:0/96", // IPv4-translated
	"64:ff9b::/96",    // NAT64
	"64:ff9b:1::/48",  // local NAT64
	"100::/64",        // discard
	"2001::/23",       // IETF special, includes Teredo 2001::/32
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4
	"3fff::/20",       // documentation
	"5f00::/16",       // SRv6 SIDs
	"fc00::/7",        // unique local, includes fd00:ec2::254 metadata
	"fe80::/10",       // link-local
	"fec0::/10",       // deprecated site-local
	"ff00::/8",        // multicast
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// publicIP reports whether a is an ordinary public unicast address.
func publicIP(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if devAllowBenchmarkNet && p == benchmarkNet {
			continue
		}
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var benchmarkNet = netip.MustParsePrefix("198.18.0.0/15")

// lookupNetIP is swappable in tests.
var lookupNetIP = net.DefaultResolver.LookupNetIP

// resolvePublic resolves host and returns one vetted public address.
func resolvePublic(ctx context.Context, host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := lookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, errResolve
	}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if !publicIP(a) {
			// Any internal answer refuses the whole name (split horizon and rebinding guard).
			return netip.Addr{}, errPrivateDNS
		}
		if a.Unmap().Is4() {
			v4 = append(v4, a.Unmap())
		} else {
			v6 = append(v6, a)
		}
	}
	if len(v4) > 0 {
		return v4[0], nil
	}
	return v6[0], nil
}

var errDialBlocked = errors.New("blocked destination")

// dialControl runs after the socket is created and before connect. It
// re-validates the real destination, so even a bug upstream cannot reach an
// internal address.
func dialControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !publicIP(ap.Addr()) || !allowedPorts[int(ap.Port())] {
		return errDialBlocked
	}
	return nil
}

func mustResolve(host string) netip.Addr {
	a, err := resolvePublic(context.Background(), host)
	if err != nil {
		return netip.Addr{}
	}
	return a
}
