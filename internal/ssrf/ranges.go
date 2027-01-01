package ssrf

import "net/netip"

// blocked lists every range Valet must never call (F2). Keep it in step with
// PLAN.md section 7.
var blocked = prefixes(
	// IPv4. IPv4-mapped IPv6 addresses are unmapped first, so these cover both.
	"0.0.0.0/8",      // this network
	"10.0.0.0/8",     // private
	"100.64.0.0/10",  // carrier NAT, also used inside AWS
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local, cloud metadata
	"172.16.0.0/12",  // private
	"192.0.0.0/24",   // protocol assignments
	"192.168.0.0/16", // private
	"198.18.0.0/15",  // benchmarks
	"224.0.0.0/4",    // multicast
	"240.0.0.0/4",    // reserved, broadcast
	"::/96",          // unspecified, loopback and the old IPv4-compatible form
	"64:ff9b::/96",   // NAT64, holds an IPv4 address
	"64:ff9b:1::/48", // NAT64 for local use
	"2001::/32",      // Teredo, holds an IPv4 address
	"2002::/16",      // 6to4, holds an IPv4 address
	"fc00::/7",       // private, includes the AWS metadata address fd00:ec2::254
	"fe80::/10",      // link-local
	"fec0::/10",      // old site-local
	"ff00::/8",       // multicast
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// allowedIP reports whether ip is a public address.
func allowedIP(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
