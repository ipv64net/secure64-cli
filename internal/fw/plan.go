// Package fw turns the desired protection (Plan) into firewall rules. There are two backends: nftables (preferred)
// and iptables with ipset (fallback for old systems). Both only ever touch objects named "secure64".
package fw

import (
	"net/netip"
	"sort"
)

// Plan is the complete desired state. A backend builds everything from it; nothing is read from the system.
type Plan struct {
	Allow []netip.Prefix // never blocked by anything (own SSH address, user entries)
	Lists []ListSet      // block lists, already validated and merged (see Merge)
	Basic Basic
	Ports []PortRule
}

// ListSet is one block list. ID is [a-z0-9_]+ and is used in set names and rule keys.
type ListSet struct {
	ID  string
	V4  []netip.Prefix
	V6  []netip.Prefix
	In  bool // drop packets coming from the list (to this host and forwarded, e.g. Docker)
	Out bool // reject connections of this host to the list (botnet control servers, DoH)
}

// Basic are the switches of the basic protection. They only apply to traffic addressed to this host.
type Basic struct {
	Invalid  bool     // drop packets that belong to no known connection
	NoPing   bool     // do not answer ping (echo request)
	SSH      bool     // limit new SSH connections per source address
	SSHPorts []uint16 // ports of the SSH brake (usually 22)
	SYN      bool     // limit new TCP connections per source address (SYN flood)
	Scan     bool     // port scan trap: ban a source that tries many different closed ports for one hour
}

// Limits used by both backends.
const (
	SSHPerMinute  = 6   // new SSH connections per minute and source (burst the same)
	SYNPerSecond  = 60  // new TCP connections per second and source
	SYNBurst      = 120 //
	ScanPerMinute = 10  // different closed ports a source may try per minute before the ban
	BanSeconds    = 3600
	HitsSize      = 4096 // tracked blocked sources (top list)
)

// PortRule closes or restricts one port of this host. Loopback and the allow list always pass.
type PortRule struct {
	Proto string         // "tcp" | "udp"
	Port  uint16         //
	Mode  string         // ModeClosed | ModeRestricted
	Allow []netip.Prefix // ModeRestricted: only these sources may connect
}

const (
	ModeClosed     = "closed"
	ModeRestricted = "restricted"
)

// Rule keys: every counted rule carries one as comment; Counters() reports by key.
//
//	bl:<id>:in, bl:<id>:out   block list
//	basic:invalid|ping|ssh|syn|scan
//	ban                       sources banned by the port scan trap
//	port:<proto>/<port>       closed or restricted port
func KeyList(id string, out bool) string {
	if out {
		return "bl:" + id + ":out"
	}
	return "bl:" + id + ":in"
}

func KeyPort(proto string, port uint16) string { return "port:" + proto + "/" + utoa(port) }

const (
	KeyInvalid = "basic:invalid"
	KeyPing    = "basic:ping"
	KeySSH     = "basic:ssh"
	KeySYN     = "basic:syn"
	KeyScan    = "basic:scan"
	KeyBan     = "ban"
)

// Counter is what a rule has dropped since the rules were last built.
type Counter struct {
	Packets uint64
	Bytes   uint64
}

// Hit is a blocked source address with its counters (top list).
type Hit struct {
	Addr netip.Addr
	Counter
}

// Features a backend may lack (old nftables, iptables fallback).
const (
	FeatHits = "hits" // top list of blocked sources
	FeatScan = "scan" // port scan trap
)

// Backend is a firewall implementation. All methods need root.
type Backend interface {
	Name() string // "nftables" | "iptables"
	// Apply builds everything new in one step (counters and bans start again). Warnings name parts of the plan
	// this system cannot do; they are left out, the rest is active.
	Apply(p *Plan) (warnings []string, err error)
	// Refresh only replaces the contents of the block lists and the allow list of an active rule set built from a
	// plan with the same structure (same lists, switches and ports); counters and bans stay.
	Refresh(p *Plan) error
	Remove() error // delete everything named secure64; no error when nothing is there
	Active() bool  // rules of secure64 are loaded
	Supports(feature string) bool
	Counters() (map[string]Counter, error)
	TopHits(n int) ([]Hit, error)  // most blocked sources, nil when unsupported
	Banned() ([]netip.Addr, error) // sources banned by the port scan trap
	Unban(a netip.Addr) error
}

// Private networks are never banned by the port scan trap (monitoring and load balancers poll closed ports).
var Private4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"}
var Private6 = []string{"fc00::/7", "fe80::/10"}

// Merge sorts prefixes of one address family and combines overlapping and adjacent ones into the smallest list of
// prefixes that covers exactly the same addresses. Sets built from it never contain overlaps.
func Merge(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	type rng struct{ a, b netip.Addr }
	rs := make([]rng, 0, len(in))
	for _, p := range in {
		p = p.Masked()
		rs = append(rs, rng{p.Addr(), lastAddr(p)})
	}
	sort.Slice(rs, func(i, j int) bool {
		if c := rs[i].a.Compare(rs[j].a); c != 0 {
			return c < 0
		}
		return rs[i].b.Compare(rs[j].b) > 0
	})
	out := make([]netip.Prefix, 0, len(rs))
	cur := rs[0]
	for _, r := range rs[1:] {
		next := cur.b.Next() // invalid after the last address of the family
		if r.a.Compare(cur.b) <= 0 || (next.IsValid() && r.a == next) {
			if r.b.Compare(cur.b) > 0 {
				cur.b = r.b
			}
			continue
		}
		out = appendRange(out, cur.a, cur.b)
		cur = r
	}
	return appendRange(out, cur.a, cur.b)
}

// lastAddr is the highest address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// appendRange adds the prefixes that cover a..b exactly.
func appendRange(out []netip.Prefix, a, b netip.Addr) []netip.Prefix {
	total := a.BitLen()
	for {
		// largest prefix that starts at a and does not reach beyond b
		bits := total
		for bits > 0 {
			p := netip.PrefixFrom(a, bits-1)
			if p.Masked().Addr() != a || lastAddr(p).Compare(b) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(a, bits)
		out = append(out, p)
		last := lastAddr(p)
		if last.Compare(b) >= 0 {
			return out
		}
		a = last.Next()
	}
}

// Contains reports whether a merged, sorted list contains the address.
func Contains(list []netip.Prefix, a netip.Addr) bool {
	i := sort.Search(len(list), func(i int) bool { return list[i].Addr().Compare(a) > 0 })
	return i > 0 && list[i-1].Contains(a)
}

// Split separates prefixes by address family (IPv4-mapped IPv6 counts as IPv4).
func Split(in []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range in {
		if a := p.Addr(); a.Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), bits)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func utoa(n uint16) string {
	if n == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
