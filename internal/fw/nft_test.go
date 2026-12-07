package fw

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

func pfx(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, x := range s {
		if !strings.Contains(x, "/") {
			a := netip.MustParseAddr(x)
			out[i] = netip.PrefixFrom(a, a.BitLen())
			continue
		}
		out[i] = netip.MustParsePrefix(x)
	}
	return out
}

func testPlan() *Plan {
	return &Plan{
		Allow: pfx("203.0.113.5", "2001:db8::1", "192.0.2.0/24"),
		Lists: []ListSet{
			{ID: "spamhaus_drop", V4: pfx("1.10.16.0/20", "2.56.192.0/22"), V6: pfx("2a00:1c98::/32"), In: true},
			{ID: "feodo", V4: pfx("198.51.100.7"), In: true, Out: true},
			{ID: "doh_servers", V4: pfx("198.51.100.9"), Out: true},
		},
		Basic: Basic{Invalid: true, NoPing: true, SSH: true, SSHPorts: []uint16{22, 2222}, SYN: true, Scan: true},
		Ports: []PortRule{
			{Proto: "tcp", Port: 8080, Mode: ModeClosed},
			{Proto: "udp", Port: 5353, Mode: ModeClosed},
			{Proto: "tcp", Port: 3306, Mode: ModeRestricted, Allow: pfx("10.0.0.0/8", "fd00::/8")},
			{Proto: "tcp", Port: 5432, Mode: ModeRestricted, Allow: pfx("10.1.2.3")},
		},
	}
}

func TestMerge(t *testing.T) {
	got := Merge(pfx("10.0.1.0/24", "10.0.0.0/24", "10.0.0.5", "10.0.2.0/23", "192.168.1.1", "192.168.1.2", "192.168.1.3", "0.0.0.0/32"))
	want := "0.0.0.0/32 10.0.0.0/22 192.168.1.1/32 192.168.1.2/31"
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	if strings.Join(s, " ") != want {
		t.Fatalf("merge: %v", s)
	}
	if !Contains(got, netip.MustParseAddr("10.0.3.255")) || Contains(got, netip.MustParseAddr("10.0.4.0")) || Contains(got, netip.MustParseAddr("192.168.1.0")) {
		t.Fatal("contains")
	}
	six := Merge(pfx("2001:db8::/33", "2001:db8:8000::/33", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"))
	if len(six) != 2 || six[0].String() != "2001:db8::/32" {
		t.Fatalf("merge v6: %v", six)
	}
	if Merge(nil) != nil {
		t.Fatal("empty")
	}
}

func TestNftRuleset(t *testing.T) {
	text := nftRuleset(testPlan(), nftCaps{hits: true, dyn: true})
	for _, want := range []string{
		"table inet secure64\ndelete table inet secure64\ntable inet secure64 {",
		"set bl4_spamhaus_drop {", "elements = { 1.10.16.0/20, 2.56.192.0/22 }",
		`ip saddr @bl4_feodo counter goto blocked comment "bl:feodo:in"`,
		`ip daddr @bl4_doh_servers counter reject comment "bl:doh_servers:out"`,
		`ct state invalid counter drop comment "basic:invalid"`,
		`tcp dport { 22, 2222 } ct state new add @ssh4 { ip saddr limit rate over 6/minute burst 6 packets } counter drop comment "basic:ssh"`,
		`tcp dport { 8080 } jump trap`, `udp dport 5353 counter drop comment "port:udp/5353"`,
		`tcp dport 3306 ip saddr != { 10.0.0.0/8 } counter drop comment "port:tcp/3306"`,
		`meta nfproto ipv6 tcp dport 5432 counter drop comment "port:tcp/5432"`,
		"fib daddr type != local accept",
		"ip saddr . tcp dport @sp4 return", "ip6 daddr . tcp sport @sp6 return", "tcp sequence 0 jump trapout",
		`add @sp4 { ip saddr . udp dport } add @scan4 { ip saddr limit rate over 10/minute burst 10 packets } add @ban4 { ip saddr } counter comment "basic:scan"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("ruleset without %q", want)
		}
	}
	if strings.Contains(text, "bl4_doh_servers counter goto") {
		t.Error("outgoing-only list blocks incoming")
	}
	plain := nftRuleset(testPlan(), nftCaps{})
	for _, not := range []string{"hits4", "ssh4", "syn4", "ban4", "sp4", "chain trap", "chain blocked"} {
		if strings.Contains(plain, not) {
			t.Errorf("reduced ruleset contains %q", not)
		}
	}
	if !strings.Contains(plain, `ip saddr @bl4_feodo counter drop comment "bl:feodo:in"`) {
		t.Error("reduced ruleset: drop")
	}
	if d := os.Getenv("SECURE64_DUMP"); d != "" { // for a real check with nft -c
		os.WriteFile(d+"/full.nft", []byte(text), 0o600)
		os.WriteFile(d+"/plain.nft", []byte(plain), 0o600)
		os.WriteFile(d+"/refresh.nft", []byte(nftRefresh(testPlan())), 0o600)
	}
	bad := testPlan()
	bad.Lists[0].ID = "x; flush ruleset"
	if _, err := NewNft().Apply(bad); err == nil {
		t.Fatal("list id not checked")
	}
}

func TestNftParse(t *testing.T) {
	c := map[string]Counter{}
	parseCounters(`	chain raw {
		ip saddr @bl4_v64 counter packets 12 bytes 600 goto blocked comment "bl:v64:in"
		ip6 saddr @bl6_v64 counter packets 3 bytes 240 goto blocked comment "bl:v64:in"
		iif "lo" accept
	}`, c)
	if c["bl:v64:in"] != (Counter{15, 840}) || len(c) != 1 {
		t.Fatalf("counters: %+v", c)
	}
	h := parseElements(`table inet secure64 {
	set hits4 {
		type ipv4_addr
		elements = { 1.2.3.4 expires 23h59m57s counter packets 7 bytes 420,
			     5.6.7.8 counter packets 1 bytes 60 expires 1h }
	}
}`)
	if len(h) != 2 || h[0].Packets != 7 || h[1].Addr.String() != "5.6.7.8" || h[1].Bytes != 60 {
		t.Fatalf("elements: %+v", h)
	}
}
