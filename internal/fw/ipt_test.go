package fw

import (
	"net/netip"
	"strings"
	"testing"
)

func iptTestPrefixes(t *testing.T, in ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func iptTestPlan(t *testing.T) *Plan {
	return &Plan{
		Allow: iptTestPrefixes(t, "192.0.2.10/32", "2001:db8:1::/48"),
		Lists: []ListSet{
			{ID: "spam", V4: iptTestPrefixes(t, "198.51.100.0/24", "203.0.113.7/32"),
				V6: iptTestPrefixes(t, "2001:db8:bad::/48"), In: true},
			{ID: "botnet_c2", V4: iptTestPrefixes(t, "203.0.113.128/25"), In: true, Out: true},
			{ID: "unused", V4: iptTestPrefixes(t, "10.9.9.0/24")},
		},
		Basic: Basic{Invalid: true, NoPing: true, SSH: true, SSHPorts: []uint16{2222, 22, 22}, SYN: true, Scan: true},
		Ports: []PortRule{
			{Proto: "tcp", Port: 8080, Mode: ModeClosed},
			{Proto: "udp", Port: 5353, Mode: ModeRestricted, Allow: iptTestPrefixes(t, "192.0.2.0/24")},
		},
	}
}

func TestIptListSetName(t *testing.T) {
	if got := iptListSet("spam", false); got != "secure64_spam_4" {
		t.Errorf("got %q", got)
	}
	if got := iptListSet("spam", true); got != "secure64_spam_6" {
		t.Errorf("got %q", got)
	}
	// 20 characters still fit
	if got := iptListSet("abcdefghij0123456789", true); got != "secure64_abcdefghij0123456789_6" || len(got) != 31 {
		t.Errorf("got %q", got)
	}
	long1 := iptListSet("a_very_long_list_name_from_somewhere_1", false)
	long2 := iptListSet("a_very_long_list_name_from_somewhere_2", false)
	if len(long1) != iptSetNameMax || len(long2) != iptSetNameMax || long1 == long2 {
		t.Errorf("long names: %q %q", long1, long2)
	}
	if !strings.HasPrefix(long1, "secure64_a_very_long_") || !strings.HasSuffix(long1, "_4") {
		t.Errorf("long name: %q", long1)
	}
	if got := iptPortSet(PortRule{Proto: "tcp", Port: 65535}, true); got != "secure64_P_tcp65535_6" {
		t.Errorf("got %q", got)
	}
}

func TestIptCheckRejects(t *testing.T) {
	bad := []*Plan{
		{Lists: []ListSet{{ID: ""}}},
		{Lists: []ListSet{{ID: "Spam"}}},
		{Lists: []ListSet{{ID: "a b"}}},
		{Lists: []ListSet{{ID: "x\nflush"}}},
		{Lists: []ListSet{{ID: `x"`}}},
		{Lists: []ListSet{{ID: "x-y"}}},
		{Lists: []ListSet{{ID: strings.Repeat("a", iptIDMax+1)}}},
		{Lists: []ListSet{{ID: "a"}, {ID: "a"}}},
		{Ports: []PortRule{{Proto: "icmp", Port: 1, Mode: ModeClosed}}},
		{Ports: []PortRule{{Proto: "tcp -j ACCEPT", Port: 1, Mode: ModeClosed}}},
		{Ports: []PortRule{{Proto: "tcp", Port: 0, Mode: ModeClosed}}},
		{Ports: []PortRule{{Proto: "tcp", Port: 1, Mode: "open"}}},
		{Ports: []PortRule{{Proto: "tcp", Port: 1, Mode: ModeClosed}, {Proto: "tcp", Port: 1, Mode: ModeRestricted}}},
		{Basic: Basic{SSH: true, SSHPorts: []uint16{0}}},
	}
	for i, p := range bad {
		if _, err := iptRules(p, false); err == nil {
			t.Errorf("plan %d: iptRules accepted it", i)
		}
		if _, err := iptPlanSets(p, true, true); err == nil {
			t.Errorf("plan %d: iptPlanSets accepted it", i)
		}
	}
	// wrong family and invalid prefix
	p := &Plan{Lists: []ListSet{{ID: "a", V4: iptTestPrefixes(t, "2001:db8::/32"), In: true}}}
	if _, err := iptPlanSets(p, true, true); err == nil {
		t.Error("IPv6 prefix in V4 accepted")
	}
	p = &Plan{Lists: []ListSet{{ID: "a", V4: []netip.Prefix{{}}, In: true}}}
	if _, err := iptPlanSets(p, true, true); err == nil {
		t.Error("invalid prefix accepted")
	}
}

func TestIptPlanSets(t *testing.T) {
	p := iptTestPlan(t)
	sets, err := iptPlanSets(p, true, true)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range sets {
		names = append(names, s.name)
		if s.v6 != strings.HasSuffix(s.name, "_6") {
			t.Errorf("%s: family flag wrong", s.name)
		}
	}
	want := "secure64_ALLOW_4 secure64_ALLOW_6 secure64_spam_4 secure64_spam_6 secure64_botnet_c2_4 " +
		"secure64_botnet_c2_6 secure64_P_udp5353_4 secure64_P_udp5353_6"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("sets:\n got %s\nwant %s", got, want)
	}
	if len(sets[7].nets) != 0 { // no IPv6 address allowed for the port: empty set, port closed for IPv6
		t.Errorf("port set v6: %v", sets[7].nets)
	}

	// without IPv6 and without ports (Refresh)
	sets, err = iptPlanSets(p, false, false)
	if err != nil {
		t.Fatal(err)
	}
	names = nil
	for _, s := range sets {
		names = append(names, s.name)
	}
	if got := strings.Join(names, " "); got != "secure64_ALLOW_4 secure64_spam_4 secure64_botnet_c2_4" {
		t.Errorf("sets: %s", got)
	}
}

func TestIptNetsZeroPrefix(t *testing.T) {
	nets, err := iptNets(iptTestPrefixes(t, "0.0.0.0/0", "10.1.2.3/8"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 3 || nets[0].String() != "0.0.0.0/1" || nets[1].String() != "128.0.0.0/1" ||
		nets[2].String() != "10.0.0.0/8" {
		t.Errorf("got %v", nets)
	}
	nets, err = iptNets(iptTestPrefixes(t, "::/0"), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 2 || nets[0].String() != "::/1" || nets[1].String() != "8000::/1" {
		t.Errorf("got %v", nets)
	}
}

func TestIptSetScript(t *testing.T) {
	sets := []iptSet{
		{name: "secure64_ALLOW_4", nets: iptTestPrefixes(t, "192.0.2.10/32")},
		{name: "secure64_spam_6", v6: true, nets: iptTestPrefixes(t, "2001:db8:bad::/48")},
		{name: "secure64_new_4"},
	}
	existing := map[string]bool{"secure64_ALLOW_4": true, "secure64_spam_6": true, iptSetTmp: true}
	want := `destroy secure64_TMP
create secure64_TMP hash:net family inet hashsize 1024 maxelem 65536
add secure64_TMP 192.0.2.10/32
swap secure64_TMP secure64_ALLOW_4
destroy secure64_TMP
create secure64_TMP hash:net family inet6 hashsize 1024 maxelem 65536
add secure64_TMP 2001:db8:bad::/48
swap secure64_TMP secure64_spam_6
destroy secure64_TMP
create secure64_TMP hash:net family inet hashsize 1024 maxelem 65536
rename secure64_TMP secure64_new_4
`
	if got := iptSetScript(sets, existing); got != want {
		t.Errorf("script:\n%s\nwant:\n%s", got, want)
	}

	// large sets get a larger table and limit
	big := iptSet{name: "secure64_big_4"}
	for i := 0; i < 100000; i++ {
		big.nets = append(big.nets, netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}), 32))
	}
	got := iptSetScript([]iptSet{big}, nil)
	if !strings.HasPrefix(got, "create secure64_TMP hash:net family inet hashsize 65536 maxelem 100000\n") {
		t.Errorf("big set: %s", got[:80])
	}
	if strings.Count(got, "\n") != 100002 || !strings.HasSuffix(got, "rename secure64_TMP secure64_big_4\n") {
		t.Errorf("big set: %d lines", strings.Count(got, "\n"))
	}
}

func TestIptRulesV4(t *testing.T) {
	got, err := iptRules(iptTestPlan(t), false)
	if err != nil {
		t.Fatal(err)
	}
	want := `*raw
:SECURE64_RAW - [0:0]
-A SECURE64_RAW -i lo -j RETURN
-A SECURE64_RAW -m set --match-set secure64_ALLOW_4 src -j RETURN
-A SECURE64_RAW -m set --match-set secure64_spam_4 src -m comment --comment "bl:spam:in" -j DROP
-A SECURE64_RAW -m set --match-set secure64_botnet_c2_4 src -m comment --comment "bl:botnet_c2:in" -j DROP
COMMIT
*mangle
:SECURE64_GUARD - [0:0]
-A SECURE64_GUARD -i lo -j RETURN
-A SECURE64_GUARD -m set --match-set secure64_ALLOW_4 src -j RETURN
-A SECURE64_GUARD -m addrtype ! --dst-type LOCAL -j RETURN
-A SECURE64_GUARD -m conntrack --ctstate INVALID -m comment --comment "basic:invalid" -j DROP
-A SECURE64_GUARD -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A SECURE64_GUARD -p icmp -m icmp --icmp-type 8 -m comment --comment "basic:ping" -j DROP
-A SECURE64_GUARD -p tcp -m multiport --dports 22,2222 -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 6/minute --hashlimit-burst 6 --hashlimit-mode srcip --hashlimit-name secure64_ssh --hashlimit-htable-expire 120000 -m comment --comment "basic:ssh" -j DROP
-A SECURE64_GUARD -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 60/second --hashlimit-burst 120 --hashlimit-mode srcip --hashlimit-name secure64_syn --hashlimit-htable-expire 10000 -m comment --comment "basic:syn" -j DROP
-A SECURE64_GUARD -p tcp -m tcp --dport 8080 -m comment --comment "port:tcp/8080" -j DROP
-A SECURE64_GUARD -p udp -m udp --dport 5353 -m set ! --match-set secure64_P_udp5353_4 src -m comment --comment "port:udp/5353" -j DROP
COMMIT
*filter
:SECURE64_OUT - [0:0]
-A SECURE64_OUT -o lo -j RETURN
-A SECURE64_OUT -m set --match-set secure64_ALLOW_4 dst -j RETURN
-A SECURE64_OUT -m set --match-set secure64_botnet_c2_4 dst -m comment --comment "bl:botnet_c2:out" -j REJECT
COMMIT
`
	if got != want {
		t.Errorf("rules:\n%s\nwant:\n%s", got, want)
	}
}

func TestIptRulesV6(t *testing.T) {
	got, err := iptRules(iptTestPlan(t), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"-A SECURE64_RAW -m set --match-set secure64_spam_6 src -m comment --comment \"bl:spam:in\" -j DROP\n",
		"-A SECURE64_GUARD -m set --match-set secure64_ALLOW_6 src -j RETURN\n",
		"-A SECURE64_GUARD -p ipv6-icmp -m icmp6 --icmpv6-type 135 -j RETURN\n",
		"-A SECURE64_GUARD -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m comment --comment \"basic:ping\" -j DROP\n",
		"--hashlimit-mode srcip --hashlimit-srcmask 64 --hashlimit-name secure64_ssh ",
		"-m set ! --match-set secure64_P_udp5353_6 src ",
		"-A SECURE64_OUT -m set --match-set secure64_botnet_c2_6 dst -m comment --comment \"bl:botnet_c2:out\" -j REJECT\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "_4 ") || strings.Contains(got, "-p icmp ") {
		t.Errorf("IPv4 parts in IPv6 rules:\n%s", got)
	}
	// neighbour discovery must pass before anything is dropped
	if nd, drop := strings.Index(got, "--icmpv6-type 133"), strings.Index(got, "-A SECURE64_GUARD -m conntrack"); nd < 0 || nd > drop {
		t.Errorf("neighbour discovery after the first drop:\n%s", got)
	}
}

func TestIptRulesSwitchesOff(t *testing.T) {
	got, err := iptRules(&Plan{Basic: Basic{SSH: true}}, false) // SSH brake without ports: no rule
	if err != nil {
		t.Fatal(err)
	}
	want := `*raw
:SECURE64_RAW - [0:0]
-A SECURE64_RAW -i lo -j RETURN
-A SECURE64_RAW -m set --match-set secure64_ALLOW_4 src -j RETURN
COMMIT
*mangle
:SECURE64_GUARD - [0:0]
-A SECURE64_GUARD -i lo -j RETURN
-A SECURE64_GUARD -m set --match-set secure64_ALLOW_4 src -j RETURN
-A SECURE64_GUARD -m addrtype ! --dst-type LOCAL -j RETURN
-A SECURE64_GUARD -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
COMMIT
*filter
:SECURE64_OUT - [0:0]
-A SECURE64_OUT -o lo -j RETURN
-A SECURE64_OUT -m set --match-set secure64_ALLOW_4 dst -j RETURN
COMMIT
`
	if got != want {
		t.Errorf("rules:\n%s\nwant:\n%s", got, want)
	}
}

func TestIptRulesManySSHPorts(t *testing.T) {
	p := &Plan{Basic: Basic{SSH: true}}
	for i := 0; i < 17; i++ {
		p.Basic.SSHPorts = append(p.Basic.SSHPorts, uint16(2200+i))
	}
	got, err := iptRules(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(got, `"basic:ssh"`) != 2 ||
		!strings.Contains(got, "--dports 2200,2201,2202,2203,2204,2205,2206,2207,2208,2209,2210,2211,2212,2213,2214 ") ||
		!strings.Contains(got, "--dports 2215,2216 ") {
		t.Errorf("rules:\n%s", got)
	}
	p.Basic.SSHPorts = []uint16{22}
	got, _ = iptRules(p, false)
	if !strings.Contains(got, "-A SECURE64_GUARD -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW ") {
		t.Errorf("rules:\n%s", got)
	}
}

func TestIptParseCounters(t *testing.T) {
	out := map[string]Counter{}
	iptParseCounters(`# Generated by iptables-save v1.8.9 on Mon Dec  7 12:00:00 2026
*raw
:PREROUTING ACCEPT [100:9000]
:OUTPUT ACCEPT [50:4000]
:SECURE64_RAW - [0:0]
[100:9000] -A PREROUTING -j SECURE64_RAW
[7:420] -A PREROUTING -m comment --comment "bl:foreign:in" -j DROP
[3:180] -A SECURE64_RAW -i lo -j RETURN
[0:0] -A SECURE64_RAW -m set --match-set secure64_ALLOW_4 src -j RETURN
[12:720] -A SECURE64_RAW -m set --match-set secure64_spam_4 src -m comment --comment "bl:spam:in" -j DROP
[0:0] -A SECURE64_RAW -m set --match-set secure64_botnet_c2_4 src -m comment --comment "bl:botnet_c2:in" -j DROP
COMMIT
`, out)
	iptParseCounters("[5:300] -A SECURE64_RAW -m set --match-set secure64_spam_6 src -m comment --comment \"bl:spam:in\" -j DROP\r\n"+
		"[2:128] -A SECURE64_GUARD -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m comment --comment basic_ping -j DROP\n"+
		"[x:1] -A SECURE64_GUARD -m comment --comment \"broken\" -j DROP\n", out)
	want := map[string]Counter{
		"bl:spam:in":      {Packets: 17, Bytes: 1020},
		"bl:botnet_c2:in": {},
		"basic_ping":      {Packets: 2, Bytes: 128},
	}
	if len(out) != len(want) {
		t.Errorf("got %v", out)
	}
	for k, w := range want {
		if g, ok := out[k]; !ok || g != w {
			t.Errorf("%s: got %v (%v), want %v", k, g, ok, w)
		}
	}
}

// iptFake records the commands instead of running them.
type iptFake struct {
	calls []string
	stdin map[string]string // last input per tool
	sets  string            // answer of "ipset list -n"
	fail  func(name string, args []string) *iptOut
}

func (f *iptFake) exec(stdin []byte, name string, args ...string) iptOut {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if stdin != nil {
		if f.stdin == nil {
			f.stdin = map[string]string{}
		}
		f.stdin[name] = string(stdin)
	}
	if f.fail != nil {
		if o := f.fail(name, args); o != nil {
			return *o
		}
	}
	if name == "ipset" && len(args) > 0 && args[0] == "list" {
		return iptOut{stdout: f.sets}
	}
	return iptOut{}
}

func TestIptApplyOrder(t *testing.T) {
	f := &iptFake{sets: "secure64_ALLOW_4\nsecure64_old_4\nforeign\n"}
	f.fail = func(name string, args []string) *iptOut {
		if name == "ip6tables" { // no IPv6 on this system
			return &iptOut{stderr: "ip6tables: not installed", code: -1}
		}
		if len(args) > 3 && args[3] == "-C" { // jumps are not there yet
			return &iptOut{stderr: "iptables: Bad rule (does a matching rule exist in that chain?).", code: 1}
		}
		return nil
	}
	b := &Iptables{exec: f.exec}
	warn, err := b.Apply(iptTestPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 2 || !strings.Contains(warn[0], "port scan") || !strings.Contains(warn[1], "IPv6") {
		t.Errorf("warnings: %q", warn)
	}
	want := []string{
		"ip6tables -w -t raw -S PREROUTING",
		"ipset list -n",
		"ipset restore -exist",
		"iptables-restore --noflush -w",
		"iptables -w -t raw -C PREROUTING -j SECURE64_RAW",
		"iptables -w -t raw -I PREROUTING 1 -j SECURE64_RAW",
		"iptables -w -t mangle -C PREROUTING -j SECURE64_GUARD",
		"iptables -w -t mangle -I PREROUTING 1 -j SECURE64_GUARD",
		"iptables -w -t filter -C OUTPUT -j SECURE64_OUT",
		"iptables -w -t filter -I OUTPUT 1 -j SECURE64_OUT",
		"ipset destroy secure64_old_4",
	}
	if got := strings.Join(f.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s", got)
	}
	script := f.stdin["ipset"]
	if !strings.Contains(script, "swap secure64_TMP secure64_ALLOW_4\n") ||
		!strings.Contains(script, "rename secure64_TMP secure64_spam_4\n") || strings.Contains(script, "inet6") ||
		strings.Contains(script, "foreign") {
		t.Errorf("ipset script:\n%s", script)
	}
	if !strings.HasPrefix(f.stdin["iptables-restore"], "*raw\n:SECURE64_RAW - [0:0]\n") {
		t.Errorf("rules:\n%s", f.stdin["iptables-restore"])
	}
}

func TestIptApplyInvalidPlanRunsNothing(t *testing.T) {
	f := &iptFake{}
	b := &Iptables{exec: f.exec, v6: 1}
	if _, err := b.Apply(&Plan{Lists: []ListSet{{ID: "bad id", In: true}}}); err == nil {
		t.Fatal("no error")
	}
	if len(f.calls) != 0 {
		t.Errorf("calls: %q", f.calls)
	}
}

func TestIptWaitFallback(t *testing.T) {
	f := &iptFake{}
	f.fail = func(name string, args []string) *iptOut {
		for _, a := range args {
			if a == "-w" {
				return &iptOut{stderr: name + ": invalid option -- 'w'\nTry `" + name + " -h' for more information.", code: 2}
			}
		}
		return nil
	}
	b := &Iptables{exec: f.exec, v6: -1}
	if !b.Active() || !b.noWait {
		t.Errorf("no fallback without -w: %q", f.calls)
	}
	if err := b.restore(false, "*raw\nCOMMIT\n"); err != nil || !b.noWaitRestore {
		t.Errorf("restore: %v, %q", err, f.calls)
	}
	f.calls = nil
	b.Active()
	b.restore(false, "*raw\nCOMMIT\n")
	if got := strings.Join(f.calls, "\n"); got != "iptables -t raw -C PREROUTING -j SECURE64_RAW\niptables-restore --noflush" {
		t.Errorf("calls:\n%s", got)
	}
	// other errors are not mistaken for a missing -w
	if iptNoWaitOption("iptables: Bad rule (does a matching rule exist in that chain?).") ||
		iptNoWaitOption(`iptables v1.8.9: unknown option "--hashlimit-above"`) {
		t.Error("iptNoWaitOption too greedy")
	}
}

func TestIptRefreshNeedsSets(t *testing.T) {
	f := &iptFake{sets: "secure64_ALLOW_4\nsecure64_spam_4\n"}
	b := &Iptables{exec: f.exec, v6: -1}
	err := b.Refresh(iptTestPlan(t))
	if err == nil || !strings.Contains(err.Error(), "secure64_botnet_c2_4") {
		t.Errorf("err: %v", err)
	}
	f.sets += "secure64_botnet_c2_4\nsecure64_P_udp5353_4\n"
	f.calls = nil
	if err := b.Refresh(iptTestPlan(t)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.calls, "\n"); got != "ipset list -n\nipset restore -exist" {
		t.Errorf("calls:\n%s", got)
	}
	script := f.stdin["ipset"]
	if strings.Count(script, "swap ") != 3 || strings.Contains(script, "rename") || strings.Contains(script, "P_udp") {
		t.Errorf("script:\n%s", script)
	}
}

func TestIptRemove(t *testing.T) {
	f := &iptFake{sets: "secure64_ALLOW_4\nother\nsecure64_spam_6\n"}
	deleted := map[string]int{}
	f.fail = func(name string, args []string) *iptOut {
		if name == "ip6tables" {
			return &iptOut{stderr: "ip6tables: not installed", code: -1}
		}
		if name == "iptables" && args[2] == "mangle" && args[3] == "-S" { // chain not there
			return &iptOut{stderr: "iptables: No chain/target/match by that name.", code: 1}
		}
		if name == "iptables" && args[3] == "-D" {
			if deleted[args[2]]++; deleted[args[2]] > 1 {
				return &iptOut{stderr: "iptables: Bad rule (does a matching rule exist in that chain?).", code: 1}
			}
		}
		return nil
	}
	b := &Iptables{exec: f.exec}
	if err := b.Remove(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"iptables -w -t raw -S SECURE64_RAW",
		"iptables -w -t raw -D PREROUTING -j SECURE64_RAW",
		"iptables -w -t raw -D PREROUTING -j SECURE64_RAW",
		"iptables -w -t raw -F SECURE64_RAW",
		"iptables -w -t raw -X SECURE64_RAW",
		"iptables -w -t mangle -S SECURE64_GUARD",
		"iptables -w -t filter -S SECURE64_OUT",
		"iptables -w -t filter -D OUTPUT -j SECURE64_OUT",
		"iptables -w -t filter -D OUTPUT -j SECURE64_OUT",
		"iptables -w -t filter -F SECURE64_OUT",
		"iptables -w -t filter -X SECURE64_OUT",
		"ip6tables -w -t raw -S SECURE64_RAW",
		"ip6tables -w -t mangle -S SECURE64_GUARD",
		"ip6tables -w -t filter -S SECURE64_OUT",
		"ipset list -n",
		"ipset destroy secure64_ALLOW_4",
		"ipset destroy secure64_spam_6",
	}
	if got := strings.Join(f.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s", got)
	}
}

func TestIptBackendBasics(t *testing.T) {
	var b Backend = NewIptables()
	if b.Name() != "iptables" || b.Supports(FeatHits) || b.Supports(FeatScan) {
		t.Error("name or features wrong")
	}
	if hits, err := b.TopHits(10); hits != nil || err != nil {
		t.Error("TopHits")
	}
	if banned, err := b.Banned(); len(banned) != 0 || err != nil {
		t.Error("Banned")
	}
	if err := b.Unban(netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Error("Unban")
	}
}
