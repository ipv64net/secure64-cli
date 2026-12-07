package fw

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// nftables backend: one table "inet secure64" that is replaced in a single transaction.
//
//	chain raw    prerouting, before connection tracking: allow list, block lists (also forwarded traffic, Docker)
//	chain guard  prerouting, after connection tracking, only traffic addressed to this host: basic protection, ports
//	chain out    output: outgoing block lists, port scan trap (sees the resets this host sends for closed ports)
//	chain blocked, trap: helpers
const (
	nftTable   = "secure64"
	nftPrioRaw = -350 // before Docker's raw table (-300) and connection tracking (-200)
	nftPrioGrd = -150 // after connection tracking, before destination NAT (-100): published Docker ports included
)

// nftCaps are optional kernel/nft features; Apply finds out which ones work.
type nftCaps struct {
	hits bool // per-source counters of blocked addresses
	dyn  bool // dynamic sets with limits (SSH brake, SYN limit, port scan trap)
}

// Nft is the nftables backend.
type Nft struct {
	caps   nftCaps
	probed bool
}

// NewNft returns the nftables backend.
func NewNft() *Nft { return &Nft{caps: nftCaps{hits: true, dyn: true}} }

func (n *Nft) Name() string { return "nftables" }

// NftAvailable reports whether nft exists and the kernel accepts what the rule set needs at least.
func NftAvailable() bool {
	if _, err := exec.LookPath("nft"); err != nil {
		return false
	}
	probe := "table inet secure64_probe {\n\tchain c {\n\t\ttype filter hook prerouting priority -150; policy accept;\n" +
		"\t\tfib daddr type != local accept\n\t\tct state invalid drop\n\t}\n}\n"
	_, err := nftFile(probe, true)
	return err == nil
}

// nftRun runs nft with arguments (never through a shell).
func nftRun(args ...string) (string, error) {
	cmd := exec.Command("nft", args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 600 {
			msg = msg[:600] + " …"
		}
		return out.String(), fmt.Errorf("nft: %s", firstNonEmpty(msg, err.Error()))
	}
	return out.String(), nil
}

// nftFile loads a rule set from a temporary file (0600); check = only validate.
func nftFile(text string, check bool) (string, error) {
	f, err := os.CreateTemp("", "secure64-*.nft")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if check {
		return nftRun("-c", "-f", f.Name())
	}
	return nftRun("-f", f.Name())
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

var reListID = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// checkPlan refuses anything that must not reach the rule text.
func checkPlan(p *Plan) error {
	seen := map[string]bool{}
	for _, l := range p.Lists {
		if !reListID.MatchString(l.ID) {
			return fmt.Errorf("invalid list id %q", l.ID)
		}
		if seen[l.ID] {
			return fmt.Errorf("list %q twice", l.ID)
		}
		seen[l.ID] = true
	}
	for _, r := range p.Ports {
		if (r.Proto != "tcp" && r.Proto != "udp") || r.Port == 0 {
			return fmt.Errorf("invalid port rule %s/%d", r.Proto, r.Port)
		}
		if r.Mode != ModeClosed && r.Mode != ModeRestricted {
			return fmt.Errorf("invalid port mode %q", r.Mode)
		}
	}
	return nil
}

// Apply replaces the table; optional features the system refuses are left out (warning).
func (n *Nft) Apply(p *Plan) ([]string, error) {
	if err := checkPlan(p); err != nil {
		return nil, err
	}
	tries := []nftCaps{n.caps}
	if !n.probed {
		tries = []nftCaps{{true, true}, {false, true}, {true, false}, {false, false}}
	}
	var last error
	for _, c := range tries {
		if _, err := nftFile(nftRuleset(p, c), false); err != nil {
			last = err
			continue
		}
		n.caps, n.probed = c, true
		var warn []string
		if !c.hits {
			warn = append(warn, "this system cannot count blocked addresses (no top list)")
		}
		if !c.dyn && (p.Basic.SSH || p.Basic.SYN || p.Basic.Scan) {
			warn = append(warn, "this system cannot limit connections per address (SSH brake, SYN limit and port scan trap are off)")
		}
		return warn, nil
	}
	return nil, last
}

// elements writes "elements = { ... }" (nothing for an empty list).
func elements(b *strings.Builder, indent string, ps []netip.Prefix) {
	if len(ps) == 0 {
		return
	}
	b.WriteString(indent + "elements = { ")
	for i, p := range ps {
		if i > 0 {
			if i%8 == 0 {
				b.WriteString(",\n" + indent + "\t")
			} else {
				b.WriteString(", ")
			}
		}
		b.WriteString(prefixText(p))
	}
	b.WriteString(" }\n")
}

// prefixText writes single addresses without length.
func prefixText(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

func setBlock(b *strings.Builder, name, typ string, ps []netip.Prefix) {
	b.WriteString("\tset " + name + " {\n\t\ttype " + typ + "\n\t\tflags interval\n")
	elements(b, "\t\t", ps)
	b.WriteString("\t}\n")
}

func dynSet(b *strings.Builder, name, typ string, size int, timeout string) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tsize %d\n\t\tflags dynamic,timeout\n\t\ttimeout %s\n\t}\n", name, typ, size, timeout)
}

func inline(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = prefixText(p)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func portList(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// nftRuleset is the complete text for "nft -f": create the table if missing, delete it, build it new - one transaction.
func nftRuleset(p *Plan, c nftCaps) string {
	var b strings.Builder
	a4, a6 := Split(p.Allow)
	a4, a6 = Merge(a4), Merge(a6)
	bs := p.Basic
	ssh := bs.SSH && c.dyn && len(bs.SSHPorts) > 0
	syn := bs.SYN && c.dyn
	scan := bs.Scan && c.dyn
	var closedTCP, closedUDP []uint16
	for _, r := range p.Ports {
		if r.Mode == ModeClosed {
			if r.Proto == "tcp" {
				closedTCP = append(closedTCP, r.Port)
			} else {
				closedUDP = append(closedUDP, r.Port)
			}
		}
	}
	guard := bs.Invalid || bs.NoPing || ssh || syn || scan || len(p.Ports) > 0
	out := scan
	for _, l := range p.Lists {
		out = out || l.Out
	}

	b.WriteString("table inet " + nftTable + "\ndelete table inet " + nftTable + "\ntable inet " + nftTable + " {\n")
	setBlock(&b, "allow4", "ipv4_addr", a4)
	setBlock(&b, "allow6", "ipv6_addr", a6)
	for _, l := range p.Lists {
		setBlock(&b, "bl4_"+l.ID, "ipv4_addr", l.V4)
		setBlock(&b, "bl6_"+l.ID, "ipv6_addr", l.V6)
	}
	if c.hits {
		dynSet(&b, "hits4", "ipv4_addr", HitsSize, "1d")
		dynSet(&b, "hits6", "ipv6_addr", HitsSize, "1d")
	}
	if ssh {
		dynSet(&b, "ssh4", "ipv4_addr", 65535, "2m")
		dynSet(&b, "ssh6", "ipv6_addr", 65535, "2m")
	}
	if syn {
		dynSet(&b, "syn4", "ipv4_addr", 65535, "1m")
		dynSet(&b, "syn6", "ipv6_addr", 65535, "1m")
	}
	if scan {
		dynSet(&b, "scan4", "ipv4_addr", 65535, "2m")
		dynSet(&b, "scan6", "ipv6_addr", 65535, "2m")
		dynSet(&b, "sp4", "ipv4_addr . inet_service", 65535, "2m") // source and closed port already counted
		dynSet(&b, "sp6", "ipv6_addr . inet_service", 65535, "2m")
		dynSet(&b, "ban4", "ipv4_addr", 65535, strconv.Itoa(BanSeconds)+"s")
		dynSet(&b, "ban6", "ipv6_addr", 65535, strconv.Itoa(BanSeconds)+"s")
	}

	// block lists
	fmt.Fprintf(&b, "\tchain raw {\n\t\ttype filter hook prerouting priority %d; policy accept;\n", nftPrioRaw)
	b.WriteString("\t\tiif \"lo\" accept\n\t\tip saddr @allow4 accept\n\t\tip6 saddr @allow6 accept\n")
	verdict := "drop"
	if c.hits {
		verdict = "goto blocked"
	}
	for _, l := range p.Lists {
		if !l.In {
			continue
		}
		fmt.Fprintf(&b, "\t\tip saddr @bl4_%s counter %s comment \"%s\"\n", l.ID, verdict, KeyList(l.ID, false))
		fmt.Fprintf(&b, "\t\tip6 saddr @bl6_%s counter %s comment \"%s\"\n", l.ID, verdict, KeyList(l.ID, false))
	}
	b.WriteString("\t}\n")
	if c.hits {
		// a full set only skips the counting, the packet is dropped anyway
		b.WriteString("\tchain blocked {\n\t\tupdate @hits4 { ip saddr counter }\n\t\tupdate @hits6 { ip6 saddr counter }\n\t\tdrop\n\t}\n")
	}

	if scan {
		// Port scan trap: every closed port counts once per source (sp4/sp6), so a client that keeps retrying one
		// port is no scan. More than ScanPerMinute different ports per minute: banned for BanSeconds.
		// trap: packets to ports closed by secure64; trapout: resets this host sends for ports nobody listens on.
		priv4, priv6 := "{ "+strings.Join(Private4, ", ")+" }", "{ "+strings.Join(Private6, ", ")+" }"
		trap := func(name, dir, port string) {
			fmt.Fprintf(&b, "\tchain %s {\n\t\tip %saddr %s return\n\t\tip6 %saddr %s return\n", name, dir, priv4, dir, priv6)
			for _, v := range []string{"", "6"} {
				n := map[string]string{"": "4", "6": "6"}[v]
				for _, proto := range []string{"tcp", "udp"} {
					if name == "trapout" && proto == "udp" {
						continue
					}
					fmt.Fprintf(&b, "\t\tip%s %saddr . %s %s @sp%s return\n", v, dir, proto, port, n)
					fmt.Fprintf(&b, "\t\tadd @sp%s { ip%s %saddr . %s %s } add @scan%s { ip%s %saddr limit rate over %d/minute burst %d packets } add @ban%s { ip%s %saddr } counter comment \"%s\"\n",
						n, v, dir, proto, port, n, v, dir, ScanPerMinute, ScanPerMinute, n, v, dir, KeyScan)
				}
			}
			b.WriteString("\t}\n")
		}
		trap("trap", "s", "dport")
		trap("trapout", "d", "sport")
	}

	// basic protection and ports, only for traffic addressed to this host
	if guard {
		fmt.Fprintf(&b, "\tchain guard {\n\t\ttype filter hook prerouting priority %d; policy accept;\n", nftPrioGrd)
		b.WriteString("\t\tiif \"lo\" accept\n\t\tip saddr @allow4 accept\n\t\tip6 saddr @allow6 accept\n\t\tfib daddr type != local accept\n")
		if scan {
			fmt.Fprintf(&b, "\t\tip saddr @ban4 counter drop comment \"%s\"\n\t\tip6 saddr @ban6 counter drop comment \"%s\"\n", KeyBan, KeyBan)
		}
		if bs.Invalid {
			fmt.Fprintf(&b, "\t\tct state invalid counter drop comment \"%s\"\n", KeyInvalid)
		}
		b.WriteString("\t\tct state established,related accept\n")
		if bs.NoPing {
			fmt.Fprintf(&b, "\t\ticmp type echo-request counter drop comment \"%s\"\n\t\ticmpv6 type echo-request counter drop comment \"%s\"\n", KeyPing, KeyPing)
		}
		if ssh {
			for _, v := range []string{"4", "6"} {
				fmt.Fprintf(&b, "\t\ttcp dport %s ct state new add @ssh%s { ip%s saddr limit rate over %d/minute burst %d packets } counter drop comment \"%s\"\n",
					portList(bs.SSHPorts), v, map[string]string{"4": "", "6": "6"}[v], SSHPerMinute, SSHPerMinute, KeySSH)
			}
		}
		if syn {
			for _, v := range []string{"4", "6"} {
				fmt.Fprintf(&b, "\t\ttcp flags & (fin|syn|rst|ack) == syn add @syn%s { ip%s saddr limit rate over %d/second burst %d packets } counter drop comment \"%s\"\n",
					v, map[string]string{"4": "", "6": "6"}[v], SYNPerSecond, SYNBurst, KeySYN)
			}
		}
		if scan && len(closedTCP) > 0 {
			fmt.Fprintf(&b, "\t\ttcp dport %s jump trap\n", portList(closedTCP))
		}
		if scan && len(closedUDP) > 0 {
			fmt.Fprintf(&b, "\t\tudp dport %s jump trap\n", portList(closedUDP))
		}
		for _, r := range p.Ports {
			key := KeyPort(r.Proto, r.Port)
			if r.Mode == ModeClosed {
				fmt.Fprintf(&b, "\t\t%s dport %d counter drop comment \"%s\"\n", r.Proto, r.Port, key)
				continue
			}
			r4, r6 := Split(r.Allow)
			r4, r6 = Merge(r4), Merge(r6)
			if len(r4) > 0 {
				fmt.Fprintf(&b, "\t\t%s dport %d ip saddr != %s counter drop comment \"%s\"\n", r.Proto, r.Port, inline(r4), key)
			} else {
				fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 %s dport %d counter drop comment \"%s\"\n", r.Proto, r.Port, key)
			}
			if len(r6) > 0 {
				fmt.Fprintf(&b, "\t\t%s dport %d ip6 saddr != %s counter drop comment \"%s\"\n", r.Proto, r.Port, inline(r6), key)
			} else {
				fmt.Fprintf(&b, "\t\tmeta nfproto ipv6 %s dport %d counter drop comment \"%s\"\n", r.Proto, r.Port, key)
			}
		}
		b.WriteString("\t}\n")
	}

	if out {
		b.WriteString("\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n")
		b.WriteString("\t\toif \"lo\" accept\n\t\tip daddr @allow4 accept\n\t\tip6 daddr @allow6 accept\n")
		if scan {
			// the kernel answers a connection attempt to a closed port with RST+ACK and sequence number 0
			b.WriteString("\t\ttcp flags & (fin|syn|rst|ack) == rst|ack tcp sequence 0 jump trapout\n")
		}
		for _, l := range p.Lists {
			if !l.Out {
				continue
			}
			fmt.Fprintf(&b, "\t\tip daddr @bl4_%s counter reject comment \"%s\"\n", l.ID, KeyList(l.ID, true))
			fmt.Fprintf(&b, "\t\tip6 daddr @bl6_%s counter reject comment \"%s\"\n", l.ID, KeyList(l.ID, true))
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// nftRefresh is the text that replaces only the contents of the allow list and the block lists.
func nftRefresh(p *Plan) string {
	var b strings.Builder
	one := func(name string, ps []netip.Prefix) {
		fmt.Fprintf(&b, "flush set inet %s %s\n", nftTable, name)
		if len(ps) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s {\n", nftTable, name)
			for i, p := range ps {
				sep := ","
				if i == len(ps)-1 {
					sep = ""
				}
				b.WriteString("\t" + prefixText(p) + sep + "\n")
			}
			b.WriteString("}\n")
		}
	}
	a4, a6 := Split(p.Allow)
	one("allow4", Merge(a4))
	one("allow6", Merge(a6))
	for _, l := range p.Lists {
		one("bl4_"+l.ID, l.V4)
		one("bl6_"+l.ID, l.V6)
	}
	return b.String()
}

func (n *Nft) Refresh(p *Plan) error {
	if err := checkPlan(p); err != nil {
		return err
	}
	_, err := nftFile(nftRefresh(p), false)
	return err
}

func (n *Nft) Remove() error {
	if !n.Active() {
		return nil
	}
	_, err := nftRun("delete", "table", "inet", nftTable)
	return err
}

func (n *Nft) Active() bool {
	_, err := nftRun("list", "chain", "inet", nftTable, "raw")
	return err == nil
}

// Supports reports optional features; exact only after the first Apply or a look at the loaded table.
func (n *Nft) Supports(feature string) bool {
	n.detect()
	switch feature {
	case FeatHits:
		return n.caps.hits
	case FeatScan:
		return n.caps.dyn
	}
	return false
}

// detect reads from the loaded table which optional parts were possible (another process may have built it).
func (n *Nft) detect() {
	if n.probed {
		return
	}
	if !n.Active() {
		return
	}
	_, err := nftRun("list", "chain", "inet", nftTable, "blocked")
	n.caps.hits = err == nil
}

var (
	reCounter = regexp.MustCompile(`counter packets (\d+) bytes (\d+)`)
	reComment = regexp.MustCompile(`comment "([^"]+)"`)
)

// parseCounters adds the counters of all rules with a comment (listing of one chain).
func parseCounters(text string, into map[string]Counter) {
	for _, line := range strings.Split(text, "\n") {
		c := reCounter.FindStringSubmatch(line)
		k := reComment.FindStringSubmatch(line)
		if c == nil || k == nil {
			continue
		}
		pk, _ := strconv.ParseUint(c[1], 10, 64)
		by, _ := strconv.ParseUint(c[2], 10, 64)
		cur := into[k[1]]
		cur.Packets += pk
		cur.Bytes += by
		into[k[1]] = cur
	}
}

func (n *Nft) Counters() (map[string]Counter, error) {
	out := map[string]Counter{}
	if !n.Active() {
		return out, nil
	}
	for _, ch := range []string{"raw", "guard", "out", "trap", "trapout"} {
		text, err := nftRun("list", "chain", "inet", nftTable, ch)
		if err != nil {
			continue // chain not part of this rule set
		}
		parseCounters(text, out)
	}
	return out, nil
}

// parseElements reads the elements of a listed set: address and, if present, its counter.
func parseElements(text string) []Hit {
	i := strings.Index(text, "elements = {")
	if i < 0 {
		return nil
	}
	text = text[i+len("elements = {"):]
	if j := strings.Index(text, "}"); j >= 0 {
		text = text[:j]
	}
	var out []Hit
	for _, el := range strings.Split(text, ",") {
		f := strings.Fields(el)
		if len(f) == 0 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		h := Hit{Addr: a}
		if c := reCounter.FindStringSubmatch(el); c != nil {
			h.Packets, _ = strconv.ParseUint(c[1], 10, 64)
			h.Bytes, _ = strconv.ParseUint(c[2], 10, 64)
		}
		out = append(out, h)
	}
	return out
}

func (n *Nft) listSet(name string) []Hit {
	text, err := nftRun("list", "set", "inet", nftTable, name)
	if err != nil {
		return nil
	}
	return parseElements(text)
}

func (n *Nft) TopHits(max int) ([]Hit, error) {
	if !n.Supports(FeatHits) {
		return nil, nil
	}
	hits := append(n.listSet("hits4"), n.listSet("hits6")...)
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Packets != hits[j].Packets {
			return hits[i].Packets > hits[j].Packets
		}
		return hits[i].Addr.Compare(hits[j].Addr) < 0
	})
	if len(hits) > max {
		hits = hits[:max]
	}
	return hits, nil
}

func (n *Nft) Banned() ([]netip.Addr, error) {
	var out []netip.Addr
	for _, h := range append(n.listSet("ban4"), n.listSet("ban6")...) {
		out = append(out, h.Addr)
	}
	return out, nil
}

func (n *Nft) Unban(a netip.Addr) error {
	set := "ban4"
	if a.Is6() && !a.Is4In6() {
		set = "ban6"
	}
	a = a.Unmap()
	if _, err := nftRun("delete", "element", "inet", nftTable, set, "{ "+a.String()+" }"); err != nil {
		return errors.New("address is not banned")
	}
	return nil
}
