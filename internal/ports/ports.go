// Package ports finds out which ports of this host are listening and who else filters traffic (ufw, firewalld,
// Docker). It only reads /proc and asks tools that are present; nothing is changed.
package ports

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Listener is a listening port.
type Listener struct {
	Proto   string // tcp | udp
	Port    uint16
	Process string // name of the program ("" = unknown)
	Local   bool   // only bound to loopback: not reachable from outside
	Docker  string // name of the container that publishes the port
}

// Root of the proc file system (tests).
var procRoot = "/proc"

// Listening returns the listening ports, sorted; a port open on several addresses appears once.
func Listening() []Listener {
	type key struct {
		proto string
		port  uint16
	}
	found := map[key]*Listener{}
	inodes := map[string]key{}
	add := func(proto string, port uint16, local bool, inode string) {
		k := key{proto, port}
		l := found[k]
		if l == nil {
			l = &Listener{Proto: proto, Port: port, Local: true}
			found[k] = l
		}
		if !local {
			l.Local = false
		}
		if inode != "" && inode != "0" {
			inodes[inode] = k
		}
	}
	for _, f := range []struct{ file, proto string }{{"net/tcp", "tcp"}, {"net/tcp6", "tcp"}, {"net/udp", "udp"}, {"net/udp6", "udp"}} {
		fh, err := os.Open(filepath.Join(procRoot, f.file))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Scan() // header
		for sc.Scan() {
			port, local, inode, ok := parseProcLine(sc.Text(), f.proto)
			if ok {
				add(f.proto, port, local, inode)
			}
		}
		fh.Close()
	}
	// which process owns the sockets
	if len(inodes) > 0 {
		pids, _ := filepath.Glob(filepath.Join(procRoot, "[0-9]*"))
		for _, pd := range pids {
			fds, err := os.ReadDir(filepath.Join(pd, "fd"))
			if err != nil {
				continue
			}
			name := ""
			for _, fd := range fds {
				link, err := os.Readlink(filepath.Join(pd, "fd", fd.Name()))
				if err != nil || !strings.HasPrefix(link, "socket:[") {
					continue
				}
				k, ok := inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")]
				if !ok || found[k].Process != "" {
					continue
				}
				if name == "" {
					b, _ := os.ReadFile(filepath.Join(pd, "comm"))
					name = strings.TrimSpace(string(b))
				}
				found[k].Process = name
			}
		}
	}
	for _, d := range dockerPorts() {
		k := key{d.Proto, d.Port}
		if l := found[k]; l != nil {
			l.Docker = d.Docker
			l.Local = l.Local && d.Local
		} else {
			c := d
			found[k] = &c
		}
	}
	out := make([]Listener, 0, len(found))
	for _, l := range found {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

// parseProcLine reads a line of /proc/net/tcp[6] or udp[6]: listening TCP sockets and bound UDP sockets.
func parseProcLine(line, proto string) (port uint16, local bool, inode string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 10 {
		return 0, false, "", false
	}
	if proto == "tcp" && f[3] != "0A" { // TCP_LISTEN
		return 0, false, "", false
	}
	if proto == "udp" && !strings.HasSuffix(f[2], ":0000") { // connected UDP socket (client)
		return 0, false, "", false
	}
	i := strings.LastIndexByte(f[1], ':')
	if i < 0 {
		return 0, false, "", false
	}
	p, err := strconv.ParseUint(f[1][i+1:], 16, 16)
	if err != nil || p == 0 {
		return 0, false, "", false
	}
	return uint16(p), procLoopback(f[1][:i]), f[9], true
}

// procAddr decodes an address in the notation of /proc/net (hex, 32-bit words in the byte order of little-endian
// machines, which is what practically every Linux system this tool runs on is).
func procAddr(h string) (netip.Addr, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, false
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), ok
}

func procLoopback(h string) bool {
	a, ok := procAddr(h)
	return ok && a.IsLoopback()
}

// SSHPeers are the addresses that are connected to the SSH server right now (the user's own address among them).
// They are read from the environment of an SSH session and from the established connections to the SSH ports.
func SSHPeers(sshPorts []uint16) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) {
		a = a.Unmap()
		if a.IsValid() && !a.IsLoopback() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, env := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(os.Getenv(env)); len(f) > 0 {
			if a, err := netip.ParseAddr(f[0]); err == nil {
				add(a)
			}
		}
	}
	isSSH := map[uint16]bool{}
	for _, p := range sshPorts {
		isSSH[p] = true
	}
	for _, file := range []string{"net/tcp", "net/tcp6"} {
		fh, err := os.Open(filepath.Join(procRoot, file))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Scan()
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 4 || f[3] != "01" { // TCP_ESTABLISHED
				continue
			}
			li, ri := strings.LastIndexByte(f[1], ':'), strings.LastIndexByte(f[2], ':')
			if li < 0 || ri < 0 {
				continue
			}
			lp, err := strconv.ParseUint(f[1][li+1:], 16, 16)
			if err != nil || !isSSH[uint16(lp)] {
				continue
			}
			if a, ok := procAddr(f[2][:ri]); ok {
				add(a)
			}
		}
		fh.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

var reDockerPort = regexp.MustCompile(`(\S+):(\d+)(?:-(\d+))?->\d+(?:-\d+)?/(tcp|udp)`)

// dockerPorts lists ports published by Docker containers ("docker ps"); empty without Docker.
func dockerPorts() []Listener {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil
	}
	out, err := exec.Command("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}").Output()
	if err != nil {
		return nil
	}
	return parseDockerPS(string(out))
}

func parseDockerPS(text string) []Listener {
	var res []Listener
	for _, line := range strings.Split(text, "\n") {
		name, portsText, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		for _, m := range reDockerPort.FindAllStringSubmatch(portsText, -1) {
			from, _ := strconv.Atoi(m[2])
			to := from
			if m[3] != "" {
				to, _ = strconv.Atoi(m[3])
			}
			host := strings.Trim(m[1], "[]")
			a, err := netip.ParseAddr(host)
			local := err == nil && a.IsLoopback()
			for p := from; p <= to && p <= 65535 && p-from < 4096; p++ {
				res = append(res, Listener{Proto: m[4], Port: uint16(p), Docker: name, Local: local})
			}
		}
	}
	return res
}

// SSHPorts are the ports the SSH server listens on (22 when none is found).
func SSHPorts(ls []Listener) []uint16 {
	var out []uint16
	for _, l := range ls {
		if l.Proto == "tcp" && (l.Process == "sshd" || l.Process == "dropbear") {
			out = append(out, l.Port)
		}
	}
	if len(out) == 0 {
		return []uint16{22}
	}
	return out
}

// Others are other programs that filter traffic on this host.
type Others struct {
	UFW       bool // ufw is active
	Firewalld bool // firewalld is running
	Docker    bool // Docker is installed
}

// Detect looks for other firewalls.
func Detect() Others {
	var o Others
	if out, err := exec.Command("ufw", "status").Output(); err == nil {
		o.UFW = strings.Contains(string(out), "Status: active") || strings.Contains(string(out), "Status: Aktiv")
	}
	if out, err := exec.Command("firewall-cmd", "--state").Output(); err == nil {
		o.Firewalld = strings.TrimSpace(string(out)) == "running"
	}
	_, err := exec.LookPath("docker")
	o.Docker = err == nil
	return o
}
