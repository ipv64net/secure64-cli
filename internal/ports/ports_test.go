package ports

import (
	"os"
	"path/filepath"
	"testing"
)

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   110        0 2222 1 0000000000000000 100 0 0 10 0
   2: 0A00000A:0016 0571A8C0:D431 01 00000000:00000000 02:000A1B2C 00000000     0        0 3333 3 0000000000000000 20 4 30 10 -1
   3: 0A00000A:01BB 08080808:D431 01 00000000:00000000 02:000A1B2C 00000000     0        0 4444 3 0000000000000000 20 4 30 10 -1
`
const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   110        0 6666 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000A00000A:0016 0000000000000000FFFF0000090571A8C0:C001 01 00000000:00000000 02:000A1B2C 00000000     0        0 7777 3 0000000000000000 20 4 30 10 -1
   3: B80D0120000000000000000001000000:0016 B80D0120000000000000000002000000:C002 01 00000000:00000000 02:000A1B2C 00000000     0        0 8888 3 0000000000000000 20 4 30 10 -1
`
const udp4 = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  100: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9999 2 0000000000000000 0
  101: 0A00000A:D000 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 9998 2 0000000000000000 0
`

func TestListening(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "net"), 0o755)
	os.WriteFile(filepath.Join(dir, "net/tcp"), []byte(tcp4), 0o644)
	os.WriteFile(filepath.Join(dir, "net/tcp6"), []byte(tcp6), 0o644)
	os.WriteFile(filepath.Join(dir, "net/udp"), []byte(udp4), 0o644)
	procRoot = dir
	defer func() { procRoot = "/proc" }()
	t.Setenv("PATH", "") // no docker
	t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 10.0.0.10 22")
	ls := Listening()
	got := ""
	for _, l := range ls {
		got += l.Proto + "/" + itoa(int(l.Port))
		if l.Local {
			got += "L"
		}
		got += " "
	}
	if got != "tcp/22 udp/68 tcp/80 tcp/3306L " {
		t.Fatalf("listening: %q", got)
	}
	peers := SSHPeers([]uint16{22})
	s := ""
	for _, a := range peers {
		s += a.String() + " "
	}
	if s != "192.168.113.5 203.0.113.9 2001:db8::2 " {
		t.Fatalf("ssh peers: %q", s)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestDockerPS(t *testing.T) {
	ls := parseDockerPS("web\t0.0.0.0:8080->80/tcp, [::]:8080->80/tcp\ndb\t127.0.0.1:5432->5432/tcp\nrange\t0.0.0.0:7000-7002->7000-7002/udp\nnone\t\n")
	if len(ls) != 6 || ls[0].Docker != "web" || ls[0].Port != 8080 || ls[0].Local || !ls[2].Local || ls[5].Port != 7002 || ls[5].Proto != "udp" {
		t.Fatalf("docker: %+v", ls)
	}
}
