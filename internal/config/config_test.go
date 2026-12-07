package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECURE64_ETC", dir)
	c, exists, err := Load()
	if err != nil || exists || c.Enabled || len(c.Lists) != 2 {
		t.Fatalf("fresh: %+v %v %v", c, exists, err)
	}
	c.Lists = []string{"V64", "x; rm", "spamhaus_drop", "v64"}
	c.Countries = []string{"de", "XYZ", "cn"}
	c.Allow = []string{"203.0.113.5/32", "10.0.0.5/8", "nonsense", "::ffff:1.2.3.4", "fe80::1%eth0"}
	c.Ports = []Port{{Proto: "tcp", Port: 8080, Mode: "closed", Allow: []string{"1.1.1.1"}}, {Proto: "tcp", Port: 8080, Mode: "closed"},
		{Proto: "icmp", Port: 1, Mode: "closed"}, {Proto: "udp", Port: 53, Mode: "restricted", Allow: []string{"10.0.0.0/8", "bad"}}}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "config.json"))
	if st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("mode %v", st.Mode())
	}
	c, exists, err = Load()
	if err != nil || !exists {
		t.Fatal(err)
	}
	if len(c.Lists) != 2 || c.Lists[1] != "v64" || len(c.Countries) != 2 || c.Countries[0] != "CN" {
		t.Fatalf("lists: %v %v", c.Lists, c.Countries)
	}
	if len(c.Allow) != 3 || c.Allow[0] != "1.2.3.4" || c.Allow[1] != "10.0.0.0/8" || c.Allow[2] != "203.0.113.5" {
		t.Fatalf("allow: %v", c.Allow)
	}
	if len(c.Ports) != 2 || c.Ports[0].Port != 53 || len(c.Ports[0].Allow) != 1 || c.Ports[1].Allow != nil {
		t.Fatalf("ports: %+v", c.Ports)
	}
	c.SetPort("tcp", 8080, "", nil)
	c.ToggleList("v64", false)
	if c.PortRule("tcp", 8080) != nil || c.HasList("v64") || c.PortRule("udp", 53) == nil {
		t.Fatal("set/toggle")
	}
}
