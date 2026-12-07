// Package config holds the settings of Secure64 CLI (/etc/secure64/config.json, readable by root only).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Dirs can be moved with SECURE64_ETC and SECURE64_VAR (tests).
func EtcDir() string { return envOr("SECURE64_ETC", "/etc/secure64") }
func VarDir() string { return envOr("SECURE64_VAR", "/var/lib/secure64") }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func path() string     { return filepath.Join(EtcDir(), "config.json") }
func prevPath() string { return filepath.Join(EtcDir(), "config.prev.json") }

// Config is everything the user has chosen.
type Config struct {
	Version   int      `json:"version"`
	Enabled   bool     `json:"enabled"`              // protection on
	Lang      string   `json:"lang,omitempty"`       // "de" | "en", empty = from the system
	APIKey    string   `json:"api_key,omitempty"`    // ipv64.net API key (for the v64 Blocklist)
	ListToken string   `json:"list_token,omitempty"` // personal list token, fetched with the API key
	Lists     []string `json:"lists"`                // block list ids
	Countries []string `json:"countries,omitempty"`  // blocked countries (ISO code, upper case)
	Allow     []string `json:"allow,omitempty"`      // addresses and networks that are never blocked
	Basic     Basic    `json:"basic"`
	Ports     []Port   `json:"ports,omitempty"`
}

// Basic are the switches of the basic protection.
type Basic struct {
	Invalid bool `json:"invalid"` // drop packets without a connection
	SSH     bool `json:"ssh"`     // SSH brake
	Scan    bool `json:"scan"`    // port scan trap
	SYN     bool `json:"syn"`     // SYN flood limit
	Ping    bool `json:"ping"`    // answer ping
}

// Port is a closed or restricted port.
type Port struct {
	Proto string   `json:"proto"` // tcp | udp
	Port  uint16   `json:"port"`
	Mode  string   `json:"mode"` // closed | restricted
	Allow []string `json:"allow,omitempty"`
}

// Recommended is the starting point for beginners: two lists with very few false positives and the basic protection.
func Recommended() *Config {
	return &Config{Version: 1, Lists: []string{"spamhaus_drop", "firehole_l1"},
		Basic: Basic{Invalid: true, SSH: true, Scan: true, SYN: true, Ping: true}}
}

// Load reads the settings; exists = false when there is no file yet (then the recommended settings, not enabled).
func Load() (c *Config, exists bool, err error) {
	b, err := os.ReadFile(path())
	if errors.Is(err, os.ErrNotExist) {
		return Recommended(), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	c = &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, true, fmt.Errorf("%s: %w", path(), err)
	}
	c.Normalize()
	return c, true, nil
}

var (
	reList    = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	reCountry = regexp.MustCompile(`^[A-Z]{2}$`)
)

// Normalize drops everything invalid and sorts, so a file edited by hand cannot inject anything.
func (c *Config) Normalize() {
	c.Version = 1
	c.Lists = uniq(c.Lists, func(s string) (string, bool) {
		s = strings.ToLower(strings.TrimSpace(s))
		return s, reList.MatchString(s)
	})
	c.Countries = uniq(c.Countries, func(s string) (string, bool) {
		s = strings.ToUpper(strings.TrimSpace(s))
		return s, reCountry.MatchString(s)
	})
	c.Allow = uniq(c.Allow, func(s string) (string, bool) { p, err := ParseNet(s); return netText(p), err == nil })
	seen := map[string]bool{}
	var ports []Port
	for _, p := range c.Ports {
		k := fmt.Sprintf("%s/%d", p.Proto, p.Port)
		if (p.Proto != "tcp" && p.Proto != "udp") || p.Port == 0 || (p.Mode != "closed" && p.Mode != "restricted") || seen[k] {
			continue
		}
		seen[k] = true
		p.Allow = uniq(p.Allow, func(s string) (string, bool) { n, err := ParseNet(s); return netText(n), err == nil })
		if p.Mode == "closed" {
			p.Allow = nil
		}
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Port != ports[j].Port {
			return ports[i].Port < ports[j].Port
		}
		return ports[i].Proto < ports[j].Proto
	})
	c.Ports = ports
}

func uniq(in []string, norm func(string) (string, bool)) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		v, ok := norm(s)
		if !ok || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// ParseNet reads an address or a network ("203.0.113.5", "10.0.0.0/8", "2001:db8::/32").
func ParseNet(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, errors.New("zone not allowed")
		}
		return netip.PrefixFrom(p.Addr().Unmap(), unmapBits(p)).Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, errors.New("zone not allowed")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}

func netText(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

// Nets parses a list of saved addresses (invalid ones are skipped).
func Nets(in []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range in {
		if p, err := ParseNet(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Save writes the settings (0600, replaced in one step).
func (c *Config) Save() error {
	c.Normalize()
	return writeFile(path(), c)
}

func writeFile(p string, c *Config) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// SavePrev keeps the settings that were active before a change (for the automatic rollback).
func SavePrev(c *Config) error { return writeFile(prevPath(), c) }

// LoadPrev returns the settings kept by SavePrev.
func LoadPrev() (*Config, error) {
	b, err := os.ReadFile(prevPath())
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	c.Normalize()
	return c, nil
}

// Clone copies the settings.
func (c *Config) Clone() *Config {
	b, _ := json.Marshal(c)
	n := &Config{}
	_ = json.Unmarshal(b, n)
	return n
}

// HasList reports whether a list is chosen.
func (c *Config) HasList(id string) bool {
	for _, l := range c.Lists {
		if l == id {
			return true
		}
	}
	return false
}

// ToggleList switches a list on or off.
func (c *Config) ToggleList(id string, on bool) {
	var out []string
	for _, l := range c.Lists {
		if l != id {
			out = append(out, l)
		}
	}
	if on {
		out = append(out, id)
	}
	c.Lists = out
	c.Normalize()
}

// PortRule returns the rule of a port (nil = open).
func (c *Config) PortRule(proto string, port uint16) *Port {
	for i := range c.Ports {
		if c.Ports[i].Proto == proto && c.Ports[i].Port == port {
			return &c.Ports[i]
		}
	}
	return nil
}

// SetPort sets the mode of a port; mode "" opens it (no rule).
func (c *Config) SetPort(proto string, port uint16, mode string, allow []string) {
	var out []Port
	for _, p := range c.Ports {
		if p.Proto != proto || p.Port != port {
			out = append(out, p)
		}
	}
	if mode != "" {
		out = append(out, Port{Proto: proto, Port: port, Mode: mode, Allow: allow})
	}
	c.Ports = out
	c.Normalize()
}
