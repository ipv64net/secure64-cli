// Package lists downloads the IPv64.net block lists, checks every entry and keeps them in a local cache.
package lists

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ipv64net/secure64-cli/internal/config"
	"github.com/ipv64net/secure64-cli/internal/fw"
)

// Version is set by main (User-Agent).
var Version = "dev"

const (
	defaultBase = "https://ipv64.net/blocklists/"
	defaultAPI  = "https://ipv64.net/api/v2"
	maxBody     = 64 << 20
	maxEntries  = 2_000_000
)

// SECURE64_BASE and SECURE64_API point to a test server.
func base() string { return envOr("SECURE64_BASE", defaultBase) }
func api() string  { return envOr("SECURE64_API", defaultAPI) }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Info describes a list in the menu.
type Info struct {
	ID       string
	Name     string
	DE, EN   string // one sentence for beginners
	Risk     int    // false positives: RiskVeryLow … RiskIntended
	In, Out  bool   // direction that is blocked
	Main     bool   // on the first page (the others under "more")
	NeedsKey bool   // only with an ipv64.net account (v64 Blocklist)
}

const (
	RiskVeryLow = iota
	RiskLow
	RiskMedium
	RiskIntended // hits exactly the group it describes (Tor users, a cloud, a country)
)

// V64 is the id of the v64 Blocklist from the Honeypot64 network.
const V64 = "v64"

// Catalog are the lists offered in the menu, in display order.
var Catalog = []Info{
	{ID: V64, Name: "v64 Blocklist", Main: true, In: true, NeedsKey: true, Risk: RiskLow,
		DE: "Angreifer, die das Honeypot64-Netz von IPv64.net gerade meldet. Braucht ein IPv64-Konto.",
		EN: "Attackers the Honeypot64 network of IPv64.net is reporting right now. Needs an IPv64 account."},
	{ID: "spamhaus_drop", Name: "Spamhaus DROP", Main: true, In: true, Risk: RiskVeryLow,
		DE: "Netze, die von Kriminellen kontrolliert werden. Der beste Einstieg.",
		EN: "Networks controlled by criminals. The best list to start with."},
	{ID: "firehole_l1", Name: "FireHOL Level 1", Main: true, In: true, Risk: RiskLow,
		DE: "Geprüfte Sammlung bekannter Angreifer-Netze. Guter Standard für Server.",
		EN: "Curated collection of known attacker networks. A good default for servers."},
	{ID: "blocklistde_all", Name: "blocklist.de", Main: true, In: true, Risk: RiskMedium,
		DE: "Adressen, die in den letzten 48 Stunden Server angegriffen haben (SSH, Mail, Web).",
		EN: "Addresses that attacked servers within the last 48 hours (SSH, mail, web)."},
	{ID: "et_compromised", Name: "Emerging Threats", Main: true, In: true, Risk: RiskLow,
		DE: "Bekannt gekaperte Rechner, von denen Angriffe ausgehen.",
		EN: "Known compromised hosts that attacks come from."},
	{ID: "dshield1", Name: "DShield", Main: true, In: true, Risk: RiskLow,
		DE: "Die 20 aktivsten angreifenden Netze. Nicht für kommerzielle Nutzung.",
		EN: "The 20 most active attacking networks. Not for commercial use."},
	{ID: "cins_army", Name: "CINS Army", In: true, Risk: RiskMedium,
		DE: "Bis zu 15.000 Adressen mit schlechtem Ruf.",
		EN: "Up to 15,000 addresses with a bad reputation."},
	{ID: "ipsum_l3", Name: "IPsum Level 3", In: true, Risk: RiskMedium,
		DE: "Adressen, die auf mindestens drei öffentlichen Sperrlisten stehen.",
		EN: "Addresses found on at least three public block lists."},
	{ID: "feodo", Name: "Feodo Tracker", In: true, Out: true, Risk: RiskVeryLow,
		DE: "Steuerserver von Botnetzen. Sperrt auch ausgehend, damit befallene Programme sie nicht erreichen.",
		EN: "Botnet control servers. Also blocked outgoing, so infected programs cannot reach them."},
	{ID: "doh_servers", Name: "DoH-Server", Out: true, Risk: RiskIntended,
		DE: "Öffentliche DNS-over-HTTPS-Server, nur ausgehend: Programme umgehen deinen DNS-Filter nicht mehr.",
		EN: "Public DNS-over-HTTPS servers, outgoing only: programs can no longer bypass your DNS filter."},
	{ID: "tor_exit", Name: "Tor Exit Nodes", In: true, Risk: RiskIntended,
		DE: "Sperrt Besucher, die über das Tor-Netz kommen.",
		EN: "Blocks visitors coming through the Tor network."},
	{ID: "tor_all", Name: "Tor (alle Relays)", In: true, Risk: RiskIntended,
		DE: "Alle Rechner des Tor-Netzes, nicht nur die Ausgänge.",
		EN: "All relays of the Tor network, not only the exits."},
	{ID: "ai_bots", Name: "KI-Crawler", In: true, Risk: RiskIntended,
		DE: "Offizielle Netze von KI-Crawlern (OpenAI, Perplexity, Common Crawl und andere).",
		EN: "Official networks of AI crawlers (OpenAI, Perplexity, Common Crawl and others)."},
	{ID: "aws", Name: "Amazon AWS", In: true, Risk: RiskIntended,
		DE: "Alle Netze von Amazon AWS. Sperrt auch jeden ehrlichen Dienst, der dort läuft.",
		EN: "All networks of Amazon AWS. Also blocks every honest service running there."},
	{ID: "gcp", Name: "Google Cloud", In: true, Risk: RiskIntended,
		DE: "Kundennetze von Google Cloud. Sperrt auch jeden ehrlichen Dienst, der dort läuft.",
		EN: "Customer networks of Google Cloud. Also blocks every honest service running there."},
}

// Lookup returns the catalog entry of a list. Lists not in the catalog (chosen on the command line) block incoming.
func Lookup(id string) Info {
	for _, i := range Catalog {
		if i.ID == id {
			return i
		}
	}
	return Info{ID: id, Name: id, In: true, Risk: RiskMedium}
}

// CountryID is the list id of a country ("DE" -> "c_de").
func CountryID(cc string) string { return "c_" + strings.ToLower(cc) }

var (
	reID      = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	reCountry = regexp.MustCompile(`^c_[a-z]{2}$`)
	reToken   = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
)

// Errors of the v64 Blocklist.
var (
	ErrNeedsKey    = errors.New("the v64 Blocklist needs an IPv64 API key")
	ErrBadKey      = errors.New("ipv64.net did not accept the API key")
	ErrNotEligible = errors.New("this account may not fetch the v64 Blocklist")
)

// fileURL builds the address of a list file from fixed patterns (never from downloaded data).
func fileURL(id, fam, token string) (string, error) {
	switch {
	case id == V64:
		if !reToken.MatchString(token) {
			return "", ErrNeedsKey
		}
		return base() + "live/" + token + "/ipv64_blocklist_v" + fam + "_v64.txt", nil
	case reCountry.MatchString(id):
		return base() + "countries/ipv64_blocklist_v" + fam + "_" + strings.ToUpper(id[2:]) + ".txt", nil
	case reID.MatchString(id):
		return base() + "ipv64_blocklist_v" + fam + "_" + id + ".txt", nil
	}
	return "", fmt.Errorf("invalid list id %q", id)
}

var client = &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
}}

// short reduces a network error to its cause (without the address, which may contain the list token).
func short(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return errors.New("timeout")
		}
		return ue.Err
	}
	return err
}

func get(ctx context.Context, url, etag, bearer string) (*http.Response, error) {
	if !strings.HasPrefix(url, "https://") && os.Getenv("SECURE64_BASE") == "" && os.Getenv("SECURE64_API") == "" {
		return nil, errors.New("only https is allowed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "secure64-cli/"+Version+" (+https://ipv64.net/v64_secure)")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Accept", "application/json")
	}
	return client.Do(req)
}

// Token fetches the personal list token of the account (created by ipv64.net when missing); eligible says whether
// the account may fetch the v64 Blocklist right now.
func Token(ctx context.Context, apiKey string) (token string, eligible bool, err error) {
	if strings.TrimSpace(apiKey) == "" {
		return "", false, ErrNeedsKey
	}
	resp, err := get(ctx, api()+"/honeypot/list-token", "", strings.TrimSpace(apiKey))
	if err != nil {
		return "", false, short(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", false, ErrBadKey
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("ipv64.net answered %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			Token string `json:"token"`
			Live  bool   `json:"live"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil || !reToken.MatchString(env.Data.Token) {
		return "", false, errors.New("unexpected answer from ipv64.net")
	}
	return env.Data.Token, env.Data.Live, nil
}

// meta is what the cache knows about a list.
type meta struct {
	ETag4   string    `json:"etag4,omitempty"`
	ETag6   string    `json:"etag6,omitempty"`
	Fetched time.Time `json:"fetched"`
	Count4  int       `json:"count4"`
	Count6  int       `json:"count6"`
}

func dir() string                { return filepath.Join(config.VarDir(), "lists") }
func file(id, fam string) string { return filepath.Join(dir(), id+".v"+fam) }
func metaFile(id string) string  { return filepath.Join(dir(), id+".json") }

func readMeta(id string) meta {
	var m meta
	if b, err := os.ReadFile(metaFile(id)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// Status is the cached state of a list (zero time = never downloaded).
func Status(id string) (fetched time.Time, entries int) {
	m := readMeta(id)
	return m.Fetched, m.Count4 + m.Count6
}

// never are networks no block list may contain: blocking them would cut off the local network or everything.
var never = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.168.0.0/16", "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, x := range s {
		out[i] = netip.MustParsePrefix(x)
	}
	return out
}

// Parse reads a list file: one address or network per line. It returns only entries of the wanted family that are
// safe to block; invalid counts lines that were neither an entry nor a comment.
func Parse(r io.Reader, want4 bool) (out []netip.Prefix, invalid int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		p, perr := config.ParseNet(line)
		if perr != nil {
			invalid++
			continue
		}
		if p.Addr().Is4() != want4 {
			continue
		}
		// too wide to be a real entry (a /7 would block 32 million addresses) or a reserved network
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) || reserved(p) {
			continue
		}
		out = append(out, p)
		if len(out) > maxEntries {
			return nil, invalid, errors.New("list too large")
		}
	}
	return out, invalid, sc.Err()
}

func reserved(p netip.Prefix) bool {
	for _, n := range never {
		if n.Overlaps(p) {
			return true
		}
	}
	return false
}

// Fetch downloads a list into the cache if it changed on the server. On any error the cached copy stays.
func Fetch(ctx context.Context, id, token string) (changed bool, err error) {
	if err := os.MkdirAll(dir(), 0o700); err != nil {
		return false, err
	}
	m := readMeta(id)
	for _, fam := range []string{"4", "6"} {
		etag := &m.ETag4
		count := &m.Count4
		if fam == "6" {
			etag, count = &m.ETag6, &m.Count6
		}
		if _, err := os.Stat(file(id, fam)); err != nil {
			*etag = "" // cache file gone: download again
		}
		url, err := fileURL(id, fam, token)
		if err != nil {
			return changed, err
		}
		resp, err := get(ctx, url, *etag, "")
		if err != nil {
			return changed, fmt.Errorf("ipv64.net not reachable (%v)", short(err))
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotModified:
			continue
		case id == V64 && resp.StatusCode == http.StatusForbidden:
			return changed, ErrNotEligible
		case id == V64 && resp.StatusCode == http.StatusNotFound:
			return changed, ErrNeedsKey // token unknown: fetch a new one
		case resp.StatusCode != http.StatusOK:
			return changed, fmt.Errorf("download failed: ipv64.net answered %d", resp.StatusCode)
		case rerr != nil:
			return changed, fmt.Errorf("download failed: %w", rerr)
		case len(body) > maxBody:
			return changed, errors.New("list too large")
		}
		ps, invalid, err := Parse(strings.NewReader(string(body)), fam == "4")
		if err != nil {
			return changed, err
		}
		if len(ps) == 0 && invalid > 0 {
			return changed, errors.New("download is not a block list")
		}
		ps = fw.Merge(ps)
		var b strings.Builder
		for _, p := range ps {
			b.WriteString(p.String() + "\n")
		}
		tmp := file(id, fam) + ".tmp"
		if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
			return changed, err
		}
		if err := os.Rename(tmp, file(id, fam)); err != nil {
			return changed, err
		}
		*etag, *count = resp.Header.Get("ETag"), len(ps)
		changed = true
	}
	m.Fetched = time.Now().UTC()
	b, _ := json.Marshal(m)
	if err := os.WriteFile(metaFile(id), b, 0o600); err != nil {
		return changed, err
	}
	return changed, nil
}

// Cached reports whether a list is in the cache.
func Cached(id string) bool {
	_, err4 := os.Stat(file(id, "4"))
	_, err6 := os.Stat(file(id, "6"))
	return err4 == nil && err6 == nil
}

// Load reads a list from the cache as a set for the firewall.
func Load(id string) (fw.ListSet, error) {
	if !reID.MatchString(id) {
		return fw.ListSet{}, fmt.Errorf("invalid list id %q", id)
	}
	info := Lookup(id)
	set := fw.ListSet{ID: id, In: info.In, Out: info.Out}
	for _, fam := range []string{"4", "6"} {
		f, err := os.Open(file(id, fam))
		if err != nil {
			return set, err
		}
		ps, _, err := Parse(f, fam == "4")
		f.Close()
		if err != nil {
			return set, err
		}
		if fam == "4" {
			set.V4 = fw.Merge(ps)
		} else {
			set.V6 = fw.Merge(ps)
		}
	}
	return set, nil
}

// Drop removes a list from the cache.
func Drop(id string) {
	if !reID.MatchString(id) {
		return
	}
	for _, f := range []string{file(id, "4"), file(id, "6"), metaFile(id)} {
		os.Remove(f)
	}
}

// Prune removes cached lists that are no longer chosen.
func Prune(keep []string) {
	want := map[string]bool{}
	for _, id := range keep {
		want[id] = true
	}
	files, _ := filepath.Glob(filepath.Join(dir(), "*.json"))
	for _, f := range files {
		if id := strings.TrimSuffix(filepath.Base(f), ".json"); !want[id] {
			Drop(id)
		}
	}
}

// Index is the overview ipv64.net publishes (sizes and country names); only used for display.
type Index struct {
	Lists []struct {
		ID    string `json:"id"`
		Count int    `json:"count"`
	} `json:"lists"`
	Countries []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Count int    `json:"count"`
	} `json:"countries"`
}

// Count is the size of a list according to the index (0 = unknown).
func (ix *Index) Count(id string) int {
	if ix == nil {
		return 0
	}
	for _, l := range ix.Lists {
		if l.ID == id {
			return l.Count
		}
	}
	if reCountry.MatchString(id) {
		for _, c := range ix.Countries {
			if strings.EqualFold(c.ID, id[2:]) {
				return c.Count
			}
		}
	}
	return 0
}

// Country returns name and size of a country (ok = false: unknown code).
func (ix *Index) Country(cc string) (name string, count int, ok bool) {
	if ix == nil {
		return "", 0, false
	}
	for _, c := range ix.Countries {
		if strings.EqualFold(c.ID, cc) {
			return c.Name, c.Count, true
		}
	}
	return "", 0, false
}

func indexFile() string { return filepath.Join(config.VarDir(), "index.json") }

// LoadIndex returns the index, downloading it when the cached copy is older than maxAge (nil when unavailable).
func LoadIndex(ctx context.Context, maxAge time.Duration) *Index {
	st, err := os.Stat(indexFile())
	if err != nil || time.Since(st.ModTime()) > maxAge {
		if resp, err := get(ctx, base()+"index.json", "", ""); err == nil {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			var ix Index
			if rerr == nil && resp.StatusCode == http.StatusOK && json.Unmarshal(body, &ix) == nil && len(ix.Lists) > 0 {
				_ = os.MkdirAll(config.VarDir(), 0o700)
				_ = os.WriteFile(indexFile(), body, 0o600)
				return &ix
			}
		}
	}
	b, err := os.ReadFile(indexFile())
	if err != nil {
		return nil
	}
	var ix Index
	if json.Unmarshal(b, &ix) != nil {
		return nil
	}
	return &ix
}
