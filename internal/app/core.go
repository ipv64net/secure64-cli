// Package app is the logic of Secure64 CLI: it turns the settings into firewall rules, keeps the lists fresh and
// takes a change back when it is not confirmed. The menu (menu.go) and the commands (cli.go) both use it.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/secure64-cli/internal/config"
	"github.com/ipv64net/secure64-cli/internal/fw"
	"github.com/ipv64net/secure64-cli/internal/lists"
	"github.com/ipv64net/secure64-cli/internal/ports"
	"github.com/ipv64net/secure64-cli/internal/stats"
	"github.com/ipv64net/secure64-cli/internal/sys"
)

// ConfirmSeconds is how long a change waits for its confirmation before it is taken back
// (SECURE64_CONFIRM_SECONDS changes it, 5 to 600).
var ConfirmSeconds = confirmSeconds()

func confirmSeconds() int {
	if n, err := strconv.Atoi(os.Getenv("SECURE64_CONFIRM_SECONDS")); err == nil && n >= 5 && n <= 600 {
		return n
	}
	return 60
}

// guardExtra is the time the first watchdog allows for downloading the lists before the rules are active.
const guardExtra = 300

// ErrNoBackend: neither nftables nor iptables with ipset can be used.
var ErrNoBackend = errors.New("no usable firewall")

// App is one run of the program.
type App struct {
	Cfg    *config.Config
	Exists bool // settings were saved before
	BE     fw.Backend
}

// New loads the settings and picks the firewall: nftables first, iptables with ipset as fallback.
func New() (*App, error) {
	cfg, exists, err := config.Load()
	if err != nil {
		return nil, err
	}
	a := &App{Cfg: cfg, Exists: exists}
	want := os.Getenv("SECURE64_BACKEND") // "nftables" or "iptables" forces one (default: the best available)
	switch {
	case want != "iptables" && fw.NftAvailable():
		a.BE = fw.NewNft()
	case want != "nftables" && fw.IptablesAvailable():
		a.BE = fw.NewIptables()
	default:
		return a, ErrNoBackend
	}
	return a, nil
}

// Problem is why a chosen list is not (fully) active.
type Problem struct {
	Code   string `json:"code"` // needkey | badkey | noteligible | nocache | stale
	Detail string `json:"detail,omitempty"`
}

// State is what the last run achieved (/var/lib/secure64/state.json).
type State struct {
	Sig      string             `json:"sig"`      // structure of the loaded rules
	Data     string             `json:"data"`     // contents of the loaded sets
	Applied  time.Time          `json:"applied"`  // last successful run
	Active   []string           `json:"active"`   // lists in the rules
	Entries  int                `json:"entries"`  // their entries
	Problems map[string]Problem `json:"problems"` // by list id
	Warnings []string           `json:"warnings"` // features this system lacks
}

func stateFile() string { return filepath.Join(config.VarDir(), "state.json") }

// LoadState reads the result of the last run.
func LoadState() *State {
	s := &State{}
	if b, err := os.ReadFile(stateFile()); err == nil {
		_ = json.Unmarshal(b, s)
	}
	if s.Problems == nil {
		s.Problems = map[string]Problem{}
	}
	return s
}

func (s *State) save() {
	_ = os.MkdirAll(config.VarDir(), 0o700)
	if b, err := json.Marshal(s); err == nil {
		_ = os.WriteFile(stateFile(), b, 0o600)
	}
}

// ListIDs are the chosen lists including the countries ("c_de").
func ListIDs(c *config.Config) []string {
	ids := append([]string{}, c.Lists...)
	for _, cc := range c.Countries {
		ids = append(ids, lists.CountryID(cc))
	}
	return ids
}

// fetch downloads one list; the v64 Blocklist with the personal list token of the account.
func (a *App) fetch(ctx context.Context, id string) (bool, error) {
	if id != lists.V64 {
		return lists.Fetch(ctx, id, "")
	}
	if a.Cfg.APIKey == "" {
		return false, lists.ErrNeedsKey
	}
	for try := 0; ; try++ {
		if a.Cfg.ListToken == "" {
			tok, _, err := lists.Token(ctx, a.Cfg.APIKey)
			if err != nil {
				return false, err
			}
			a.Cfg.ListToken = tok
			_ = a.Cfg.Save()
		}
		changed, err := lists.Fetch(ctx, id, a.Cfg.ListToken)
		if errors.Is(err, lists.ErrNeedsKey) && try == 0 { // token unknown at ipv64.net: get the current one
			a.Cfg.ListToken = ""
			continue
		}
		return changed, err
	}
}

func problemOf(err error, cached bool) Problem {
	switch {
	case errors.Is(err, lists.ErrNeedsKey):
		return Problem{Code: "needkey"}
	case errors.Is(err, lists.ErrBadKey):
		return Problem{Code: "badkey"}
	case errors.Is(err, lists.ErrNotEligible):
		return Problem{Code: "noteligible"}
	case cached:
		return Problem{Code: "stale", Detail: err.Error()}
	}
	return Problem{Code: "nocache", Detail: err.Error()}
}

// Plan builds the desired firewall state from the settings and the given list sets.
func (a *App) Plan(sets []fw.ListSet) *fw.Plan {
	c := a.Cfg
	sshPorts := ports.SSHPorts(ports.Listening())
	sort.Slice(sshPorts, func(i, j int) bool { return sshPorts[i] < sshPorts[j] })
	p := &fw.Plan{Allow: config.Nets(c.Allow), Lists: sets,
		Basic: fw.Basic{Invalid: c.Basic.Invalid, NoPing: !c.Basic.Ping, SSH: c.Basic.SSH, SSHPorts: sshPorts, SYN: c.Basic.SYN, Scan: c.Basic.Scan}}
	for _, r := range c.Ports {
		p.Ports = append(p.Ports, fw.PortRule{Proto: r.Proto, Port: r.Port, Mode: r.Mode, Allow: config.Nets(r.Allow)})
	}
	return p
}

// signatures: sig changes when the rules must be rebuilt, data when only set contents changed.
func signatures(p *fw.Plan, backend string) (sig, data string) {
	h, d := sha256.New(), sha256.New()
	fmt.Fprintf(h, "v1|%s|%+v|", backend, p.Basic)
	for _, l := range p.Lists {
		fmt.Fprintf(h, "%s:%v:%v|", l.ID, l.In, l.Out)
		fmt.Fprintf(d, "%s:%v:%v|", l.ID, l.V4, l.V6)
	}
	for _, r := range p.Ports {
		fmt.Fprintf(h, "%s/%d:%s:%v|", r.Proto, r.Port, r.Mode, r.Allow)
	}
	fmt.Fprintf(d, "allow:%v", p.Allow)
	return hex.EncodeToString(h.Sum(nil)), hex.EncodeToString(d.Sum(nil))
}

// Sync brings the firewall in line with the settings. download = false works from the cache only (boot, rollback).
func (a *App) Sync(ctx context.Context, download bool) (*State, error) {
	defer sys.Lock()()
	old := LoadState()
	st := &State{Problems: map[string]Problem{}}
	if !a.Cfg.Enabled {
		if a.BE.Active() {
			_, _ = stats.Sample(a.BE)
			if err := a.BE.Remove(); err != nil {
				return nil, err
			}
			stats.Rebuilt()
		}
		st.save()
		return st, nil
	}
	var sets []fw.ListSet
	for _, id := range ListIDs(a.Cfg) {
		if download {
			if _, err := a.fetch(ctx, id); err != nil {
				pr := problemOf(err, lists.Cached(id))
				st.Problems[id] = pr
				if pr.Code == "needkey" || pr.Code == "badkey" || pr.Code == "noteligible" {
					lists.Drop(id) // no right to the list: do not keep using an old copy
				}
			}
		} else if pr, ok := old.Problems[id]; ok && pr.Code != "stale" {
			st.Problems[id] = pr
		}
		if !lists.Cached(id) {
			if _, ok := st.Problems[id]; !ok {
				st.Problems[id] = Problem{Code: "nocache", Detail: "not downloaded yet"}
			}
			continue
		}
		set, err := lists.Load(id)
		if err != nil {
			st.Problems[id] = Problem{Code: "nocache", Detail: err.Error()}
			continue
		}
		sets = append(sets, set)
		st.Active = append(st.Active, id)
		st.Entries += len(set.V4) + len(set.V6)
	}
	lists.Prune(ListIDs(a.Cfg))
	plan := a.Plan(sets)
	st.Sig, st.Data = signatures(plan, a.BE.Name())
	st.Warnings = old.Warnings
	active := a.BE.Active()
	switch {
	case active && old.Sig == st.Sig && old.Data == st.Data:
		// nothing changed
	case active && old.Sig == st.Sig && a.BE.Refresh(plan) == nil:
		// only the contents of the sets were replaced; counters and bans stay
	default:
		if active {
			_, _ = stats.Sample(a.BE)
		}
		warn, err := a.BE.Apply(plan)
		if err != nil {
			return nil, err
		}
		stats.Rebuilt()
		st.Warnings = warn
	}
	st.Applied = time.Now().UTC()
	st.save()
	return st, nil
}

// AddSSHPeers puts the addresses connected by SSH right now on the allow list of c and returns the new ones.
func AddSSHPeers(c *config.Config) []netip.Addr {
	have := fw.Merge(v4(config.Nets(c.Allow)))
	have6 := fw.Merge(v6(config.Nets(c.Allow)))
	var added []netip.Addr
	for _, a := range ports.SSHPeers(ports.SSHPorts(ports.Listening())) {
		if fw.Contains(have, a) || fw.Contains(have6, a) {
			continue
		}
		c.Allow = append(c.Allow, a.String())
		added = append(added, a)
	}
	c.Normalize()
	return added
}

func v4(in []netip.Prefix) []netip.Prefix { a, _ := fw.Split(in); return a }
func v6(in []netip.Prefix) []netip.Prefix { _, b := fw.Split(in); return b }

// Commit saves new settings and applies them. With confirm (a function that waits for the user) the change is
// taken back when it is not confirmed in time - also when this process dies because the connection is gone.
// kept = false: rolled back.
func (a *App) Commit(ctx context.Context, n *config.Config, confirm func(seconds int) bool) (st *State, kept bool, err error) {
	old := a.Cfg
	prev := old.Clone()
	if !a.Exists {
		prev.Enabled = false
	}
	if err := config.SavePrev(prev); err != nil {
		return nil, false, err
	}
	// The watchdog runs before anything is saved: if this process dies at any point from here on, the previous
	// settings come back. Its time only starts to matter once the rules are active, so it gets the download time
	// on top.
	// The pending mark is only removed (sys.Confirm) after the change is confirmed or completely taken back here:
	// if this process dies in between - the terminal is gone - the watchdog still does the rollback.
	guarded := n.Enabled && confirm != nil
	stop := func() {}
	if guarded {
		if stop, err = sys.StartGuard(ConfirmSeconds + guardExtra); err != nil {
			return nil, false, fmt.Errorf("cannot start the rollback watchdog: %w", err)
		}
	}
	undo := func() {
		a.Cfg = prev
		_ = prev.Save()
		_, _ = a.Sync(ctx, false)
		sys.Confirm()
		stop()
	}
	if err := n.Save(); err != nil {
		undo()
		return nil, false, err
	}
	a.Cfg = n
	st, err = a.Sync(ctx, true)
	if err != nil {
		undo()
		return nil, false, err
	}
	a.Exists = true
	if guarded {
		// restart the clock now that the rules are active: the user gets the full time to confirm
		first := stop
		if stop, err = sys.StartGuard(ConfirmSeconds); err != nil {
			stop = first
			undo()
			return nil, false, fmt.Errorf("cannot start the rollback watchdog: %w", err)
		}
		first()
		if !confirm(ConfirmSeconds) {
			err := a.Rollback(ctx)
			sys.Confirm()
			stop()
			return st, false, err
		}
		sys.Confirm()
		stop()
	}
	if n.Enabled {
		if sys.ServiceKind() == "" {
			_, _ = sys.InstallService()
		}
	} else {
		sys.RemoveService()
	}
	return st, true, nil
}

// Rollback restores the settings that were active before the last change.
func (a *App) Rollback(ctx context.Context) error {
	prev, err := config.LoadPrev()
	if err != nil {
		prev = a.Cfg.Clone()
		prev.Enabled = false
	}
	if err := prev.Save(); err != nil {
		return err
	}
	a.Cfg = prev
	_, err = a.Sync(ctx, false)
	return err
}

// Guard is the watchdog process started by Commit: it sleeps and rolls back if the change is still unconfirmed.
func Guard(token string, seconds int) {
	time.Sleep(time.Duration(seconds+3) * time.Second) // a little longer than the countdown in the terminal
	if !sys.Pending(token) {
		return
	}
	sys.Confirm()
	a, err := New()
	if err != nil {
		guardLog("rollback failed: " + err.Error())
		return
	}
	if err := a.Rollback(context.Background()); err != nil {
		guardLog("rollback failed: " + err.Error())
		return
	}
	guardLog("change was not confirmed: previous settings restored")
}

// guardLog notes what the watchdog did (/var/lib/secure64/guard.log, shown nowhere else: it has no terminal).
func guardLog(msg string) {
	f, err := os.OpenFile(filepath.Join(config.VarDir(), "guard.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, time.Now().Format(time.RFC3339), msg)
}

// Uninstall removes rules, timer and data; keepConfig leaves /etc/secure64.
func (a *App) Uninstall(keepConfig bool) error {
	var err error
	if a.BE != nil {
		_, _ = stats.Sample(a.BE)
		err = a.BE.Remove()
	}
	sys.RemoveService()
	if a.Exists && keepConfig {
		a.Cfg.Enabled = false
		_ = a.Cfg.Save()
	}
	_ = os.RemoveAll(config.VarDir())
	if !keepConfig {
		_ = os.RemoveAll(config.EtcDir())
	}
	return err
}

// Status is the summary on the main screen.
type Status struct {
	Enabled bool
	Active  bool // rules are loaded
	Backend string
	State   *State
	Updated time.Time // newest download of an active list
	Today   fw.Counter
	Service string
}

// Status reads the current state; it also takes a reading of the counters.
func (a *App) Status() Status {
	s := Status{Enabled: a.Cfg.Enabled, State: LoadState(), Service: sys.ServiceKind()}
	if a.BE == nil {
		return s
	}
	s.Backend, s.Active = a.BE.Name(), a.BE.Active()
	for _, id := range s.State.Active {
		if t, _ := lists.Status(id); t.After(s.Updated) {
			s.Updated = t
		}
	}
	if s.Active {
		if store, err := stats.Sample(a.BE); err == nil {
			s.Today = stats.Sum(store.Today(time.Now()))
		}
	}
	return s
}

// ParsePort reads "8080", "8080/tcp" or "53/udp".
func ParsePort(s string) (proto string, port uint16, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	num, proto, found := strings.Cut(s, "/")
	if !found {
		proto = "tcp"
	}
	var n int
	if _, err := fmt.Sscanf(num, "%d", &n); err != nil || n < 1 || n > 65535 || fmt.Sprint(n) != num || (proto != "tcp" && proto != "udp") {
		return "", 0, errors.New("invalid port")
	}
	return proto, uint16(n), nil
}
