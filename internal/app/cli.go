package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/secure64-cli/internal/config"
	"github.com/ipv64net/secure64-cli/internal/fw"
	"github.com/ipv64net/secure64-cli/internal/lists"
	"github.com/ipv64net/secure64-cli/internal/sys"
	"github.com/ipv64net/secure64-cli/internal/ui"
)

const helpEN = `Secure64 CLI %s - first-level protection by IPv64.net

Usage: secure64 [command] [--yes] [--quiet] [--lang de|en]

Without a command the interactive menu opens.

  status                         show state, lists and what was blocked today
  on | off                       switch protection on or off (off removes all rules)
  update                         download the lists and bring the rules up to date (timer)
  apply [--cached]               set the rules again; --cached: without downloading (boot)
  stats                          what each rule has blocked, most blocked addresses
  list                           show the block lists
  list add|remove <id>...        choose block lists (ids as shown by "list")
  country add|remove <CC>...     block countries (ISO code)
  basic <name> on|off            invalid | ssh | scan | syn | ping
  port <port[/udp]> open|close   open or close a port of this host
  port <port[/udp]> allow <addr,...>   only these addresses may connect
  allow [add|remove <addr>]      addresses that are never blocked
  key <api-key> | key -          store the IPv64 API key ("-" reads it from standard input)
  key --delete                   remove the key
  unban <addr>                   release an address banned by the port scan trap
  uninstall [--keep-config]      remove rules, timer and data
  version, help

Changes are active at once. In a terminal they must be confirmed within %d seconds,
otherwise they are taken back automatically; --yes skips that.
`

const helpDE = `Secure64 CLI %s - First-Level-Protection von IPv64.net

Aufruf: secure64 [Befehl] [--yes] [--quiet] [--lang de|en]

Ohne Befehl öffnet sich das Menü.

  status                         Zustand, Listen und was heute gesperrt wurde
  on | off                       Schutz ein- oder ausschalten (off entfernt alle Regeln)
  update                         Listen laden und Regeln auf Stand bringen (Timer)
  apply [--cached]               Regeln neu setzen; --cached: ohne Download (Systemstart)
  stats                          was jede Regel gesperrt hat, häufigste Adressen
  list                           Blocklisten anzeigen
  list add|remove <id>...        Blocklisten wählen (Kennungen wie bei "list")
  country add|remove <CC>...     Länder sperren (ISO-Code)
  basic <name> on|off            invalid | ssh | scan | syn | ping
  port <port[/udp]> open|close   Port dieses Servers öffnen oder schließen
  port <port[/udp]> allow <adr,...>    nur diese Adressen dürfen verbinden
  allow [add|remove <adr>]       Adressen, die nie gesperrt werden
  key <api-key> | key -          IPv64-API-Key hinterlegen ("-" liest ihn von der Standardeingabe)
  key --delete                   Key entfernen
  unban <adr>                    Adresse aus der Portscan-Falle entlassen
  uninstall [--keep-config]      Regeln, Timer und Daten entfernen
  version, help

Änderungen gelten sofort. Im Terminal müssen sie innerhalb von %d Sekunden bestätigt
werden, sonst werden sie automatisch zurückgenommen; --yes überspringt das.
`

type flags struct {
	yes, quiet, cached, keepConfig, del bool
}

// Run executes the program; the return value is the exit code.
func Run(args []string) int {
	sys.FixPath()
	var f flags
	var rest []string
	lang := ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--yes", "-y":
			f.yes = true
		case "--quiet", "-q":
			f.quiet = true
		case "--cached":
			f.cached = true
		case "--keep-config":
			f.keepConfig = true
		case "--delete":
			f.del = true
		case "--lang":
			if i+1 < len(args) {
				i++
				lang = args[i]
			}
		case "--help", "-h":
			rest = append([]string{"help"}, rest...)
		case "--version", "-v":
			rest = append([]string{"version"}, rest...)
		default:
			rest = append(rest, a)
		}
	}
	cmd := ""
	if len(rest) > 0 {
		cmd, rest = rest[0], rest[1:]
	}
	ui.SetLang(lang)
	switch cmd {
	case "version":
		fmt.Println("secure64 " + Version)
		return 0
	case "help":
		h := helpEN
		if ui.Lang == "de" {
			h = helpDE
		}
		fmt.Printf(h, Version, ConfirmSeconds)
		return 0
	case "__guard": // watchdog started by a change, see Commit
		if len(rest) == 2 {
			if n, err := strconv.Atoi(rest[1]); err == nil && n > 0 && n <= 600 {
				Guard(rest[0], n)
			}
		}
		return 0
	}
	ui.Init()
	if !sys.IsRoot() {
		ui.Fail(ui.T("need_root"))
		return 1
	}
	a, err := New()
	if a != nil && lang == "" {
		ui.SetLang(a.Cfg.Lang)
	}
	if errors.Is(err, ErrNoBackend) {
		if cmd == "uninstall" { // nothing to remove from a firewall that is not there
			_ = a.Uninstall(f.keepConfig)
			return 0
		}
		ui.Fail(ui.T("no_backend"))
		return 1
	}
	if err != nil {
		ui.Fail(err.Error())
		return 1
	}
	ctx := context.Background()
	switch cmd {
	case "":
		a.Menu()
		return 0
	case "status":
		st := a.Status()
		a.header(st)
		if st.Enabled && !st.Active {
			return 2
		}
		return 0
	case "stats":
		if !a.BE.Active() {
			ui.Note(ui.T("s_inactive"))
			return 0
		}
		a.printStats()
		return 0
	case "update", "apply":
		st, err := a.Sync(ctx, !(cmd == "apply" && f.cached))
		if err != nil {
			ui.Fail(ui.Tf("ap_failed", err))
			return 1
		}
		if !f.quiet {
			if a.Cfg.Enabled {
				ui.Good(ui.Tf("ap_done", len(st.Active), ui.Num(uint64(st.Entries))))
			} else {
				ui.Note(ui.T("off_done"))
			}
		}
		for _, id := range sortedKeys(st.Problems) {
			if !f.quiet || st.Problems[id].Code != "stale" {
				ui.Warn(problemLine(id, st.Problems[id]))
			}
		}
		return 0
	case "unban":
		if len(rest) != 1 {
			return usage()
		}
		addr, err := netip.ParseAddr(rest[0])
		if err != nil || a.BE.Unban(addr) != nil {
			ui.Fail(ui.T("s_unban_f"))
			return 1
		}
		ui.Good(ui.Tf("s_unban_k", addr))
		return 0
	case "uninstall":
		if !f.yes && ui.TTY && !ui.Yes(ui.T("off_ask"), false) {
			return 1
		}
		if err := a.Uninstall(f.keepConfig); err != nil {
			ui.Fail(err.Error())
			return 1
		}
		if !f.quiet {
			ui.Good(ui.T("off_done"))
		}
		return 0
	case "list":
		if len(rest) == 0 {
			a.printLists(ctx)
			return 0
		}
	case "allow":
		if len(rest) == 0 {
			for _, e := range a.Cfg.Allow {
				fmt.Println(e)
			}
			return 0
		}
	}

	// commands that change the settings
	n := a.Cfg.Clone()
	if err := change(ctx, n, cmd, rest, f); err != nil {
		if errors.Is(err, errUsage) {
			return usage()
		}
		ui.Fail(err.Error())
		return 1
	}
	if !n.Enabled { // nothing active: only remember the choice
		if a.Cfg.Enabled {
			return a.commit(ctx, n, f)
		}
		if err := n.Save(); err != nil {
			ui.Fail(err.Error())
			return 1
		}
		if !f.quiet {
			ui.Note(ui.T("rec_later"))
		}
		return 0
	}
	return a.commit(ctx, n, f)
}

func (a *App) commit(ctx context.Context, n *config.Config, f flags) int {
	if n.Enabled {
		for _, addr := range AddSSHPeers(n) {
			if !f.quiet {
				ui.Note(ui.Tf("sys_ssh", addr))
			}
		}
	}
	var confirm func(int) bool
	if ui.TTY && !f.yes && n.Enabled {
		confirm = func(seconds int) bool {
			ui.P(" %s", wrap(ui.Tf("ap_confirm_h", seconds), 76, " "))
			return ui.Countdown(ui.T("ap_confirm"), seconds)
		}
	}
	st, kept, err := a.Commit(ctx, n, confirm)
	switch {
	case err != nil:
		ui.Fail(ui.Tf("ap_failed", err))
		return 1
	case !kept:
		ui.Warn(ui.T("ap_rolled"))
		return 1
	case !n.Enabled:
		if !f.quiet {
			ui.Good(ui.T("off_done"))
		}
		return 0
	}
	if !f.quiet {
		ui.Good(ui.Tf("ap_done", len(st.Active), ui.Num(uint64(st.Entries))))
	}
	for _, id := range sortedKeys(st.Problems) {
		ui.Warn(problemLine(id, st.Problems[id]))
	}
	for _, w := range st.Warnings {
		ui.Warn(warnText(w))
	}
	return 0
}

var errUsage = errors.New("usage")

func usage() int {
	ui.Fail(ui.T("invalid") + " → secure64 help")
	return 64
}

// change applies one command to the settings n.
func change(ctx context.Context, n *config.Config, cmd string, rest []string, f flags) error {
	sub := ""
	if len(rest) > 0 {
		sub = strings.ToLower(rest[0])
	}
	switch cmd {
	case "on":
		n.Enabled = true
	case "off":
		n.Enabled = false
	case "list":
		if (sub != "add" && sub != "remove") || len(rest) < 2 {
			return errUsage
		}
		ix := lists.LoadIndex(ctx, 6*time.Hour)
		for _, id := range rest[1:] {
			id = strings.ToLower(id)
			if sub == "add" && ix != nil && ix.Count(id) == 0 && lists.Lookup(id).DE == "" {
				return fmt.Errorf("unknown list %q", id)
			}
			if sub == "add" && id == lists.V64 && n.APIKey == "" {
				return errors.New(ui.T("l_v64_key"))
			}
			n.ToggleList(id, sub == "add")
		}
	case "country":
		if (sub != "add" && sub != "remove") || len(rest) < 2 {
			return errUsage
		}
		ix := lists.LoadIndex(ctx, 6*time.Hour)
		for _, cc := range rest[1:] {
			cc = strings.ToUpper(cc)
			if _, _, ok := ix.Country(cc); sub == "add" && (len(cc) != 2 || (ix != nil && !ok)) {
				return errors.New(ui.T("c_unknown") + " (" + cc + ")")
			}
			var out []string
			for _, x := range n.Countries {
				if x != cc {
					out = append(out, x)
				}
			}
			if sub == "add" {
				out = append(out, cc)
			}
			n.Countries = out
		}
	case "basic":
		if len(rest) != 2 || (rest[1] != "on" && rest[1] != "off") {
			return errUsage
		}
		on := rest[1] == "on"
		switch sub {
		case "invalid":
			n.Basic.Invalid = on
		case "ssh":
			n.Basic.SSH = on
		case "scan":
			n.Basic.Scan = on
		case "syn":
			n.Basic.SYN = on
		case "ping":
			n.Basic.Ping = on
		default:
			return errUsage
		}
	case "port":
		if len(rest) < 2 {
			return errUsage
		}
		proto, port, err := ParsePort(rest[0])
		if err != nil {
			return errors.New(ui.T("p_badport"))
		}
		switch strings.ToLower(rest[1]) {
		case "open":
			n.SetPort(proto, port, "", nil)
		case "close":
			n.SetPort(proto, port, fw.ModeClosed, nil)
		case "allow":
			var allow []string
			for _, x := range strings.FieldsFunc(strings.Join(rest[2:], ","), func(r rune) bool { return r == ',' || r == ' ' }) {
				if _, err := config.ParseNet(x); err != nil {
					return errors.New(ui.Tf("p_badaddr", x))
				}
				allow = append(allow, x)
			}
			if len(allow) == 0 {
				return errors.New(ui.T("p_noaddr"))
			}
			n.SetPort(proto, port, fw.ModeRestricted, allow)
		default:
			return errUsage
		}
	case "allow":
		if (sub != "add" && sub != "remove") || len(rest) < 2 {
			return errUsage
		}
		for _, x := range rest[1:] {
			p, err := config.ParseNet(x)
			if err != nil {
				return errors.New(ui.T("a_bad") + " (" + x + ")")
			}
			var out []string
			for _, e := range n.Allow {
				if q, _ := config.ParseNet(e); q != p {
					out = append(out, e)
				}
			}
			if sub == "add" {
				out = append(out, x)
			}
			n.Allow = out
		}
	case "key":
		if f.del {
			n.APIKey, n.ListToken = "", ""
			n.ToggleList(lists.V64, false)
			break
		}
		if len(rest) != 1 {
			return errUsage
		}
		key := rest[0]
		if key == "-" {
			key, _ = ui.Line()
		}
		key = strings.TrimSpace(key)
		tok, eligible, err := lists.Token(ctx, key)
		if errors.Is(err, lists.ErrBadKey) {
			return errors.New(ui.T("err_badkey"))
		} else if err != nil {
			return errors.New(ui.Tf("k_unreach", err))
		}
		n.APIKey, n.ListToken = key, tok
		if eligible {
			ui.Good(ui.T("k_elig"))
		} else {
			ui.Warn(wrap(ui.T("k_notelig"), 74, "   "))
		}
	default:
		return errUsage
	}
	n.Normalize()
	return nil
}

// printLists shows the catalog with what is chosen.
func (a *App) printLists(ctx context.Context) {
	ix := lists.LoadIndex(ctx, 6*time.Hour)
	for _, l := range lists.Catalog {
		desc := l.EN
		if ui.Lang == "de" {
			desc = l.DE
		}
		size := ""
		if c := ix.Count(l.ID); c > 0 {
			size = ui.Num(uint64(c))
		}
		ui.P(" %s %s %s %s", check(a.Cfg.HasList(l.ID)), ui.Pad(l.ID, 16), ui.Pad(size, 8), desc)
	}
	if len(a.Cfg.Countries) > 0 {
		ui.P(" %s %s", ui.T("c_current"), strings.Join(a.Cfg.Countries, ", "))
	}
}
