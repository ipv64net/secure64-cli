package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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
	"github.com/ipv64net/secure64-cli/internal/ui"
)

// Version is set by main.
var Version = "dev"

// Menu is the interactive interface.
func (a *App) Menu() {
	ctx := context.Background()
	if !a.Exists {
		a.welcome(ctx)
	}
	for {
		st := a.Status()
		ui.Title("Secure64 CLI " + Version + " · " + ui.T("tagline"))
		a.header(st)
		ui.P("")
		b := a.Cfg.Basic
		on := count(b.Invalid, b.SSH, b.Scan, b.SYN, b.Ping)
		closed, restr := 0, 0
		for _, p := range a.Cfg.Ports {
			if p.Mode == fw.ModeClosed {
				closed++
			} else {
				restr++
			}
		}
		key := ui.T("mi_nokey")
		if a.Cfg.APIKey != "" {
			key = ui.T("mi_key")
		}
		item("1", ui.T("m_lists"), ui.Tf("mi_lists", len(ListIDs(a.Cfg))))
		item("2", ui.T("m_basic"), ui.Tf("mi_basic", on, 5))
		item("3", ui.T("m_ports"), ui.Tf("mi_ports", closed, restr))
		item("4", ui.T("m_stats"), "")
		item("5", ui.T("m_allow"), ui.Tf("mi_allow", len(a.Cfg.Allow)))
		item("6", ui.T("m_account"), key)
		if a.Cfg.Enabled && st.Active {
			item("0", ui.T("m_off"), "")
		} else {
			item("0", ui.T("m_on"), "")
		}
		item("q", ui.T("quit"), "")
		ui.P("")
		in, ok := ui.Ask(ui.T("choice"))
		if !ok {
			return
		}
		switch strings.ToLower(in) {
		case "1":
			a.screenLists(ctx)
		case "2":
			a.screenBasic(ctx)
		case "3":
			a.screenPorts(ctx)
		case "4":
			a.screenStats()
		case "5":
			a.screenAllow(ctx)
		case "6":
			a.screenAccount(ctx)
		case "0":
			a.toggle(ctx, st)
		case "q", "quit", "exit":
			ui.P(" %s", ui.T("bye"))
			return
		}
	}
}

func count(b ...bool) int {
	n := 0
	for _, x := range b {
		if x {
			n++
		}
	}
	return n
}

func item(key, label, info string) {
	ui.P("  %s  %s %s", ui.C(ui.Cyan, key), ui.Pad(label, 24), ui.C(ui.Dim, info))
}

// header shows state, lists and today's numbers, and what is wrong.
func (a *App) header(st Status) {
	state := ui.C(ui.Red, ui.T("st_off"))
	switch {
	case st.Enabled && st.Active:
		state = ui.C(ui.Green, ui.T("st_active"))
	case st.Enabled:
		state = ui.C(ui.Yellow, ui.T("st_missing"))
	}
	ui.P(" %s %s  %s", ui.Pad(ui.T("hd_state"), 8), ui.C(ui.Bold, state), ui.C(ui.Dim, "("+st.Backend+")"))
	if st.Enabled {
		ui.P(" %s %s", ui.Pad(ui.T("hd_lists"), 8), ui.Tf("hd_lists_v", len(st.State.Active), ui.Num(uint64(st.State.Entries)), ui.Ago(st.Updated)))
		ui.P(" %s %s", ui.Pad(ui.T("hd_today"), 8), ui.Tf("hd_today_v", ui.Num(st.Today.Packets), ui.Bytes(st.Today.Bytes)))
		if !st.Active {
			ui.Warn(ui.T("st_missing_h"))
		}
		for _, id := range sortedKeys(st.State.Problems) {
			ui.Warn(problemLine(id, st.State.Problems[id]))
		}
		for _, w := range st.State.Warnings {
			ui.Warn(warnText(w))
		}
		if st.Service == "" {
			ui.Warn(ui.T("hd_noupdate"))
		}
	}
}

func sortedKeys(m map[string]Problem) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func problemText(p Problem) string {
	switch p.Code {
	case "needkey":
		return ui.T("err_needkey")
	case "badkey":
		return ui.T("err_badkey")
	case "noteligible":
		return ui.T("err_noteligib")
	}
	return ui.Tf("err_nocache", p.Detail)
}

// problemLine is the full sentence for a list that is not or not freshly active.
func problemLine(id string, p Problem) string {
	if p.Code == "stale" {
		return ui.Tf("err_stale", listName(id), p.Detail)
	}
	return ui.Tf("ap_skip", listName(id), problemText(p))
}

// warnText translates the warnings of the firewall backends.
func warnText(w string) string {
	switch {
	case strings.Contains(w, "cannot count blocked addresses"):
		return ui.T("ap_warn_hits")
	case strings.Contains(w, "cannot limit connections"):
		return ui.T("ap_warn_dyn")
	case strings.Contains(w, "port scan trap"):
		return ui.T("ap_warn_scan")
	case strings.Contains(w, "ip6tables"):
		return ui.T("ap_warn_v6")
	}
	return ui.Tf("ap_warn_other", w)
}

// listName is the display name of a list id.
func listName(id string) string {
	if strings.HasPrefix(id, "c_") && len(id) == 4 {
		return ui.Tf("k_country", strings.ToUpper(id[2:]))
	}
	return lists.Lookup(id).Name
}

func (a *App) welcome(ctx context.Context) {
	ui.Title(ui.T("welcome"))
	ui.P(" %s", wrap(ui.T("welcome_text"), 76, " "))
	ui.P("")
	ui.Note(ui.Tf("sys_backend", a.BE.Name()))
	n := a.Cfg.Clone()
	for _, addr := range AddSSHPeers(n) {
		ui.Note(ui.Tf("sys_ssh", addr))
	}
	ui.P("")
	ui.P(" %s", ui.C(ui.Bold, ui.T("rec_title")))
	ui.P("  • %s", ui.T("rec_lists"))
	ui.P("  • %s", ui.T("rec_basic"))
	ui.P("  • %s", ui.T("rec_update"))
	ui.P("")
	if !ui.Yes(ui.T("rec_ask"), true) {
		n.Enabled = false
		_ = n.Save()
		a.Cfg, a.Exists = n, true
		ui.Note(ui.T("rec_later"))
		ui.Pause()
		return
	}
	n.Enabled = true
	a.apply(ctx, n)
}

// apply commits new settings with progress output and the confirmation countdown.
func (a *App) apply(ctx context.Context, n *config.Config) bool {
	for _, addr := range AddSSHPeers(n) {
		ui.Note(ui.Tf("sys_ssh", addr))
	}
	ui.Note(ui.T("ap_loading"))
	hadService := sys.ServiceKind() != ""
	var confirm func(int) bool
	if ui.TTY {
		confirm = func(seconds int) bool {
			ui.P("")
			ui.P(" %s", wrap(ui.Tf("ap_confirm_h", seconds), 76, " "))
			return ui.Countdown(ui.T("ap_confirm"), seconds)
		}
	}
	st, kept, err := a.Commit(ctx, n, confirm)
	switch {
	case err != nil:
		ui.Fail(ui.Tf("ap_failed", err))
		ui.Note(ui.T("ap_restored"))
	case !kept:
		ui.Warn(ui.T("ap_rolled"))
	case !n.Enabled:
		ui.Good(ui.T("off_done"))
	default:
		if confirm != nil {
			ui.Good(ui.T("ap_kept"))
		}
		ui.Good(ui.Tf("ap_done", len(st.Active), ui.Num(uint64(st.Entries))))
		for _, id := range sortedKeys(st.Problems) {
			ui.Warn(problemLine(id, st.Problems[id]))
		}
		for _, w := range st.Warnings {
			ui.Warn(warnText(w))
		}
		if k := sys.ServiceKind(); k != "" && !hadService {
			ui.Good(ui.Tf("ap_service", k))
		}
	}
	ui.Pause()
	return err == nil && kept
}

// leave asks whether staged changes shall be applied.
func (a *App) leave(ctx context.Context, n *config.Config, dirty bool) {
	if !dirty {
		return
	}
	if !ui.Yes(ui.T("ap_changes"), true) {
		ui.Note(ui.T("ap_discard"))
		return
	}
	n.Enabled = true
	a.apply(ctx, n)
}

func (a *App) toggle(ctx context.Context, st Status) {
	n := a.Cfg.Clone()
	if a.Cfg.Enabled && st.Active {
		if !ui.Yes(ui.T("off_ask"), false) {
			return
		}
		n.Enabled = false
		a.apply(ctx, n)
		return
	}
	n.Enabled = true
	a.apply(ctx, n)
}

func check(on bool) string {
	if on {
		return ui.C(ui.Green, "[x]")
	}
	return "[ ]"
}

func riskText(r int) string {
	style := ui.Green
	switch r {
	case lists.RiskMedium:
		style = ui.Yellow
	case lists.RiskIntended:
		style = ui.Blue
	}
	return ui.C(style, ui.T("risk"+strconv.Itoa(r)))
}

func (a *App) screenLists(ctx context.Context) {
	n := a.Cfg.Clone()
	dirty, more := false, false
	ix := lists.LoadIndex(ctx, 6*time.Hour)
	for {
		ui.Title(ui.T("l_title"))
		ui.P(" %s", wrap(ui.T("l_intro"), 76, " "))
		ui.P("")
		var shown []lists.Info
		for _, l := range lists.Catalog {
			if l.Main || more || n.HasList(l.ID) {
				shown = append(shown, l)
			}
		}
		for i, l := range shown {
			size := ""
			if c := ix.Count(l.ID); c > 0 {
				size = " · " + ui.Tf("l_entries", ui.Num(uint64(c)))
			}
			ui.P(" %s %s %s", ui.C(ui.Cyan, fmt.Sprintf("%2d", i+1)), check(n.HasList(l.ID)), ui.C(ui.Bold, l.Name))
			desc := l.EN
			if ui.Lang == "de" {
				desc = l.DE
			}
			ui.P("        %s", wrap(desc, 68, "        "))
			ui.P("        %s", ui.C(ui.Dim, ui.T("l_risk")+" ")+riskText(l.Risk)+ui.C(ui.Dim, size))
		}
		ui.P("")
		if more {
			item(" m", ui.T("l_less"), "")
		} else {
			item(" m", ui.T("l_more"), "")
		}
		cs := ui.T("l_countries0")
		if len(n.Countries) > 0 {
			cs = strings.Join(n.Countries, ", ")
		}
		item(" l", ui.T("l_countries"), cs)
		ui.P("")
		in, ok := ui.Ask(ui.T("l_toggle"))
		in = strings.ToLower(in)
		switch {
		case !ok, in == "0", in == "":
			a.leave(ctx, n, dirty)
			return
		case in == "m":
			more = !more
		case in == "l":
			if a.screenCountries(n, ix) {
				dirty = true
			}
		default:
			i, err := strconv.Atoi(in)
			if err != nil || i < 1 || i > len(shown) {
				continue
			}
			l := shown[i-1]
			on := !n.HasList(l.ID)
			if on && l.NeedsKey && n.APIKey == "" {
				ui.P("")
				ui.P(" %s", wrap(ui.T("l_v64_key"), 76, " "))
				if !a.enterKey(ctx, n) {
					ui.Pause()
					continue
				}
				ui.Pause()
			}
			if c := ix.Count(l.ID); on && c > 100000 {
				ui.Warn(ui.Tf("l_big", ui.Num(uint64(c))))
				ui.Pause()
			}
			n.ToggleList(l.ID, on)
			dirty = true
		}
	}
}

// screenCountries edits the blocked countries; true = something changed.
func (a *App) screenCountries(n *config.Config, ix *lists.Index) bool {
	changed := false
	for {
		ui.Title(ui.T("c_title"))
		ui.P(" %s", wrap(ui.T("c_intro"), 76, " "))
		ui.P("")
		cur := ui.T("l_countries0")
		if len(n.Countries) > 0 {
			cur = strings.Join(n.Countries, ", ")
		}
		ui.P(" %s %s", ui.T("c_current"), ui.C(ui.Bold, cur))
		ui.P("")
		in, ok := ui.Ask(ui.T("c_ask"))
		cc := strings.ToUpper(in)
		if !ok || in == "0" || in == "" {
			return changed
		}
		has := false
		for _, x := range n.Countries {
			has = has || x == cc
		}
		if has {
			var out []string
			for _, x := range n.Countries {
				if x != cc {
					out = append(out, x)
				}
			}
			n.Countries = out
			changed = true
			ui.Good(ui.Tf("c_removed", cc))
			ui.Pause()
			continue
		}
		name, cnt, known := ix.Country(cc)
		if len(cc) != 2 || (ix != nil && !known) {
			ui.Fail(ui.T("c_unknown"))
			ui.Pause()
			continue
		}
		n.Countries = append(n.Countries, cc)
		n.Normalize()
		changed = true
		ui.Good(ui.Tf("c_added", cc, name, ui.Num(uint64(cnt))))
		ui.Warn(ui.T("c_own"))
		ui.Pause()
	}
}

func (a *App) screenBasic(ctx context.Context) {
	n := a.Cfg.Clone()
	dirty := false
	sshPorts := ports.SSHPorts(ports.Listening())
	ps := make([]string, len(sshPorts))
	for i, p := range sshPorts {
		ps[i] = strconv.Itoa(int(p))
	}
	for {
		b := &n.Basic
		rows := []struct {
			on         *bool
			name, desc string
		}{
			{&b.Invalid, ui.T("b_invalid"), ui.T("b_invalid_d")},
			{&b.SSH, ui.T("b_ssh"), ui.Tf("b_ssh_d", fw.SSHPerMinute, strings.Join(ps, ", "))},
			{&b.Scan, ui.T("b_scan"), ui.Tf("b_scan_d", fw.ScanPerMinute)},
			{&b.SYN, ui.T("b_syn"), ui.Tf("b_syn_d", fw.SYNPerSecond)},
			{&b.Ping, ui.T("b_ping"), ui.T("b_ping_d")},
		}
		ui.Title(ui.T("b_title"))
		ui.P(" %s", wrap(ui.T("b_intro"), 76, " "))
		ui.P("")
		for i, r := range rows {
			extra := ""
			if r.name == ui.T("b_scan") && a.BE.Active() && !a.BE.Supports(fw.FeatScan) {
				extra = "  " + ui.C(ui.Yellow, "("+ui.T("b_unsupp")+")")
			}
			ui.P(" %s %s %s%s", ui.C(ui.Cyan, fmt.Sprintf("%2d", i+1)), check(*r.on), ui.C(ui.Bold, r.name), extra)
			ui.P("        %s", wrap(r.desc, 68, "        "))
		}
		ui.P("")
		in, ok := ui.Ask(ui.T("l_toggle"))
		if !ok || in == "0" || in == "" {
			a.leave(ctx, n, dirty)
			return
		}
		if i, err := strconv.Atoi(in); err == nil && i >= 1 && i <= len(rows) {
			*rows[i-1].on = !*rows[i-1].on
			dirty = true
		}
	}
}

func (a *App) screenPorts(ctx context.Context) {
	n := a.Cfg.Clone()
	dirty := false
	others := ports.Detect()
	for {
		ls := ports.Listening()
		sshPorts := ports.SSHPorts(ls)
		// rules for ports nobody listens on right now are shown too
		have := map[string]bool{}
		for _, l := range ls {
			have[fw.KeyPort(l.Proto, l.Port)] = true
		}
		type row struct {
			ports.Listener
			listening bool
		}
		var rows []row
		for _, l := range ls {
			rows = append(rows, row{l, true})
		}
		for _, p := range n.Ports {
			if !have[fw.KeyPort(p.Proto, p.Port)] {
				rows = append(rows, row{ports.Listener{Proto: p.Proto, Port: p.Port}, false})
			}
		}
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Port < rows[j].Port })
		ui.Title(ui.T("p_title"))
		ui.P(" %s", wrap(ui.T("p_intro"), 76, " "))
		ui.P("")
		if len(rows) == 0 {
			ui.Note(ui.T("p_none"))
		} else {
			ui.Faint(ui.T("p_col"))
		}
		for i, r := range rows {
			prog := r.Process
			if prog == "" {
				prog = "–"
			}
			if r.Docker != "" {
				prog = "docker: " + r.Docker
			}
			if !r.listening {
				prog = ui.T("p_notlisten")
			}
			state := ui.C(ui.Green, ui.T("p_open"))
			if rule := n.PortRule(r.Proto, r.Port); rule != nil {
				if rule.Mode == fw.ModeClosed {
					state = ui.C(ui.Red, ui.T("p_closed"))
				} else {
					state = ui.C(ui.Yellow, ui.Tf("p_restr", strings.Join(rule.Allow, ", ")))
				}
			} else if r.Local {
				state = ui.C(ui.Dim, ui.T("p_local"))
			}
			ui.P(" %s  %s %s %s", ui.C(ui.Cyan, fmt.Sprintf("%2d", i+1)), ui.Pad(fmt.Sprintf("%d/%s", r.Port, r.Proto), 11), ui.Pad(trunc(prog, 19), 19), state)
		}
		ui.P("")
		if len(n.Allow) > 0 {
			ui.Note(wrap(ui.T("p_allow_h"), 74, "   "))
		}
		if others.UFW {
			ui.Note(wrap(ui.T("p_ufw"), 74, "   "))
		}
		if others.Firewalld {
			ui.Note(wrap(ui.T("p_firewalld"), 74, "   "))
		}
		if others.Docker && (others.UFW || others.Firewalld) {
			ui.Note(wrap(ui.T("p_docker"), 74, "   "))
		}
		ui.P("")
		in, ok := ui.Ask(ui.T("p_ask"))
		in = strings.ToLower(in)
		var proto string
		var port uint16
		switch {
		case !ok, in == "0", in == "":
			a.leave(ctx, n, dirty)
			return
		case in == "p":
			s, _ := ui.Ask(ui.T("p_enter"))
			var err error
			if proto, port, err = ParsePort(s); err != nil {
				ui.Fail(ui.T("p_badport"))
				ui.Pause()
				continue
			}
		default:
			i, err := strconv.Atoi(in)
			if err != nil || i < 1 || i > len(rows) {
				continue
			}
			proto, port = rows[i-1].Proto, rows[i-1].Port
		}
		ui.P("")
		ui.P(" %s", ui.C(ui.Bold, ui.Tf("p_choose", fmt.Sprintf("%d/%s", port, proto))))
		item("1", ui.T("p_o1"), "")
		item("2", ui.T("p_o2"), "")
		item("3", ui.T("p_o3"), "")
		c, _ := ui.Ask(ui.T("choice"))
		if c != "1" && c != "2" && c != "3" {
			continue
		}
		isSSH := false
		for _, sp := range sshPorts {
			isSSH = isSSH || (proto == "tcp" && sp == port)
		}
		if isSSH && c != "1" {
			ui.Warn(wrap(ui.Tf("p_ssh_warn", port), 74, "   "))
			if !ui.Yes(ui.T("p_ssh_ask"), false) {
				continue
			}
		}
		switch c {
		case "1":
			n.SetPort(proto, port, "", nil)
		case "3":
			n.SetPort(proto, port, fw.ModeClosed, nil)
		case "2":
			s, _ := ui.Ask(ui.T("p_addrs"))
			var allow []string
			for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				if _, err := config.ParseNet(x); err != nil {
					ui.Fail(ui.Tf("p_badaddr", x))
					continue
				}
				allow = append(allow, x)
			}
			if len(allow) == 0 {
				ui.Fail(ui.T("p_noaddr"))
				ui.Pause()
				continue
			}
			n.SetPort(proto, port, fw.ModeRestricted, allow)
		}
		dirty = true
	}
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// keyLabel is the display name of a rule key in the statistics.
func keyLabel(k string) string {
	switch k {
	case fw.KeyInvalid:
		return ui.T("b_invalid")
	case fw.KeyPing:
		return ui.T("k_pingoff")
	case fw.KeySSH:
		return ui.T("b_ssh")
	case fw.KeySYN:
		return ui.T("b_syn")
	case fw.KeyScan:
		return ui.T("k_scan")
	case fw.KeyBan:
		return ui.T("k_ban")
	}
	if rest, ok := strings.CutPrefix(k, "port:"); ok {
		return ui.Tf("k_port", rest)
	}
	if rest, ok := strings.CutPrefix(k, "bl:"); ok {
		id, dir, _ := strings.Cut(rest, ":")
		if dir == "out" {
			return listName(id) + " (" + ui.T("k_out") + ")"
		}
		return listName(id)
	}
	return k
}

// keyOrder sorts the statistics: lists, basic protection, ports.
func keyOrder(k string) int {
	switch {
	case strings.HasPrefix(k, "bl:"):
		return 0
	case strings.HasPrefix(k, "basic:"), k == fw.KeyBan:
		return 1
	}
	return 2
}

func (a *App) screenStats() {
	for {
		ui.Title(ui.T("s_title"))
		if !a.BE.Active() {
			ui.Note(ui.T("s_inactive"))
			ui.Pause()
			return
		}
		a.printStats()
		banned, _ := a.BE.Banned()
		if len(banned) == 0 {
			ui.Pause()
			return
		}
		in, ok := ui.Ask(ui.T("s_unban"))
		if !ok || strings.ToLower(in) != "u" {
			return
		}
		s, _ := ui.Ask(ui.T("s_unban_a"))
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || a.BE.Unban(addr) != nil {
			ui.Fail(ui.T("s_unban_f"))
		} else {
			ui.Good(ui.Tf("s_unban_k", addr))
		}
		ui.Pause()
	}
}

// printStats prints the table of rules, the top list and the bans (also used by "secure64 stats").
func (a *App) printStats() {
	store, _ := stats.Sample(a.BE)
	today := store.Today(time.Now())
	if !store.Since.IsZero() {
		ui.Faint(" " + ui.Tf("s_since", store.Since.Local().Format("2006-01-02 15:04")))
	}
	ui.P("")
	keys := map[string]bool{}
	for k := range store.Total {
		keys[k] = true
	}
	for k := range store.Last { // active rules also when they have not dropped anything yet
		keys[k] = true
	}
	var ks []string
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if keyOrder(ks[i]) != keyOrder(ks[j]) {
			return keyOrder(ks[i]) < keyOrder(ks[j])
		}
		return store.Total[ks[i]].Packets > store.Total[ks[j]].Packets || (store.Total[ks[i]].Packets == store.Total[ks[j]].Packets && ks[i] < ks[j])
	})
	if len(ks) == 0 {
		ui.Note(ui.T("s_none"))
	} else {
		ui.Faint(ui.T("s_col"))
	}
	cell := func(c fw.Counter) string {
		if c.Packets == 0 {
			return ui.Pad("–", 24)
		}
		return ui.Pad(ui.Tf("s_pk", ui.Num(c.Packets))+" · "+ui.Bytes(c.Bytes), 24)
	}
	times := func(c fw.Counter) string { // the trap counts bans, not dropped packets
		if c.Packets == 0 {
			return ui.Pad("–", 24)
		}
		return ui.Pad(ui.Num(c.Packets)+" ×", 24)
	}
	for _, k := range ks {
		if k == fw.KeyScan {
			ui.P(" %s %s %s", ui.Pad(trunc(keyLabel(k), 34), 34), times(today[k]), times(store.Total[k]))
			continue
		}
		ui.P(" %s %s %s", ui.Pad(trunc(keyLabel(k), 34), 34), cell(today[k]), cell(store.Total[k]))
	}
	if hits, _ := a.BE.TopHits(10); len(hits) > 0 {
		sets := a.loadedSets()
		ui.P("")
		ui.P(" %s", ui.C(ui.Bold, ui.T("s_top")))
		for i, h := range hits {
			ui.P("  %2d. %s %s %s", i+1, ui.Pad(h.Addr.String(), 39), ui.Pad(ui.Tf("s_pk", ui.Num(h.Packets)), 16), ui.C(ui.Dim, whichList(sets, h.Addr)))
		}
	}
	if banned, _ := a.BE.Banned(); len(banned) > 0 {
		ui.P("")
		ui.P(" %s", ui.C(ui.Bold, ui.Tf("s_banned", len(banned))))
		for i, b := range banned {
			if i == 20 {
				ui.P("  …")
				break
			}
			ui.P("  %s", b)
		}
	}
	ui.P("")
}

// loadedSets reads the active lists from the cache (to tell which list blocked an address).
func (a *App) loadedSets() []fw.ListSet {
	var out []fw.ListSet
	for _, id := range LoadState().Active {
		if s, err := lists.Load(id); err == nil && s.In {
			out = append(out, s)
		}
	}
	return out
}

func whichList(sets []fw.ListSet, a netip.Addr) string {
	for _, s := range sets {
		if (a.Is4() && fw.Contains(s.V4, a)) || (a.Is6() && fw.Contains(s.V6, a)) {
			return listName(s.ID)
		}
	}
	return ""
}

func (a *App) screenAllow(ctx context.Context) {
	n := a.Cfg.Clone()
	dirty := false
	peers := map[string]bool{}
	for _, p := range ports.SSHPeers(ports.SSHPorts(ports.Listening())) {
		peers[p.String()] = true
	}
	for {
		ui.Title(ui.T("a_title"))
		ui.P(" %s", wrap(ui.T("a_intro"), 76, " "))
		ui.P("")
		if len(n.Allow) == 0 {
			ui.Note(ui.T("a_none"))
		}
		for i, e := range n.Allow {
			you := ""
			if peers[e] {
				you = ui.C(ui.Dim, "  ("+ui.T("a_you")+")")
			}
			ui.P(" %s  %s%s", ui.C(ui.Cyan, fmt.Sprintf("%2d", i+1)), e, you)
		}
		ui.P("")
		in, ok := ui.Ask(ui.T("a_ask"))
		in = strings.ToLower(in)
		switch {
		case !ok, in == "0", in == "":
			if dirty && a.Cfg.Enabled {
				a.leave(ctx, n, true)
			} else if dirty {
				_ = n.Save()
				a.Cfg, a.Exists = n, true
			}
			return
		case in == "a":
			s, _ := ui.Ask(ui.T("a_enter"))
			if _, err := config.ParseNet(s); err != nil {
				ui.Fail(ui.T("a_bad"))
				ui.Pause()
				continue
			}
			n.Allow = append(n.Allow, s)
			n.Normalize()
			dirty = true
		default:
			i, err := strconv.Atoi(in)
			if err != nil || i < 1 || i > len(n.Allow) {
				continue
			}
			if peers[n.Allow[i-1]] {
				ui.Warn(wrap(ui.T("a_self"), 74, "   "))
				if !ui.Yes(ui.T("a_rm_ask"), false) {
					continue
				}
			}
			n.Allow = append(n.Allow[:i-1], n.Allow[i:]...)
			dirty = true
		}
	}
}

// enterKey asks for the API key, checks it with ipv64.net and stores it in n; true = a key is stored.
func (a *App) enterKey(ctx context.Context, n *config.Config) bool {
	s, _ := ui.Ask(ui.T("k_enter"))
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	ui.Note(ui.T("k_checking"))
	tok, eligible, err := lists.Token(ctx, s)
	switch {
	case errors.Is(err, lists.ErrBadKey):
		ui.Fail(ui.T("err_badkey"))
		return false
	case err != nil:
		ui.Fail(ui.Tf("k_unreach", err))
		return false
	}
	n.APIKey, n.ListToken = s, tok
	ui.Good(ui.T("k_saved"))
	if eligible {
		ui.Good(ui.T("k_elig"))
	} else {
		ui.Warn(wrap(ui.T("k_notelig"), 74, "   "))
	}
	return true
}

func (a *App) screenAccount(ctx context.Context) {
	for {
		ui.Title(ui.T("k_title"))
		ui.P(" %s", wrap(ui.T("k_intro"), 76, " "))
		ui.P("")
		if k := a.Cfg.APIKey; k != "" {
			tail := k
			if len(tail) > 4 {
				tail = tail[len(tail)-4:]
			}
			ui.Note(ui.Tf("k_set", tail))
		} else {
			ui.Note(ui.T("k_unset"))
		}
		ui.P("")
		in, ok := ui.Ask(ui.T("k_ask"))
		switch strings.ToLower(in) {
		case "k":
			n := a.Cfg.Clone()
			if !a.enterKey(ctx, n) {
				ui.Pause()
				continue
			}
			if !n.HasList(lists.V64) && ui.Yes(ui.T("k_v64_on"), true) {
				n.ToggleList(lists.V64, true)
				n.Enabled = true
				a.apply(ctx, n)
				continue
			}
			a.saveQuiet(ctx, n)
			ui.Pause()
		case "d":
			if a.Cfg.APIKey == "" {
				continue
			}
			n := a.Cfg.Clone()
			n.APIKey, n.ListToken = "", ""
			n.ToggleList(lists.V64, false)
			a.saveQuiet(ctx, n)
			ui.Good(ui.T("k_deleted"))
			ui.Pause()
		default:
			if !ok || in == "0" || in == "" {
				return
			}
		}
	}
}

// saveQuiet stores settings that cannot lock anybody out (no confirmation) and brings the rules in line.
func (a *App) saveQuiet(ctx context.Context, n *config.Config) {
	if err := n.Save(); err != nil {
		ui.Fail(ui.Tf("ap_failed", err))
		return
	}
	a.Cfg, a.Exists = n, true
	if n.Enabled {
		if _, err := a.Sync(ctx, true); err != nil {
			ui.Fail(ui.Tf("ap_failed", err))
		}
	}
}

// wrap breaks a text into lines of at most width characters; following lines start with indent.
func wrap(s string, width int, indent string) string {
	var b strings.Builder
	n := 0
	for i, w := range strings.Fields(s) {
		l := len([]rune(w))
		if i > 0 && n+1+l > width {
			b.WriteString("\n" + indent)
			n = 0
		} else if i > 0 {
			b.WriteString(" ")
			n++
		}
		b.WriteString(w)
		n += l
	}
	return b.String()
}
