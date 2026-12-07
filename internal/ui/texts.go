package ui

import (
	"fmt"
	"os"
	"strings"
)

// Lang is the language of the interface: "de" or "en".
var Lang = "en"

// SetLang chooses the language: the saved one, else from the system (LC_ALL, LC_MESSAGES, LANG).
func SetLang(saved string) {
	if saved == "de" || saved == "en" {
		Lang = saved
		return
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "de") {
				Lang = "de"
			}
			return
		}
	}
}

// T returns a text in the current language.
func T(key string) string {
	t, ok := texts[key]
	if !ok {
		return key
	}
	if Lang == "de" {
		return t[0]
	}
	return t[1]
}

// Tf is T with values.
func Tf(key string, a ...any) string { return fmt.Sprintf(T(key), a...) }

// texts: key -> German, English.
var texts = map[string][2]string{
	"yn_yes":   {"[J/n]", "[Y/n]"},
	"yn_no":    {"[j/N]", "[y/N]"},
	"pause":    {"Weiter mit Enter", "Press Enter to continue"},
	"never":    {"noch nie", "never"},
	"ago_now":  {"gerade eben", "just now"},
	"ago_min":  {"vor %d Min.", "%d min ago"},
	"ago_hour": {"vor %d Std.", "%d h ago"},
	"ago_day":  {"vor %d Tagen", "%d days ago"},
	"choice":   {"Auswahl:", "Choice:"},
	"back":     {"Zurück", "Back"},
	"quit":     {"Beenden", "Quit"},
	"invalid":  {"Das habe ich nicht verstanden.", "I did not understand that."},
	"on":       {"an", "on"},
	"off":      {"aus", "off"},

	// start
	"tagline":      {"First-Level-Protection von IPv64.net", "First-level protection by IPv64.net"},
	"need_root":    {"Secure64 ändert die Firewall und braucht dafür root-Rechte. Starte es mit: sudo secure64", "Secure64 changes the firewall and needs root for that. Start it with: sudo secure64"},
	"no_backend":   {"Auf diesem System fehlt nftables (und auch iptables mit ipset). Installiere es, zum Beispiel mit: apt install nftables", "This system has no nftables (and no iptables with ipset). Install it, for example with: apt install nftables"},
	"no_netadmin":  {"nftables ist installiert, darf hier aber keine Regeln setzen (Container ohne Netzwerk-Rechte?).", "nftables is installed but may not set rules here (container without network privileges?)."},
	"welcome":      {"Willkommen bei Secure64 CLI", "Welcome to Secure64 CLI"},
	"welcome_text": {"Secure64 sperrt bekannte Angreifer aus, bevor sie deinen Server erreichen, und bringt ein paar sinnvolle Grundregeln mit. Alles lässt sich mit einem Befehl wieder ausschalten.", "Secure64 keeps known attackers out before they reach your server and adds a few sensible basic rules. Everything can be switched off again with one command."},
	"sys_backend":  {"Firewall dieses Systems: %s", "Firewall of this system: %s"},
	"sys_ssh":      {"Deine Adresse %s kommt auf die Freigabeliste und wird nie gesperrt.", "Your address %s goes on the allow list and is never blocked."},
	"rec_title":    {"Empfohlener Start:", "Recommended start:"},
	"rec_lists":    {"Blocklisten: Spamhaus DROP und FireHOL Level 1 (kaum Fehlalarme)", "Block lists: Spamhaus DROP and FireHOL Level 1 (hardly any false positives)"},
	"rec_basic":    {"Basis-Schutz: ungültige Pakete, SSH-Bremse, Portscan-Falle, Schutz vor Verbindungsfluten", "Basic protection: invalid packets, SSH brake, port scan trap, connection flood limit"},
	"rec_update":   {"Die Listen werden alle 30 Minuten automatisch aktualisiert.", "The lists are updated automatically every 30 minutes."},
	"rec_ask":      {"Empfohlenen Schutz jetzt einschalten?", "Switch on the recommended protection now?"},
	"rec_later":    {"In Ordnung. Im Menü kannst du alles einzeln wählen; aktiv wird erst etwas, wenn du es anwendest.", "All right. You can choose everything in the menu; nothing is active until you apply it."},
	"st_active":    {"AKTIV", "ACTIVE"},
	"st_off":       {"AUS", "OFF"},
	"st_missing":   {"REGELN FEHLEN", "RULES MISSING"},
	"st_missing_h": {"Die Regeln wurden von außen entfernt (z. B. durch einen Neustart der Firewall). Sie werden beim nächsten Lauf neu gesetzt – oder jetzt mit Punkt 0.", "The rules were removed from outside (for example by a firewall restart). They are set again at the next run - or now with item 0."},
	"hd_state":     {"Schutz:", "Protection:"},
	"hd_lists":     {"Listen:", "Lists:"},
	"hd_today":     {"Heute:", "Today:"},
	"hd_lists_v":   {"%d aktiv · %s Einträge · Stand %s", "%d active · %s entries · updated %s"},
	"hd_today_v":   {"%s Pakete gesperrt (%s)", "%s packets blocked (%s)"},
	"hd_noupdate":  {"Keine automatische Aktualisierung eingerichtet: rufe regelmäßig „secure64 update“ auf.", "No automatic update set up: call “secure64 update” regularly."},
	"m_lists":      {"Blocklisten wählen", "Choose block lists"},
	"m_basic":      {"Basis-Schutz", "Basic protection"},
	"m_ports":      {"Ports", "Ports"},
	"m_stats":      {"Statistik", "Statistics"},
	"m_allow":      {"Freigabeliste", "Allow list"},
	"m_account":    {"IPv64-Konto", "IPv64 account"},
	"m_off":        {"Schutz ausschalten", "Switch protection off"},
	"m_on":         {"Schutz einschalten", "Switch protection on"},
	"mi_basic":     {"%d von %d an", "%d of %d on"},
	"mi_ports":     {"%d geschlossen, %d eingeschränkt", "%d closed, %d restricted"},
	"mi_allow":     {"%d Einträge", "%d entries"},
	"mi_key":       {"API-Key hinterlegt", "API key stored"},
	"mi_nokey":     {"kein API-Key", "no API key"},
	"off_ask":      {"Schutz ausschalten? Alle Regeln von Secure64 werden entfernt, deine Einstellungen bleiben.", "Switch protection off? All rules of Secure64 are removed, your settings stay."},
	"off_done":     {"Schutz ist aus. Alle Regeln von Secure64 sind entfernt.", "Protection is off. All rules of Secure64 are removed."},
	"bye":          {"Bis bald.", "Goodbye."},

	// applying
	"ap_loading":    {"Listen werden geladen …", "Loading lists …"},
	"ap_done":       {"Schutz ist aktiv: %d Listen mit %s Einträgen.", "Protection is active: %d lists with %s entries."},
	"ap_failed":     {"Das hat nicht geklappt: %s", "That did not work: %s"},
	"ap_restored":   {"Der vorherige Zustand ist wiederhergestellt.", "The previous state is restored."},
	"ap_confirm_h":  {"Die neuen Regeln sind aktiv. Falls du dich ausgesperrt hast, tu einfach nichts: Nach %d Sekunden wird alles automatisch zurückgenommen.", "The new rules are active. If you locked yourself out, just do nothing: after %d seconds everything is taken back automatically."},
	"ap_confirm":    {"Alles in Ordnung? Mit Enter bestätigen", "Everything fine? Confirm with Enter"},
	"ap_kept":       {"Bestätigt. Die Änderung bleibt.", "Confirmed. The change stays."},
	"ap_rolled":     {"Nicht bestätigt: Die Änderung wurde zurückgenommen.", "Not confirmed: the change was taken back."},
	"ap_changes":    {"Änderungen jetzt anwenden?", "Apply the changes now?"},
	"ap_discard":    {"Änderungen verworfen.", "Changes discarded."},
	"ap_service":    {"Automatische Aktualisierung eingerichtet (%s).", "Automatic update set up (%s)."},
	"ap_skip":       {"Liste „%s“ ist nicht aktiv: %s", "List “%s” is not active: %s"},
	"ap_warn_hits":  {"Dieses System kann gesperrte Adressen nicht einzeln zählen (keine Top-Liste).", "This system cannot count blocked addresses individually (no top list)."},
	"ap_warn_dyn":   {"Dieses System kann Verbindungen nicht je Adresse begrenzen: SSH-Bremse, Flutschutz und Portscan-Falle sind hier ohne Wirkung.", "This system cannot limit connections per address: SSH brake, flood limit and port scan trap have no effect here."},
	"ap_warn_scan":  {"Die Portscan-Falle gibt es nur mit nftables; sie ist hier ohne Wirkung.", "The port scan trap needs nftables; it has no effect here."},
	"ap_warn_v6":    {"ip6tables fehlt: IPv6 wird nicht gefiltert.", "ip6tables is missing: IPv6 is not filtered."},
	"ap_warn_other": {"Hinweis der Firewall: %s", "Note from the firewall: %s"},
	"err_needkey":   {"braucht einen API-Key (Menü „IPv64-Konto“)", "needs an API key (menu “IPv64 account”)"},
	"err_badkey":    {"ipv64.net hat den API-Key nicht angenommen", "ipv64.net did not accept the API key"},
	"err_noteligib": {"dein Konto darf die v64 Blocklist nicht abrufen (ab Home / Supporter oder mit aktivem Honeypot64-Sensor)", "your account may not fetch the v64 Blocklist (from Home / Supporter or with an active Honeypot64 sensor)"},
	"err_nocache":   {"Download fehlgeschlagen (%s)", "download failed (%s)"},
	"err_stale":     {"Liste „%s“ konnte nicht aktualisiert werden, die letzte Kopie bleibt aktiv (%s).", "List “%s” could not be updated, the last copy stays active (%s)."},
	"mi_lists":      {"%d gewählt", "%d chosen"},
	"k_pingoff":     {"Ping nicht beantwortet", "Ping not answered"},

	// lists
	"l_title":      {"Blocklisten", "Block lists"},
	"l_intro":      {"Eine Blocklist ist eine Liste von Adressen, die angreifen. Deine Firewall verwirft alles, was von dort kommt.", "A block list is a list of addresses that attack. Your firewall drops everything coming from there."},
	"l_risk":       {"Fehlalarme:", "False positives:"},
	"risk0":        {"sehr selten", "very rare"},
	"risk1":        {"selten", "rare"},
	"risk2":        {"möglich", "possible"},
	"risk3":        {"sperrt bewusst eine ganze Gruppe", "blocks a whole group on purpose"},
	"l_entries":    {"%s Einträge", "%s entries"},
	"l_more":       {"Mehr Listen anzeigen", "Show more lists"},
	"l_less":       {"Weniger Listen anzeigen", "Show fewer lists"},
	"l_countries":  {"Länder sperren", "Block countries"},
	"l_countries0": {"keine", "none"},
	"l_toggle":     {"Nummer zum Umschalten, 0 = zurück:", "Number to toggle, 0 = back:"},
	"l_v64_key":    {"Die v64 Blocklist gibt es nur mit einem IPv64-Konto: ab Home / Supporter oder kostenlos, wenn ein Honeypot64-Sensor deines Kontos Angriffe meldet (Node64).", "The v64 Blocklist is only available with an IPv64 account: from Home / Supporter, or free when a Honeypot64 sensor of your account reports attacks (Node64)."},
	"l_big":        {"Diese Liste hat %s Einträge. Auf kleinen Geräten kostet das spürbar Arbeitsspeicher.", "This list has %s entries. On small devices that costs noticeable memory."},
	"c_title":      {"Länder sperren", "Block countries"},
	"c_intro":      {"Sperrt alle Netze, die einem Land zugeteilt sind. Das trifft auch Reisende und VPN-Nutzer aus diesem Land – und sagt nur, wem ein Netz gehört, nicht wo ein Gerät steht.", "Blocks all networks assigned to a country. That also hits travellers and VPN users from that country - and only says who owns a network, not where a device is."},
	"c_current":    {"Gesperrt:", "Blocked:"},
	"c_ask":        {"Ländercode eingeben (z. B. CN) zum Sperren oder Entsperren, 0 = zurück:", "Enter a country code (e.g. CN) to block or unblock, 0 = back:"},
	"c_unknown":    {"Diesen Ländercode kenne ich nicht.", "I do not know this country code."},
	"c_added":      {"%s (%s, %s Netze) wird gesperrt.", "%s (%s, %s networks) will be blocked."},
	"c_removed":    {"%s wird nicht mehr gesperrt.", "%s is no longer blocked."},
	"c_own":        {"Vorsicht: Sperrst du dein eigenes Land, kommst du selbst nur noch über die Freigabeliste auf den Server.", "Careful: if you block your own country, you only reach the server through the allow list."},

	// basic
	"b_title":     {"Basis-Schutz", "Basic protection"},
	"b_intro":     {"Grundregeln für alles, was an diesen Server gerichtet ist. Durchgeleiteter Verkehr (Router, Docker-Netze) bleibt unberührt.", "Basic rules for everything addressed to this server. Forwarded traffic (router, Docker networks) is left alone."},
	"b_invalid":   {"Ungültige Pakete verwerfen", "Drop invalid packets"},
	"b_invalid_d": {"Pakete, die zu keiner bekannten Verbindung gehören. Das sind Störungen oder Tricks von Scannern.", "Packets that belong to no known connection. These are glitches or scanner tricks."},
	"b_ssh":       {"SSH-Bremse", "SSH brake"},
	"b_ssh_d":     {"Höchstens %d neue SSH-Verbindungen pro Minute je Adresse (Port %s). Bremst Passwort-Rater aus.", "At most %d new SSH connections per minute and address (port %s). Slows down password guessers."},
	"b_scan":      {"Portscan-Falle", "Port scan trap"},
	"b_scan_d":    {"Wer in einer Minute mehr als %d verschiedene geschlossene Ports abklopft, wird für eine Stunde ganz gesperrt.", "Whoever tries more than %d different closed ports within a minute is blocked completely for one hour."},
	"b_syn":       {"Schutz vor Verbindungsfluten", "Connection flood limit"},
	"b_syn_d":     {"Höchstens %d neue Verbindungen pro Sekunde je Adresse (SYN-Flood).", "At most %d new connections per second and address (SYN flood)."},
	"b_ping":      {"Auf Ping antworten", "Answer ping"},
	"b_ping_d":    {"Aus = der Server antwortet nicht mehr auf Ping. Macht ihn unauffälliger, erschwert aber die Fehlersuche.", "Off = the server no longer answers ping. Makes it less visible but troubleshooting harder."},
	"b_unsupp":    {"auf diesem System nicht verfügbar", "not available on this system"},

	// ports
	"p_title":     {"Ports dieses Servers", "Ports of this server"},
	"p_intro":     {"Jedes Programm, das von außen erreichbar ist, lauscht auf einem Port. Schließe, was niemand von außen braucht.", "Every program that can be reached from outside listens on a port. Close what nobody outside needs."},
	"p_col":       {" Nr  Port        Programm            Zustand", " No  Port        Program             State"},
	"p_open":      {"offen für alle", "open for everyone"},
	"p_local":     {"nur lokal (von außen nicht erreichbar)", "local only (not reachable from outside)"},
	"p_closed":    {"geschlossen", "closed"},
	"p_restr":     {"nur für: %s", "only for: %s"},
	"p_notlisten": {"(lauscht gerade nicht)", "(not listening right now)"},
	"p_none":      {"Kein Programm lauscht auf einem Port.", "No program is listening on a port."},
	"p_allow_h":   {"Adressen auf der Freigabeliste (auch deine eigene) kommen immer durch. Teste einen geschlossenen Port deshalb von einem anderen Gerät.", "Addresses on the allow list (yours too) always get through. So test a closed port from another device."},
	"p_ufw":       {"ufw ist aktiv. Was ufw sperrt, bleibt gesperrt – Secure64 kann zusätzlich schließen, aber nichts öffnen, was ufw sperrt.", "ufw is active. What ufw blocks stays blocked - Secure64 can close more, but cannot open what ufw blocks."},
	"p_firewalld": {"firewalld läuft. Was firewalld sperrt, bleibt gesperrt – Secure64 kann zusätzlich schließen, aber nichts öffnen, was firewalld sperrt.", "firewalld is running. What firewalld blocks stays blocked - Secure64 can close more, but cannot open what firewalld blocks."},
	"p_docker":    {"Docker veröffentlicht Ports an ufw und firewalld vorbei. Secure64 schließt auch diese Ports.", "Docker publishes ports past ufw and firewalld. Secure64 closes these ports too."},
	"p_ask":       {"Nummer wählen, p = anderen Port eingeben, 0 = zurück:", "Choose a number, p = enter another port, 0 = back:"},
	"p_enter":     {"Port eingeben (z. B. 8080 oder 53/udp):", "Enter a port (e.g. 8080 or 53/udp):"},
	"p_badport":   {"Das ist kein gültiger Port.", "That is not a valid port."},
	"p_choose":    {"Port %s – was soll gelten?", "Port %s - what shall apply?"},
	"p_o1":        {"Offen für alle", "Open for everyone"},
	"p_o2":        {"Nur für bestimmte Adressen", "Only for certain addresses"},
	"p_o3":        {"Geschlossen", "Closed"},
	"p_addrs":     {"Adressen oder Netze, mit Komma getrennt (z. B. 203.0.113.5, 10.0.0.0/8):", "Addresses or networks, separated by commas (e.g. 203.0.113.5, 10.0.0.0/8):"},
	"p_badaddr":   {"Nicht erkannt: %s", "Not recognized: %s"},
	"p_noaddr":    {"Keine gültige Adresse eingegeben, nichts geändert.", "No valid address entered, nothing changed."},
	"p_ssh_warn":  {"Auf Port %d läuft dein SSH-Zugang. Wenn du ihn schließt, kommst du nur noch von Adressen auf der Freigabeliste auf den Server.", "Port %d is your SSH access. If you close it, you only reach the server from addresses on the allow list."},
	"p_ssh_ask":   {"Wirklich ändern?", "Really change it?"},

	// stats
	"s_title":    {"Statistik", "Statistics"},
	"s_since":    {"Gezählt seit %s", "Counted since %s"},
	"s_col":      {" Regel                              heute                    gesamt", " Rule                               today                    total"},
	"s_pk":       {"%s Pakete", "%s packets"},
	"s_none":     {"Noch nichts gesperrt. Schau später wieder vorbei.", "Nothing blocked yet. Check again later."},
	"s_top":      {"Am häufigsten gesperrt (letzte 24 Stunden):", "Blocked most often (last 24 hours):"},
	"s_banned":   {"Von der Portscan-Falle gerade gesperrt: %d", "Currently banned by the port scan trap: %d"},
	"s_unban":    {"u = Adresse entsperren, Enter = zurück:", "u = unban an address, Enter = back:"},
	"s_unban_a":  {"Welche Adresse entsperren?", "Which address shall be unbanned?"},
	"s_unban_k":  {"%s ist entsperrt.", "%s is unbanned."},
	"s_unban_f":  {"Diese Adresse ist nicht gesperrt.", "This address is not banned."},
	"s_inactive": {"Der Schutz ist aus, es wird nichts gezählt.", "Protection is off, nothing is counted."},
	"k_out":      {"ausgehend", "outgoing"},
	"k_country":  {"Land %s", "Country %s"},
	"k_ban":      {"Portscan-Falle: gesperrte Adressen", "Port scan trap: banned addresses"},
	"k_scan":     {"Portscan-Falle: Sperren verhängt", "Port scan trap: bans issued"},
	"k_port":     {"Port %s", "Port %s"},

	// allow list
	"a_title":  {"Freigabeliste", "Allow list"},
	"a_intro":  {"Adressen und Netze auf dieser Liste werden nie gesperrt – weder von Blocklisten noch vom Basis-Schutz noch von geschlossenen Ports.", "Addresses and networks on this list are never blocked - not by block lists, not by the basic protection, not by closed ports."},
	"a_none":   {"Die Liste ist leer.", "The list is empty."},
	"a_ask":    {"a = hinzufügen, Nummer = entfernen, 0 = zurück:", "a = add, number = remove, 0 = back:"},
	"a_enter":  {"Adresse oder Netz (z. B. 203.0.113.5 oder 2001:db8::/48):", "Address or network (e.g. 203.0.113.5 or 2001:db8::/48):"},
	"a_bad":    {"Das ist keine gültige Adresse.", "That is not a valid address."},
	"a_you":    {"deine Adresse", "your address"},
	"a_self":   {"Das ist die Adresse, von der du gerade verbunden bist. Ohne sie auf der Liste kannst du dich aussperren.", "This is the address you are connected from right now. Without it on the list you can lock yourself out."},
	"a_rm_ask": {"Wirklich entfernen?", "Really remove it?"},

	// account
	"k_title":    {"IPv64-Konto", "IPv64 account"},
	"k_intro":    {"Mit einem API-Key holt Secure64 die v64 Blocklist deines Kontos. Den Key findest du auf ipv64.net unter „Account“. Er wird nur auf diesem Server gespeichert (nur für root lesbar) und nur an ipv64.net gesendet.", "With an API key Secure64 fetches the v64 Blocklist of your account. You find the key on ipv64.net under “Account”. It is stored only on this server (readable by root only) and sent only to ipv64.net."},
	"k_set":      {"API-Key: hinterlegt (endet auf …%s)", "API key: stored (ends with …%s)"},
	"k_unset":    {"API-Key: keiner hinterlegt", "API key: none stored"},
	"k_elig":     {"Dein Konto darf die v64 Blocklist abrufen.", "Your account may fetch the v64 Blocklist."},
	"k_notelig":  {"Dein Konto darf die v64 Blocklist derzeit nicht abrufen. Möglich ist das ab Home / Supporter – oder kostenlos, wenn ein Honeypot64-Sensor deines Kontos in den letzten 7 Tagen gemeldet hat (Node64).", "Your account may not fetch the v64 Blocklist at the moment. It is possible from Home / Supporter - or free when a Honeypot64 sensor of your account reported within the last 7 days (Node64)."},
	"k_ask":      {"k = Key eingeben, d = Key löschen, 0 = zurück:", "k = enter key, d = delete key, 0 = back:"},
	"k_enter":    {"API-Key einfügen (leer = abbrechen):", "Paste the API key (empty = cancel):"},
	"k_checking": {"Key wird bei ipv64.net geprüft …", "Checking the key with ipv64.net …"},
	"k_saved":    {"Key gespeichert.", "Key saved."},
	"k_deleted":  {"Key gelöscht. Die v64 Blocklist ist damit abgewählt.", "Key deleted. The v64 Blocklist is deselected with it."},
	"k_unreach":  {"ipv64.net ist gerade nicht erreichbar: %s", "ipv64.net is not reachable right now: %s"},
	"k_v64_on":   {"v64 Blocklist jetzt einschalten?", "Switch on the v64 Blocklist now?"},
}
