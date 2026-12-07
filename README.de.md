# Secure64 CLI

First-Level-Protection von [IPv64.net](https://ipv64.net/v64_secure) für Linux-Server: ein kleines, interaktives
Kommandozeilenprogramm, das bekannte Angreifer aussperrt, bevor sie deine Dienste erreichen.

English version: [README.md](README.md)

```
 Secure64 CLI · First-Level-Protection von IPv64.net
 ────────────────────────────────────────────────────
 Schutz:  AKTIV  (nftables)
 Listen:  3 aktiv · 27.375 Einträge · Stand vor 12 Min.
 Heute:   1.842 Pakete gesperrt (112,4 kB)

  1  Blocklisten wählen       3 gewählt
  2  Basis-Schutz             5 von 5 an
  3  Ports                    1 geschlossen, 0 eingeschränkt
  4  Statistik
  5  Freigabeliste            1 Einträge
  6  IPv64-Konto              API-Key hinterlegt
  0  Schutz ausschalten
  q  Beenden
```

## Was es kann

- **Blocklisten.** Bringt die [Blocklisten von IPv64.net](https://ipv64.net/v64_blocklists) (Spamhaus DROP, FireHOL
  Level 1, blocklist.de, die v64 Blocklist aus dem Honeypot64-Netz, Länder und weitere) auf deine Firewall und hält
  sie alle 30 Minuten aktuell. Sie schützen auch Ports, die Docker veröffentlicht.
- **Basis-Schutz.** Fünf Schalter, jeder in einem Satz erklärt: ungültige Pakete verwerfen, SSH-Bremse,
  Portscan-Falle, Schutz vor Verbindungsfluten, auf Ping antworten.
- **Ports.** Zeigt, was auf deinem Server lauscht, und schließt einen Port oder gibt ihn nur für bestimmte
  Adressen frei.
- **Statistik.** Was jede Liste und Regel heute und insgesamt gesperrt hat, dazu die am häufigsten gesperrten
  Adressen.
- **Ein Sicherheitsnetz.** Deine eigene SSH-Adresse wird nie gesperrt. Jede Änderung muss innerhalb von
  60 Sekunden bestätigt werden, sonst wird sie automatisch zurückgenommen – auch wenn deine Verbindung weg ist.
  `secure64 off` entfernt alles wieder.

Secure64 nutzt **nftables** (eine eigene Tabelle `inet secure64`). Auf alten Systemen ohne nftables weicht es auf
iptables mit ipset aus. Regeln von ufw, firewalld, Docker oder deine eigenen werden nie angefasst.

## Installieren

Debian, Ubuntu, Raspberry Pi OS (Paket für amd64, arm64, armhf, i386):

```sh
wget https://github.com/ipv64net/secure64-cli/releases/latest/download/secure64_amd64.deb
sudo apt install ./secure64_amd64.deb
```

Jedes andere Linux (amd64, arm64, ARMv7, ARMv6 wie Raspberry Pi 1 und Zero, 386):

```sh
curl -fsSL https://github.com/ipv64net/secure64-cli/releases/latest/download/install.sh | sudo sh
```

Das Skript lädt eine Datei, prüft ihre Prüfsumme und legt sie nach `/usr/local/bin/secure64`. Du brauchst
`nftables` (empfohlen) oder `iptables` mit `ipset`.

Selbst bauen (Go 1.23 oder neuer, keine Abhängigkeiten außer der Standardbibliothek):

```sh
make build && sudo install -m 0755 secure64 /usr/local/bin/
```

## Benutzen

```sh
sudo secure64
```

Der erste Start bietet einen empfohlenen Schutz an: zwei Listen mit kaum Fehlalarmen und den Basis-Schutz. Danach
erklärt das Menü alles. Die Sprache richtet sich nach deinem System (Deutsch oder Englisch, `--lang de|en`).

Alles aus dem Menü gibt es auch als Befehl, für Skripte und Ansible:

```
secure64 status                      Zustand, Listen, was heute gesperrt wurde
secure64 on | off                    Schutz ein- oder ausschalten (off entfernt alle Regeln)
secure64 list                        Blocklisten anzeigen
secure64 list add blocklistde_all    Liste wählen (abwählen: list remove <id>)
secure64 country add CN RU           Länder sperren
secure64 basic ping off              invalid | ssh | scan | syn | ping
secure64 port 8080 close             Port schließen (öffnen: port 8080 open)
secure64 port 3306 allow 10.0.0.0/8  nur diese Adressen dürfen verbinden
secure64 allow add 203.0.113.5       diese Adresse nie sperren
secure64 key -                       IPv64-API-Key hinterlegen (liest von der Standardeingabe)
secure64 stats                       Statistik
secure64 unban 198.51.100.7          Adresse aus der Portscan-Falle entlassen
secure64 update                      Listen jetzt laden (der Timer macht das alle 30 Minuten)
secure64 uninstall                   Regeln, Timer und Daten entfernen
```

Im Terminal muss eine Änderung innerhalb von 60 Sekunden mit Enter bestätigt werden; `--yes` überspringt das
(Skripte).

## Die v64 Blocklist

Die v64 Blocklist enthält die Angreifer, die die Honeypot64-Sensoren der IPv64.net-Community gerade melden. Sie
braucht ein IPv64-Konto: ab Klasse Home / Supporter, oder kostenlos für Konten mit einem aktiven Honeypot64-Sensor
([Node64](https://node64.de)). Trage deinen API-Key unter „IPv64-Konto“ ein; Secure64 holt damit das persönliche
Listen-Token. Der Key liegt in `/etc/secure64/config.json` (nur für root lesbar) und geht nur an ipv64.net.

## So funktioniert es

| Kette | Einhängepunkt | Was |
|---|---|---|
| `raw` | prerouting, vor der Verbindungsverfolgung | Freigabeliste, dann die Blocklisten (auch durchgeleiteter Verkehr) |
| `guard` | prerouting, nach der Verbindungsverfolgung | Basis-Schutz und Ports – nur Verkehr an diesen Server |
| `out` | output | ausgehende Listen (Botnetz-Steuerserver, DoH), Portscan-Falle |

- Die Listen kommen per HTTPS von ipv64.net. Jede Zeile wird als Adresse oder Netz gelesen, bevor sie in die Nähe
  der Firewall kommt; private und reservierte Netze und unsinnig große Bereiche werden abgelehnt. Werkzeuge werden
  direkt aufgerufen, nie über eine Shell.
- Eine Aktualisierung ersetzt nur die Inhalte der Listen in einem Schritt; Zähler und Sperren bleiben.
- Die Portscan-Falle zählt *verschiedene* geschlossene Ports je Absender. Mehr als 10 in einer Minute: eine Stunde
  gesperrt. Wer immer wieder denselben Port probiert, ist kein Scan. Private Netze werden nie gesperrt.
- Vor jeder Änderung startet ein Wächter. Wird die Änderung nicht bestätigt – oder stirbt das Programm, weil deine
  Verbindung weg ist –, kommen die vorherigen Einstellungen zurück.
- Aktualisierung und Laden beim Systemstart: systemd-Timer und -Dienst, sonst cron, sonst die periodic-Skripte von
  Alpine.

Dateien: `/etc/secure64/config.json` (Einstellungen), `/var/lib/secure64/` (Listen-Kopie, Statistik).

## Gut zu wissen

- **ufw / firewalld:** Secure64 arbeitet daneben. Es kann zusätzlich schließen, aber nichts öffnen, was sie
  sperren.
- **Docker:** Veröffentlichte Ports laufen an ufw und firewalld vorbei. Secure64 filtert vor der Weiterleitung von
  Docker, Blocklisten und geschlossene Ports gelten deshalb auch dort.
- **Freigabeliste:** Adressen darauf kommen überall durch – Blocklisten, Basis-Schutz und geschlossene Ports.
  Teste einen geschlossenen Port von einem anderen Gerät.
- Blocklisten sind ein Filter, kein vollständiger Schutz. Halte dein System aktuell und nutze Schlüssel oder
  starke Passwörter.

## Geplant

- Opt-in (standardmäßig aus): Angreifer an Honeypot64 melden und so zur v64 Blocklist beitragen.

## Lizenz

Apache-2.0, siehe [LICENSE](LICENSE). Für die Listen gelten die Lizenzen ihrer Quellen, siehe
[ipv64.net/v64_blocklists](https://ipv64.net/v64_blocklists).
