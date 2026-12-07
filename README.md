# Secure64 CLI

First-level protection by [IPv64.net](https://ipv64.net/v64_secure) for Linux servers: a small interactive
command-line tool that keeps known attackers out before they reach your services.

Deutsche Fassung: [README.de.md](README.de.md)

```
 Secure64 CLI · First-level protection by IPv64.net
 ───────────────────────────────────────────────────
 Protection: ACTIVE  (nftables)
 Lists:   3 active · 27,375 entries · updated 12 min ago
 Today:   1,842 packets blocked (112.4 kB)

  1  Choose block lists       3 chosen
  2  Basic protection         5 of 5 on
  3  Ports                    1 closed, 0 restricted
  4  Statistics
  5  Allow list               1 entries
  6  IPv64 account            API key stored
  0  Switch protection off
  q  Quit
```

## What it does

- **Block lists.** Puts the [IPv64.net block lists](https://ipv64.net/v64_blocklists) (Spamhaus DROP, FireHOL
  Level 1, blocklist.de, the v64 Blocklist from the Honeypot64 network, countries and more) on your firewall and
  keeps them fresh every 30 minutes. They also protect ports published by Docker.
- **Basic protection.** Five switches, each explained in one sentence: drop invalid packets, SSH brake, port scan
  trap, connection flood limit, answer ping.
- **Ports.** Shows what is listening on your server and lets you close a port or restrict it to certain addresses.
- **Statistics.** What each list and rule has blocked today and in total, and the addresses blocked most often.
- **A safety net.** Your own SSH address is never blocked. Every change must be confirmed within 60 seconds,
  otherwise it is taken back automatically - also when your connection is gone. `secure64 off` removes everything.

It uses **nftables** (one table of its own, `inet secure64`). On old systems without nftables it falls back to
iptables with ipset. Rules of ufw, firewalld, Docker or your own are never touched.

## Install

Debian, Ubuntu, Raspberry Pi OS (package for amd64, arm64, armhf, i386):

```sh
wget https://github.com/ipv64net/secure64-cli/releases/latest/download/secure64_amd64.deb
sudo apt install ./secure64_amd64.deb
```

Every other Linux (amd64, arm64, ARMv7, ARMv6 such as Raspberry Pi 1 and Zero, 386):

```sh
curl -fsSL https://github.com/ipv64net/secure64-cli/releases/latest/download/install.sh | sudo sh
```

The script downloads one file, checks its checksum and puts it to `/usr/local/bin/secure64`. You need `nftables`
(recommended) or `iptables` with `ipset`.

Build it yourself (Go 1.23 or newer, no dependencies besides the standard library):

```sh
make build && sudo install -m 0755 secure64 /usr/local/bin/
```

## Use

```sh
sudo secure64
```

The first start offers a recommended setup: two lists with hardly any false positives and the basic protection.
After that the menu explains everything. The language follows your system (German or English, `--lang de|en`).

Everything in the menu is also a command, for scripts and Ansible:

```
secure64 status                      state, lists, what was blocked today
secure64 on | off                    switch protection on or off (off removes all rules)
secure64 list                        show the block lists
secure64 list add blocklistde_all    choose a list (remove: list remove <id>)
secure64 country add CN RU           block countries
secure64 basic ping off              invalid | ssh | scan | syn | ping
secure64 port 8080 close             close a port (open: port 8080 open)
secure64 port 3306 allow 10.0.0.0/8  only these addresses may connect
secure64 allow add 203.0.113.5       never block this address
secure64 key -                       store the IPv64 API key (read from standard input)
secure64 stats                       statistics
secure64 unban 198.51.100.7          release an address banned by the port scan trap
secure64 update                      download lists now (the timer does this every 30 minutes)
secure64 uninstall                   remove rules, timer and data
```

In a terminal a change must be confirmed with Enter within 60 seconds; `--yes` skips that (scripts).

## The v64 Blocklist

The v64 Blocklist contains the attackers the Honeypot64 sensors of the IPv64.net community are reporting right now.
It needs an IPv64 account: from plan Home / Supporter, or free for accounts with an active Honeypot64 sensor
([Node64](https://node64.de)). Enter your API key under "IPv64 account"; Secure64 fetches the personal list token
with it. The key is stored in `/etc/secure64/config.json` (readable by root only) and is sent to ipv64.net only.

## How it works

| Chain | Hook | What |
|---|---|---|
| `raw` | prerouting, before connection tracking | allow list, then the block lists (also forwarded traffic) |
| `guard` | prerouting, after connection tracking | basic protection and ports - only traffic addressed to this host |
| `out` | output | outgoing lists (botnet control servers, DoH), port scan trap |

- Lists are downloaded over HTTPS from ipv64.net. Every line is parsed as an address or network before it gets
  near the firewall; private and reserved networks and absurdly wide prefixes are refused. Tools are called
  directly, never through a shell.
- List updates replace only the contents of the sets in one transaction; counters and bans stay.
- The port scan trap counts *different* closed ports per source. More than 10 within a minute: banned for one
  hour. A client that keeps retrying one port is no scan. Private networks are never banned.
- Changes start a watchdog first. If the change is not confirmed - or the program dies because your connection is
  gone - the previous settings are restored.
- Updates and loading at boot: systemd timer and service, or cron, or Alpine's periodic scripts.

Files: `/etc/secure64/config.json` (settings), `/var/lib/secure64/` (list cache, statistics).

## Good to know

- **ufw / firewalld:** Secure64 works next to them. It can close more, but it cannot open what they block.
- **Docker:** published ports bypass ufw and firewalld. Secure64 filters before Docker's port forwarding, so block
  lists and closed ports apply to them too.
- **Allow list:** addresses on it pass everything - block lists, basic protection and closed ports. Test a closed
  port from another device.
- Block lists are a filter, not complete protection. Keep your system updated and use keys or strong passwords.

## Roadmap

- Opt-in (off by default): report attackers to Honeypot64 and so contribute to the v64 Blocklist.

## License

Apache-2.0, see [LICENSE](LICENSE). The lists keep the licenses of their sources, see
[ipv64.net/v64_blocklists](https://ipv64.net/v64_blocklists).
