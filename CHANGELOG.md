# Changelog – Secure64 CLI

## Unreleased

## 0.1.0 – 2026-12-07

First version.

- Interactive menu (German and English) and the same functions as commands.
- Block lists of IPv64.net on nftables, fallback iptables with ipset; update every 30 minutes; countries.
- v64 Blocklist with the API key of an IPv64 account.
- Basic protection: invalid packets, SSH brake, port scan trap, connection flood limit, ping.
- Ports: close or restrict to addresses, also ports published by Docker.
- Statistics per list and rule, most blocked addresses.
- Safety net: own SSH address on the allow list, confirmation within 60 seconds with automatic rollback.
- Packages for Debian/Ubuntu (amd64, arm64, armhf, i386) and an install script.
