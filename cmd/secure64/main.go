// Secure64 CLI: first-level protection by IPv64.net for Linux servers. It puts the IPv64.net block lists and a few
// basic rules on nftables (fallback: iptables with ipset), closes ports and shows what was blocked.
package main

import (
	"os"

	"github.com/ipv64net/secure64-cli/internal/app"
	"github.com/ipv64net/secure64-cli/internal/lists"
)

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "dev"

func main() {
	app.Version, lists.Version = version, version
	os.Exit(app.Run(os.Args[1:]))
}
