// Package sys connects Secure64 CLI to the system: the timer that keeps the lists fresh, loading the rules at boot
// and the watchdog that takes a change back when it is not confirmed.
package sys

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ipv64net/secure64-cli/internal/config"
)

// FixPath adds the directories of the firewall tools; cron and sudo often run without them.
func FixPath() {
	os.Setenv("PATH", os.Getenv("PATH")+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
}

// IsRoot reports whether the program may change the firewall.
func IsRoot() bool { return os.Geteuid() == 0 }

// Exe is the absolute path of this program (for units and cron).
func Exe() string {
	p, err := os.Executable()
	if err != nil {
		return "secure64"
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p
}

// Root of the file system (tests).
var root = "/"

func at(p string) string { return filepath.Join(root, p) }

func hasSystemd() bool {
	_, err := os.Stat(at("run/systemd/system"))
	if err != nil {
		return false
	}
	_, err = exec.LookPath("systemctl")
	return err == nil
}

const (
	unitUpdate = "etc/systemd/system/secure64.service"
	unitTimer  = "etc/systemd/system/secure64.timer"
	unitBoot   = "etc/systemd/system/secure64-boot.service"
	cronFile   = "etc/cron.d/secure64"
	periodic   = "etc/periodic/15min/secure64"
	localStart = "etc/local.d/secure64.start"
)

// Unit texts; %s is the path of the program.
const (
	textUpdate = `[Unit]
Description=Secure64 CLI: update block lists
Documentation=https://ipv64.net/v64_secure
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=%s update --quiet
Nice=10
`
	textTimer = `[Unit]
Description=Secure64 CLI: update block lists every 30 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=30min
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
`
	textBoot = `[Unit]
Description=Secure64 CLI: load firewall rules
Documentation=https://ipv64.net/v64_secure
After=local-fs.target nftables.service ufw.service firewalld.service
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s apply --cached --quiet

[Install]
WantedBy=multi-user.target
`
)

// InstallService sets up the regular update and loading at boot. kind: "systemd", "cron", "openrc" or "" when this
// system offers none of them (then the user has to call "secure64 update" regularly).
func InstallService() (kind string, err error) {
	exe := Exe()
	if strings.ContainsAny(exe, " \t\n%\"'\\") {
		return "", fmt.Errorf("unusual program path %q", exe)
	}
	switch {
	case hasSystemd():
		for f, text := range map[string]string{unitUpdate: fmt.Sprintf(textUpdate, exe), unitTimer: textTimer, unitBoot: fmt.Sprintf(textBoot, exe)} {
			if err := os.WriteFile(at(f), []byte(text), 0o644); err != nil {
				return "", err
			}
		}
		for _, args := range [][]string{{"daemon-reload"}, {"enable", "--quiet", "secure64-boot.service"}, {"enable", "--quiet", "--now", "secure64.timer"}} {
			if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
				return "", fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
			}
		}
		return "systemd", nil
	case isDir(at("etc/cron.d")):
		text := "# Secure64 CLI: keep the block lists fresh and load the rules at boot\n" +
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
			"*/30 * * * * root " + exe + " update --quiet\n@reboot root " + exe + " apply --cached --quiet\n"
		return "cron", os.WriteFile(at(cronFile), []byte(text), 0o644)
	case isDir(at("etc/periodic/15min")): // Alpine: busybox crond runs these scripts
		if err := os.WriteFile(at(periodic), []byte("#!/bin/sh\nexec "+exe+" update --quiet\n"), 0o755); err != nil {
			return "", err
		}
		if !isDir(at("etc/local.d")) { // nothing loads the rules at boot: the first update does
			return "openrc", nil
		}
		if err := os.WriteFile(at(localStart), []byte("#!/bin/sh\n"+exe+" apply --cached --quiet\n"), 0o755); err != nil {
			return "", err
		}
		_ = exec.Command("rc-update", "add", "local", "default").Run()
		return "openrc", nil
	}
	return "", nil
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// ServiceKind reports which kind of regular update is set up ("" = none).
func ServiceKind() string {
	switch {
	case exists(at(unitTimer)):
		return "systemd"
	case exists(at(cronFile)):
		return "cron"
	case exists(at(periodic)):
		return "openrc"
	}
	return ""
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// RemoveService takes the regular update and loading at boot away again.
func RemoveService() {
	if exists(at(unitTimer)) || exists(at(unitBoot)) {
		_ = exec.Command("systemctl", "disable", "--quiet", "--now", "secure64.timer").Run()
		_ = exec.Command("systemctl", "disable", "--quiet", "secure64-boot.service").Run()
	}
	had := false
	for _, f := range []string{unitUpdate, unitTimer, unitBoot} {
		if os.Remove(at(f)) == nil {
			had = true
		}
	}
	if had {
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
	for _, f := range []string{cronFile, periodic, localStart} {
		os.Remove(at(f))
	}
}

// --- watchdog for the confirmation ---

func pendingFile() string { return filepath.Join(config.VarDir(), "pending") }

// StartGuard starts a detached process that calls "secure64 __guard <token> <seconds>": after the time it rolls
// the change back unless Confirm was called. It survives the end of the SSH session - that is its purpose.
// stop ends the watchdog process when it is no longer needed (it would do nothing anyway once the change is
// confirmed or replaced by a newer one).
func StartGuard(seconds int) (stop func(), err error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(buf)
	if err := os.MkdirAll(config.VarDir(), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pendingFile(), []byte(token), 0o600); err != nil {
		return nil, err
	}
	exe, secs := Exe(), fmt.Sprint(seconds)
	if hasSystemd() {
		if _, err := exec.LookPath("systemd-run"); err == nil {
			// own unit: not part of the SSH session, so it is not stopped with it
			unit := "secure64-guard-" + token
			if exec.Command("systemd-run", "--quiet", "--collect", "--unit="+unit, exe, "__guard", token, secs).Run() == nil {
				return func() { _ = exec.Command("systemctl", "stop", "--quiet", unit+".service").Run() }, nil
			}
		}
	}
	cmd := exec.Command(exe, "__guard", token, secs)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		os.Remove(pendingFile())
		return nil, err
	}
	return func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}, nil
}

// Confirm keeps the change: the watchdog finds no pending change and does nothing.
func Confirm() { os.Remove(pendingFile()) }

// Pending reports whether the change with this token still waits for its confirmation.
func Pending(token string) bool {
	b, err := os.ReadFile(pendingFile())
	return err == nil && token != "" && strings.TrimSpace(string(b)) == token
}

// ErrNoTTY is returned when a confirmation is needed but nobody can give it.
var ErrNoTTY = errors.New("no terminal")
