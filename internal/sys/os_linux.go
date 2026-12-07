package sys

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/ipv64net/secure64-cli/internal/config"
)

// detach puts the process into its own session, so it outlives the terminal.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
}

// Lock makes sure only one process changes the rules at a time (timer and menu); it waits for the other one.
func Lock() (unlock func()) {
	_ = os.MkdirAll(config.VarDir(), 0o700)
	f, err := os.OpenFile(filepath.Join(config.VarDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return func() {}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}
