//go:build !linux

package sys

import "os/exec"

func detach(cmd *exec.Cmd) {}

// Lock does nothing outside Linux (the program only works on Linux; this keeps tests building elsewhere).
func Lock() (unlock func()) { return func() {} }
