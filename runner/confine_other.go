//go:build !linux

package runner

import "errors"

var errLinuxOnly = errors.New("runner: needs linux (a runner container)")

// NonDumpable needs Linux.
func NonDumpable() error { return errLinuxOnly }

// Dumpable needs Linux.
func Dumpable() (bool, error) { return true, errLinuxOnly }

// Confine needs Linux: runnerd's one-life mode runs only as a runner container's PID 1.
func Confine() error { return errLinuxOnly }

// ConfineWith needs Linux.
func ConfineWith([]string) error { return errLinuxOnly }
