package runner

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// NonDumpable makes this process non-dumpable (PR_SET_DUMPABLE 0): another process of the same uid can then trace
// it, read its memory (/proc/<pid>/mem, process_vm_readv) or take its descriptors (pidfd_getfd) only with
// CAP_SYS_PTRACE, which nothing in a runner container has. execve resets it, so each runnerd process sets its own.
func NonDumpable() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("runner: PR_SET_DUMPABLE: %w", err)
	}
	return nil
}

// Dumpable reports this process's dumpable state (tests, diagnostics).
func Dumpable() (bool, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	return v != 0, err
}

// Confine is PID 1's first step in a runner container: non-dumpable, then the filter (FilterProgram over
// FilterDenied) on every thread of this process (SECCOMP_FILTER_FLAG_TSYNC), inherited by everything it starts and
// kept across execve. no_new_privs is set first (Docker's no-new-privileges sets it already; the kernel requires it
// for an unprivileged filter).
func Confine() error { return ConfineWith(nil) }

// ConfineWith is Confine with more calls refused (names of FilterToMeasure): how the runsc job measures which of them
// rootless runsc runs without. PID 1 uses Confine.
func ConfineWith(extra []string) error {
	if err := NonDumpable(); err != nil {
		return err
	}
	prog, err := FilterProgram(runtime.GOARCH, FilterDenied, extra)
	if err != nil {
		return err
	}
	return installFilter(prog)
}

func installFilter(prog []Instr) error {
	f := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		f[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	fp := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	runtime.LockOSThread() // no_new_privs is per thread until TSYNC copies it to the others
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("runner: PR_SET_NO_NEW_PRIVS: %w", err)
	}
	if r, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&fp))); errno != 0 {
		return fmt.Errorf("runner: seccomp: %w", errno)
	} else if r != 0 { // TSYNC: the id of a thread that couldn't take the filter
		return fmt.Errorf("runner: seccomp: thread %d can't take the filter", r)
	}
	runtime.KeepAlive(f)
	return nil
}
