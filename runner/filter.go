package runner

import (
	"fmt"
	"slices"
)

// runnerd's own system call filter (the per-task sandbox design §3, docs/22 §3 "Narrow seccomp instead of none"). Docker's seccomp
// profile is off for the runner (rootless runsc needs the user namespaces it refuses), so runnerd's PID 1 installs a
// filter on itself before anything else, which its child, runsc and everything runsc starts inherit: calls runsc
// never makes and that widen the guest kernel's surface for a process that got out of gVisor and runsc's jail answer
// EPERM. Calls of another architecture's table (i386 through int 0x80, x32) are refused too, so the list can't be
// sidestepped by number.
//
// Filters stack, and the stricter action wins: a sandboxed workload's calls, which gVisor's systrap platform traps
// (SECCOMP_RET_TRAP, which takes precedence over ERRNO), still reach gVisor's kernel; this filter acts only on the
// host processes (runnerd, runsc, the gofer, the Sentry and its stubs).

// FilterDenied is what the filter refuses: keyrings, bpf, perf events, userfaultfd, io_uring, kexec and kernel
// modules, calls rootless runsc isn't expected to make; and, measured against real rootless runsc 20261012.0
// (systrap) on the throwaway gate of 2026-12-15 (TestFilterMeasure: each alone "runs: can be refused"), reading or
// writing another process's memory, taking its descriptors, and SysV IPC (gVisor's Sentry implements the sandbox's
// own IPC; runsc makes none on the host).
var FilterDenied = []string{
	"add_key", "request_key", "keyctl",
	"bpf", "perf_event_open", "userfaultfd",
	"io_uring_setup", "io_uring_enter", "io_uring_register",
	"kexec_load", "kexec_file_load",
	"init_module", "finit_module", "delete_module",
	"process_vm_readv", "process_vm_writev", "pidfd_getfd",
	"shmget", "shmat", "shmctl", "shmdt", "semget", "semop", "semctl", "semtimedop", "msgget", "msgsnd", "msgrcv", "msgctl",
}

// FilterDeniedFamilies are the socket families the filter refuses in socket and socketpair (their first argument):
// AF_VSOCK, a guest's channel to its host, which isn't namespaced per network namespace, so a process that got out of
// gVisor and runsc's jail could send its own task's data to the host past gatewayd wherever the VM has a vsock device
// (go-live review L3). Rootless runsc makes none (TestFilterMeasure, as released).
var FilterDeniedFamilies = []uint32{afVsock}

const afVsock = 40 // AF_VSOCK

// socketCalls are the calls whose first argument is a socket family (FilterDeniedFamilies).
var socketCalls = []string{"socket", "socketpair"}

// FilterToMeasure would also be refused if runsc's rootless path allowed it. Measured (2026-12-15, the throwaway gate):
// rootless runsc's systrap platform breaks without ptrace (it sets up its stub processes with it), so ptrace stays
// allowed: PID 1's non-dumpable state is what keeps the sandbox's uid from tracing it (ptrace access to a non-dumpable
// process needs CAP_SYS_PTRACE, which nothing in the container has). TestFilterMeasure keeps measuring it.
var FilterToMeasure = []string{"ptrace"}

// syscallNumbers: the filter's calls, by architecture (Linux's tables; checked against golang.org/x/sys/unix on
// Linux by TestFilterNumbers).
var syscallNumbers = map[string]map[string]uint32{
	"amd64": {
		"add_key": 248, "request_key": 249, "keyctl": 250, "bpf": 321, "perf_event_open": 298, "userfaultfd": 323,
		"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "kexec_load": 246, "kexec_file_load": 320,
		"init_module": 175, "finit_module": 313, "delete_module": 176,
		"ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "pidfd_getfd": 438,
		"shmget": 29, "shmat": 30, "shmctl": 31, "shmdt": 67, "semget": 64, "semop": 65, "semctl": 66, "semtimedop": 220,
		"msgget": 68, "msgsnd": 69, "msgrcv": 70, "msgctl": 71, "socket": 41, "socketpair": 53,
	},
	"arm64": {
		"add_key": 217, "request_key": 218, "keyctl": 219, "bpf": 280, "perf_event_open": 241, "userfaultfd": 282,
		"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "kexec_load": 104, "kexec_file_load": 294,
		"init_module": 105, "finit_module": 273, "delete_module": 106,
		"ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271, "pidfd_getfd": 438,
		"shmget": 194, "shmat": 196, "shmctl": 195, "shmdt": 197, "semget": 190, "semop": 193, "semctl": 191, "semtimedop": 192,
		"msgget": 186, "msgsnd": 189, "msgrcv": 188, "msgctl": 187, "socket": 198, "socketpair": 199,
	},
}

// auditArch is each architecture's AUDIT_ARCH value (seccomp_data.arch).
var auditArch = map[string]uint32{"amd64": 0xc000003e, "arm64": 0xc00000b7}

// x32Bit marks x32 system call numbers on amd64 (__X32_SYSCALL_BIT).
const x32Bit = 0x40000000

// Classic BPF, as seccomp runs it (linux/filter.h, linux/seccomp.h).
const (
	bpfLD           = 0x00
	bpfW            = 0x00
	bpfABS          = 0x20
	bpfJMP          = 0x05
	bpfJEQ          = 0x10
	bpfJGE          = 0x30
	bpfK            = 0x00
	bpfRET          = 0x06
	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000
	errnoEPERM      = 1
	offNr           = 0  // seccomp_data.nr
	offArch         = 4  // seccomp_data.arch
	offArg0         = 16 // seccomp_data.args[0], its low 32 bits (amd64 and arm64 are little-endian)
)

// Instr is one classic BPF instruction (struct sock_filter).
type Instr struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

// FilterProgram is the filter for arch ("amd64", "arm64"): refuse with EPERM every call named in each list, socket and
// socketpair for each family in FilterDeniedFamilies (the kernel takes the family as an int: its low 32 bits), any call
// of another architecture, and on amd64 any x32 call; allow the rest.
func FilterProgram(arch string, lists ...[]string) ([]Instr, error) {
	nums, ok := syscallNumbers[arch]
	if !ok {
		return nil, fmt.Errorf("runner: no system call table for %s", arch)
	}
	var deny []uint32
	for _, l := range lists {
		for _, name := range l {
			n, ok := nums[name]
			if !ok {
				return nil, fmt.Errorf("runner: no number for %s on %s", name, arch)
			}
			if !slices.Contains(deny, n) {
				deny = append(deny, n)
			}
		}
	}
	if len(deny)+len(socketCalls)+len(FilterDeniedFamilies) > 200 {
		return nil, fmt.Errorf("runner: %d calls: past a jump's reach", len(deny))
	}
	// The program, with the family check and the returns at its end: ALLOW, then the family check (the first
	// argument loaded, compared with each family: ERRNO on a match, else a second ALLOW), then ERRNO. Jumps are
	// relative to the next instruction, forward only.
	var p []Instr
	p = append(p, Instr{Code: bpfLD | bpfW | bpfABS, K: offArch})
	archAt := len(p)
	p = append(p, Instr{Code: bpfJMP | bpfJEQ | bpfK, K: auditArch[arch]}) // jf: to ERRNO, patched below
	p = append(p, Instr{Code: bpfLD | bpfW | bpfABS, K: offNr})
	x32At := -1
	if arch == "amd64" {
		x32At = len(p)
		p = append(p, Instr{Code: bpfJMP | bpfJGE | bpfK, K: x32Bit}) // jt: to ERRNO
	}
	var denyAt, socketAt []int
	for _, n := range deny {
		denyAt = append(denyAt, len(p))
		p = append(p, Instr{Code: bpfJMP | bpfJEQ | bpfK, K: n}) // jt: to ERRNO
	}
	for _, name := range socketCalls {
		socketAt = append(socketAt, len(p))
		p = append(p, Instr{Code: bpfJMP | bpfJEQ | bpfK, K: nums[name]}) // jt: to the family check
	}
	p = append(p, Instr{Code: bpfRET | bpfK, K: seccompRetAllow})
	familyAt := len(p)
	p = append(p, Instr{Code: bpfLD | bpfW | bpfABS, K: offArg0})
	var familyEq []int
	for _, f := range FilterDeniedFamilies {
		familyEq = append(familyEq, len(p))
		p = append(p, Instr{Code: bpfJMP | bpfJEQ | bpfK, K: f}) // jt: to ERRNO
	}
	p = append(p, Instr{Code: bpfRET | bpfK, K: seccompRetAllow})
	errnoAt := len(p)
	p = append(p, Instr{Code: bpfRET | bpfK, K: seccompRetErrno | errnoEPERM})
	to := func(from, at int) uint8 { return uint8(at - from - 1) }
	p[archAt].Jf = to(archAt, errnoAt)
	if x32At >= 0 {
		p[x32At].Jt = to(x32At, errnoAt)
	}
	for _, i := range denyAt {
		p[i].Jt = to(i, errnoAt)
	}
	for _, i := range socketAt {
		p[i].Jt = to(i, familyAt)
	}
	for _, i := range familyEq {
		p[i].Jt = to(i, errnoAt)
	}
	return p, nil
}
