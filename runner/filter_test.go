package runner

import (
	"encoding/binary"
	"testing"
)

// run interprets a seccomp filter program (classic BPF, the instructions FilterProgram uses) on seccomp_data's nr and
// arch: what the kernel would answer for that call.
func run(t *testing.T, p []Instr, arch, nr uint32) uint32 {
	t.Helper()
	return runArg(t, p, arch, nr, 0)
}

// runArg is run with the call's first argument arg0 (seccomp_data.args[0], little-endian as on amd64 and arm64).
func runArg(t *testing.T, p []Instr, arch, nr uint32, arg0 uint64) uint32 {
	t.Helper()
	data := make([]byte, 64)
	binary.NativeEndian.PutUint32(data[offNr:], nr)
	binary.NativeEndian.PutUint32(data[offArch:], arch)
	binary.LittleEndian.PutUint64(data[offArg0:], arg0)
	var a uint32
	for pc := 0; pc < len(p); pc++ {
		in := p[pc]
		switch in.Code {
		case bpfLD | bpfW | bpfABS:
			a = binary.NativeEndian.Uint32(data[in.K:])
		case bpfJMP | bpfJEQ | bpfK:
			if a == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfJMP | bpfJGE | bpfK:
			if a >= in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfRET | bpfK:
			return in.K
		default:
			t.Fatalf("instruction %d: code %#x", pc, in.Code)
		}
	}
	t.Fatal("the program ran off its end")
	return 0
}

// runnerd's filter refuses (EPERM) exactly the calls it names, on both architectures; any other architecture's call
// and amd64's x32 calls; and allows the rest. The calls still to measure against real runsc stay allowed until they
// are added.
func TestFilterProgram(t *testing.T) {
	const allow, eperm = seccompRetAllow, seccompRetErrno | errnoEPERM
	for _, arch := range []string{"amd64", "arm64"} {
		p, err := FilterProgram(arch, FilterDenied)
		if err != nil {
			t.Fatal(err)
		}
		both, err := FilterProgram(arch, FilterDenied, FilterToMeasure)
		if err != nil {
			t.Fatal(err)
		}
		native := auditArch[arch]
		denied := map[uint32]bool{}
		for _, name := range FilterDenied {
			n := syscallNumbers[arch][name]
			denied[n] = true
			if got := run(t, p, native, n); got != eperm {
				t.Errorf("%s %s (%d): %#x, want EPERM", arch, name, n, got)
			}
		}
		for _, name := range FilterToMeasure {
			n := syscallNumbers[arch][name]
			if got := run(t, p, native, n); got != allow {
				t.Errorf("%s %s (%d): %#x before it's measured, want allowed", arch, name, n, got)
			}
			if got := run(t, both, native, n); got != eperm {
				t.Errorf("%s %s (%d) with the measured list: %#x, want EPERM", arch, name, n, got)
			}
		}
		for n := uint32(0); n < 512; n++ { // every other call of the native table goes through
			if denied[n] {
				continue
			}
			if got := run(t, p, native, n); got != allow {
				t.Errorf("%s call %d: %#x, want allowed", arch, n, got)
			}
			if got := runArg(t, p, native, n, afVsock); got != allow && n != syscallNumbers[arch]["socket"] &&
				n != syscallNumbers[arch]["socketpair"] {
				t.Errorf("%s call %d with a first argument of %d: %#x, want allowed", arch, n, afVsock, got)
			}
		}
		// socket and socketpair: AF_VSOCK refused, by the int the kernel takes (the argument's low 32 bits); other
		// families allowed (AF_UNIX, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET).
		for _, name := range socketCalls {
			n := syscallNumbers[arch][name]
			for _, fam := range []uint64{afVsock, 1<<32 | afVsock, 0xffffffff_00000000 | afVsock} {
				if got := runArg(t, p, native, n, fam); got != eperm {
					t.Errorf("%s %s(%#x): %#x, want EPERM", arch, name, fam, got)
				}
			}
			for _, fam := range []uint64{1, 2, 10, 16, 17, 1 << 32} {
				if got := runArg(t, p, native, n, fam); got != allow {
					t.Errorf("%s %s(%#x): %#x, want allowed", arch, name, fam, got)
				}
			}
		}
		otherArch := auditArch["arm64"]
		if arch == "arm64" {
			otherArch = auditArch["amd64"]
		}
		for _, other := range []uint32{0x40000003 /* i386 */, 0x40000028 /* arm */, otherArch} {
			if got := run(t, p, other, 0); got != eperm {
				t.Errorf("%s: arch %#x call 0: %#x, want EPERM", arch, other, got)
			}
		}
		if arch == "amd64" {
			for _, n := range []uint32{x32Bit, x32Bit | 250, x32Bit | 0x1ff} {
				if got := run(t, p, native, n); got != eperm {
					t.Errorf("x32 call %#x: %#x, want EPERM", n, got)
				}
			}
		}
	}
	if _, err := FilterProgram("riscv64", FilterDenied); err == nil {
		t.Error("a program for an architecture without a table")
	}
	if _, err := FilterProgram("amd64", []string{"no_such_call"}); err == nil {
		t.Error("a program naming an unknown call")
	}
}

// Every call the filter can name has a number on each architecture.
func TestFilterTables(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, name := range append(append([]string{}, FilterDenied...), FilterToMeasure...) {
			if _, ok := syscallNumbers[arch][name]; !ok {
				t.Errorf("%s: no number for %s", arch, name)
			}
		}
		for _, name := range socketCalls {
			if _, ok := syscallNumbers[arch][name]; !ok {
				t.Errorf("%s: no number for %s", arch, name)
			}
		}
		if n := len(FilterDenied) + len(FilterToMeasure) + len(socketCalls); len(syscallNumbers[arch]) != n {
			t.Errorf("%s: %d numbers for %d names", arch, len(syscallNumbers[arch]), n)
		}
	}
}
