package runner

import (
	"os"
	"os/exec"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// The filter's numbers are Linux's (golang.org/x/sys/unix's tables) for this architecture.
func TestFilterNumbers(t *testing.T) {
	want := map[string]map[string]uint32{runtime.GOARCH: {
		"add_key": unix.SYS_ADD_KEY, "request_key": unix.SYS_REQUEST_KEY, "keyctl": unix.SYS_KEYCTL, "bpf": unix.SYS_BPF,
		"perf_event_open": unix.SYS_PERF_EVENT_OPEN, "userfaultfd": unix.SYS_USERFAULTFD,
		"io_uring_setup": unix.SYS_IO_URING_SETUP, "io_uring_enter": unix.SYS_IO_URING_ENTER,
		"io_uring_register": unix.SYS_IO_URING_REGISTER, "kexec_load": unix.SYS_KEXEC_LOAD,
		"kexec_file_load": unix.SYS_KEXEC_FILE_LOAD, "init_module": unix.SYS_INIT_MODULE, "finit_module": unix.SYS_FINIT_MODULE,
		"delete_module": unix.SYS_DELETE_MODULE, "ptrace": unix.SYS_PTRACE, "process_vm_readv": unix.SYS_PROCESS_VM_READV,
		"process_vm_writev": unix.SYS_PROCESS_VM_WRITEV, "pidfd_getfd": unix.SYS_PIDFD_GETFD,
		"shmget": unix.SYS_SHMGET, "shmat": unix.SYS_SHMAT, "shmctl": unix.SYS_SHMCTL, "shmdt": unix.SYS_SHMDT,
		"semget": unix.SYS_SEMGET, "semop": unix.SYS_SEMOP, "semctl": unix.SYS_SEMCTL, "semtimedop": unix.SYS_SEMTIMEDOP,
		"msgget": unix.SYS_MSGGET, "msgsnd": unix.SYS_MSGSND, "msgrcv": unix.SYS_MSGRCV, "msgctl": unix.SYS_MSGCTL,
		"socket": unix.SYS_SOCKET, "socketpair": unix.SYS_SOCKETPAIR,
	}}
	got, ok := syscallNumbers[runtime.GOARCH]
	if !ok {
		t.Skipf("no table for %s", runtime.GOARCH)
	}
	for name, n := range want[runtime.GOARCH] {
		if got[name] != n {
			t.Errorf("%s: %d, want %d", name, got[name], n)
		}
	}
	if afVsock != unix.AF_VSOCK {
		t.Errorf("AF_VSOCK %d, want %d", afVsock, unix.AF_VSOCK)
	}
	if auditArch[runtime.GOARCH] != map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH] {
		t.Errorf("audit arch %#x", auditArch[runtime.GOARCH])
	}
}

// Confine, in a process of its own (a filter can't be taken off): the process is non-dumpable, keyctl and bpf answer
// EPERM, a vsock socket (socket and socketpair) too, ordinary calls and a unix socket work, and a process it starts
// inherits the filter (runsc would).
func TestConfine(t *testing.T) {
	if os.Getenv("TACY_TEST_CONFINE") == "1" {
		if err := Confine(); err != nil {
			t.Fatal(err)
		}
		if d, err := Dumpable(); err != nil || d {
			t.Fatalf("dumpable %v %v", d, err)
		}
		if _, _, errno := unix.Syscall(unix.SYS_KEYCTL, 0, 0, 0); errno != unix.EPERM {
			t.Fatalf("keyctl: %v", errno)
		}
		if _, _, errno := unix.Syscall(unix.SYS_BPF, 0, 0, 0); errno != unix.EPERM {
			t.Fatalf("bpf: %v", errno)
		}
		if _, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0); err != unix.EPERM {
			t.Fatalf("socket(AF_VSOCK): %v, want EPERM", err)
		}
		if _, err := unix.Socketpair(unix.AF_VSOCK, unix.SOCK_STREAM, 0); err != unix.EPERM {
			t.Fatalf("socketpair(AF_VSOCK): %v, want EPERM", err)
		}
		if fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); err != nil {
			t.Fatalf("socket(AF_UNIX): %v", err)
		} else {
			unix.Close(fd)
		}
		if os.Getpid() <= 0 {
			t.Fatal("getpid")
		}
		if os.Getenv("TACY_TEST_CONFINE_CHILD") == "" { // the filter is inherited
			cmd := exec.Command(os.Args[0], "-test.run=^TestConfine$", "-test.count=1")
			cmd.Env = append(os.Environ(), "TACY_TEST_CONFINE_CHILD=1", "TACY_TEST_CONFINE=0", "TACY_TEST_CONFINE_INHERITED=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v\n%s", err, out)
			}
		}
		return
	}
	if os.Getenv("TACY_TEST_CONFINE_INHERITED") == "1" { // started by a confined process: keyctl refused here too
		if _, _, errno := unix.Syscall(unix.SYS_KEYCTL, 0, 0, 0); errno != unix.EPERM {
			t.Fatalf("keyctl in a child of a confined process: %v", errno)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestConfine$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "TACY_TEST_CONFINE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("confined process: %v\n%s", err, out)
	}
}
