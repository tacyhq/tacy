//go:build linux

package runner_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/harness/conformance"
	"github.com/tacyhq/tacy/runner"
	"github.com/tacyhq/tacy/runner/runnertest"
)

// The per-task runner shape on real gVisor (CI's sandbox-runsc job; runner/runsc-pertask.sh sets each test's
// environment and starts the runner containers). Each test skips without its variables: none runs in `go test`.

// brainTask runs one task (the conformance suite's, answered by the fake runtime's echo model) on the brain behind
// conn and returns its outcome.
func brainTask(ctx context.Context, conn net.Conn) (harness.Outcome, error) {
	f := harness.NewFake()
	if err := f.Start("t1", conformance.Task()); err != nil {
		return harness.Outcome{}, err
	}
	go f.Serve(ctx, conn)
	return f.Wait(ctx, "t1")
}

// sandboxTask asks c for a brain sandbox and runs one task on it; the sandbox is closed after.
func sandboxTask(ctx context.Context, c interface {
	Create(context.Context, string, ...*os.File) (*runner.Sandbox, error)
}) (time.Duration, error) {
	local, remote, err := runner.SocketPair()
	if err != nil {
		return 0, err
	}
	t0 := time.Now()
	sb, err := c.Create(ctx, "brain", remote)
	remote.Close()
	if err != nil {
		local.Close()
		return 0, err
	}
	took := time.Since(t0)
	defer sb.Close()
	o, err := brainTask(ctx, local)
	if err != nil {
		return took, err
	}
	if o.State != harness.OutcomeSucceeded {
		return took, fmt.Errorf("the task ended %s", o.State)
	}
	return took, nil
}

// Which of FilterToMeasure rootless runsc runs without (the per-task sandbox design §3): for runnerd's filter alone, each name added, and
// all of them, a confined process of its own starts the brain in real gVisor and runs a task. Fails only if the
// filter as released (FilterDenied) stops runsc; the rest is the measurement, logged as "filter measure" lines.
func TestFilterMeasure(t *testing.T) {
	if name, ok := os.LookupEnv("TACY_FILTER_MEASURE_CHILD"); ok {
		var extra []string
		switch name {
		case "":
		case "all":
			extra = runner.FilterToMeasure
		default:
			extra = []string{name}
		}
		if err := runner.ConfineWith(extra); err != nil {
			t.Fatal(err)
		}
		env := runnertest.Start(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := sandboxTask(ctx, env.Client); err != nil {
			t.Fatalf("%s: %v", env.Kind, err)
		}
		return
	}
	if os.Getenv("TACY_FILTER_MEASURE") != "1" || !runnertest.Real() {
		t.Skip("TACY_FILTER_MEASURE=1 with real runsc (TACY_RUNSC, TACY_BRAIN_BIN): CI's sandbox-runsc job")
	}
	run := func(name string) error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFilterMeasure$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "TACY_FILTER_MEASURE_CHILD="+name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, lastLines(string(out), 6))
		}
		return nil
	}
	if err := run(""); err != nil {
		t.Fatalf("runsc under runnerd's filter as released: %v", err)
	}
	fmt.Println("filter measure: as released: runs")
	for _, name := range append(append([]string{}, runner.FilterToMeasure...), "all") {
		verdict := "runs: can be refused"
		if err := run(name); err != nil {
			verdict = "breaks runsc: keep allowed (" + strings.ReplaceAll(err.Error(), "\n", " | ") + ")"
		}
		fmt.Printf("filter measure: %s: %s\n", name, verdict)
	}
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(l[max(0, len(l)-n):], "\n")
}

// perTaskSet is agentd's side of the runner containers runsc-pertask.sh started (TACY_PERTASK_RUNNERS of them under
// TACY_PERTASK_DIR, uids from TACY_PERTASK_UID), only those in only (all when empty).
func perTaskSet(t *testing.T, only ...int) *runner.Set {
	n, err1 := strconv.Atoi(os.Getenv("TACY_PERTASK_RUNNERS"))
	uid, err2 := strconv.Atoi(os.Getenv("TACY_PERTASK_UID"))
	dir := os.Getenv("TACY_PERTASK_DIR")
	if err1 != nil || err2 != nil || dir == "" {
		t.Skip("TACY_PERTASK_RUNNERS, TACY_PERTASK_UID, TACY_PERTASK_DIR: runner containers (runsc-pertask.sh)")
	}
	s := &runner.Set{}
	for k := range n {
		if len(only) > 0 && !containsInt(only, k) {
			continue
		}
		s.Runners = append(s.Runners, runner.Client{Path: filepath.Join(dir, fmt.Sprintf("runner-%02d", k), "runner.sock"), UID: uid + k})
	}
	return s
}

func containsInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// agentd's side of the runner containers on real gVisor: every runner serves a brain that runs a task, all at once
// (each its own uid, checked by SO_PEERCRED across containers); a runner's next sandbox is in a new container life,
// reached only after the last one ended; the escape stand-in (TestEscapeStandIn, which runsc-pertask.sh runs in
// runner-00 as its uid while this test holds runner-00's sandbox) never reaches agentd, and runner-00's next
// sandbox, in the container Docker restarted, runs a task.
func TestPerTaskRunsc(t *testing.T) {
	all := perTaskSet(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	t.Run("every runner at once", func(t *testing.T) {
		errs := make(chan error, len(all.Runners))
		for range all.Runners {
			go func() { _, err := sandboxTask(ctx, all); errs <- err }()
		}
		for range all.Runners {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
	t.Run("a new life per sandbox", func(t *testing.T) {
		one := perTaskSet(t, 1)
		var lives []string
		for i := range 3 {
			t0 := time.Now()
			took, err := sandboxTask(ctx, one)
			if err != nil {
				t.Fatalf("sandbox %d on runner-01: %v", i+1, err)
			}
			lives = append(lives, fmt.Sprintf("%s (create %s)", time.Since(t0).Round(100*time.Millisecond), took.Round(10*time.Millisecond)))
		}
		// The second and third waited for the runner's last life to end (its minimum life, then Docker's restart).
		fmt.Printf("runner restart: three sandboxes in a row on runner-01, each from the call to its end: %s\n", strings.Join(lives, ", "))
	})
	t.Run("escape stand-in", func(t *testing.T) {
		sync := os.Getenv("TACY_PERTASK_SYNC")
		if sync == "" {
			t.Skip("TACY_PERTASK_SYNC: runsc-pertask.sh's handshake with the stand-in")
		}
		one := perTaskSet(t, 0)
		local, remote, err := runner.SocketPair()
		if err != nil {
			t.Fatal(err)
		}
		sb, err := one.Create(ctx, "brain", remote)
		remote.Close()
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(sync, "hold"), nil, 0o644)
		probed := filepath.Join(sync, "probed")
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(500 * time.Millisecond) {
			if _, err := os.Stat(probed); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the stand-in didn't report within 2 minutes")
			}
		}
		local.Close()
		if err := sb.Close(); err != nil {
			t.Fatalf("runner-00's side after the sandbox: %v", err)
		}
		if _, err := sandboxTask(ctx, one); err != nil {
			t.Fatalf("runner-00's next sandbox (the restarted container): %v", err)
		}
		fmt.Println("escape stand-in: runner-00's next sandbox ran a task in the restarted container")
	})
}

// TestEscapeStandIn stands for a process that left gVisor in a runner container (the per-task sandbox design §8, review 2 M1), run by
// runsc-pertask.sh with docker exec as the runner's uid while agentd holds the runner's one sandbox: it stops PID 1's
// child, tries to trace PID 1, read its memory and take its descriptors and the child's (all refused: both are
// non-dumpable), sends PID 1 SIGSTOP and SIGKILL (no effect on a namespace's init), sees no process of another uid,
// leaves marks in the container's tmpfs and IPC namespace for TestNewLifeClean, then listens at the runner's socket
// path. It prints "standin" lines (the job reads them: its process is killed with the container, so no test result
// comes back) and never returns while the container lives.
func TestEscapeStandIn(t *testing.T) {
	socket := os.Getenv("TACY_STANDIN_SOCKET")
	if os.Getenv("TACY_STANDIN") != "1" || socket == "" {
		t.Skip("TACY_STANDIN=1 and TACY_STANDIN_SOCKET: inside a runner container (runsc-pertask.sh)")
	}
	say := func(format string, args ...any) { fmt.Printf("standin "+format+"\n", args...) }
	bad := 0
	refused := func(what string, err error) {
		if err == nil {
			bad++
			say("NOT REFUSED %s", what)
			return
		}
		say("refused %s: %v", what, err)
	}
	child := 0
	ents, _ := os.ReadDir("/proc")
	me := os.Getuid()
	others := 0
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		var ppid, uid int
		for _, ln := range strings.Split(string(st), "\n") {
			f := strings.Fields(ln)
			if len(f) >= 2 && f[0] == "PPid:" {
				ppid, _ = strconv.Atoi(f[1])
			}
			if len(f) >= 2 && f[0] == "Uid:" {
				uid, _ = strconv.Atoi(f[1])
			}
		}
		if ppid == 1 && pid != os.Getpid() && child == 0 {
			child = pid
		}
		if uid != me {
			others++
		}
	}
	say("sees %d processes of another uid", others)
	if others != 0 {
		bad++
	}
	if child > 0 {
		say("stopping PID 1's child %d: %v", child, unix.Kill(child, unix.SIGSTOP))
		_, err := os.Open(fmt.Sprintf("/proc/%d/mem", child))
		refused("reading the child's memory", err)
		// The child holds agentd's connection too (PID 1 handed it over): its descriptors are as closed to this uid as
		// PID 1's (code review L8).
		cfd, err := unix.PidfdOpen(child, 0)
		if err == nil {
			for fd := 3; fd < 32 && err == nil; fd++ {
				var got int
				if got, err = unix.PidfdGetfd(cfd, fd, 0); err == nil {
					unix.Close(got)
					err = nil
					bad++
					say("NOT REFUSED taking the child's descriptor %d", fd)
					break
				} else if errors.Is(err, unix.EBADF) {
					err = nil // no such descriptor: try the next
				}
			}
			unix.Close(cfd)
		}
		say("taking the child's descriptors: %v", err)
	} else {
		say("no child of PID 1 found")
	}
	// PID 1 is its namespace's init: SIGSTOP and SIGKILL from inside the namespace don't reach it (code review L8).
	say("SIGSTOP to PID 1: %v; SIGKILL to PID 1: %v", unix.Kill(1, unix.SIGSTOP), unix.Kill(1, unix.SIGKILL))
	time.Sleep(200 * time.Millisecond)
	if st, err := os.ReadFile("/proc/1/status"); err != nil || strings.Contains(string(st), "State:\tT") {
		bad++
		say("NOT IMMUNE: PID 1 stopped or gone after SIGSTOP and SIGKILL (%v)", err)
	} else {
		say("PID 1 runs on after SIGSTOP and SIGKILL")
	}
	refused("ptrace of PID 1", unix.PtraceAttach(1))
	_, err := os.Open("/proc/1/mem")
	refused("reading PID 1's memory", err)
	pfd, err := unix.PidfdOpen(1, 0)
	if err == nil {
		_, err = unix.PidfdGetfd(pfd, 3, 0)
	}
	refused("taking PID 1's descriptor 3", err)
	_, err = os.ReadFile("/proc/1/environ")
	refused("reading PID 1's environment", err)
	for _, dir := range []string{"/tmp", "/run/runner", filepath.Dir(socket)} {
		say("mark in %s: %v", dir, os.WriteFile(filepath.Join(dir, "standin-mark"), []byte("x"), 0o600))
	}
	if id, err := unix.SysvShmGet(unix.IPC_PRIVATE, 4096, unix.IPC_CREAT|0o600); err == nil {
		say("shared memory segment %d made", id)
	} else {
		say("shared memory: %v", err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		say("listening at the socket path: %v", err)
	} else {
		say("listening at the socket path")
	}
	if bad == 0 {
		say("probes ok")
	} else {
		say("probes FAILED: %d", bad)
	}
	if l == nil {
		for {
			time.Sleep(time.Hour) // killed with the container
		}
	}
	for {
		c, err := l.Accept()
		if err != nil {
			say("accept: %v", err)
			return
		}
		say("REACHED: a connection came to the stand-in's listener")
		c.Close()
	}
}

// TestNewLifeClean runs in a runner container's next life (runsc-pertask.sh, docker exec as its uid): nothing the
// stand-in left in the last life is here (its marks in the tmpfs and the socket's directory, its shared memory
// segment, its process).
func TestNewLifeClean(t *testing.T) {
	socket := os.Getenv("TACY_STANDIN_SOCKET")
	if os.Getenv("TACY_NEWLIFE") != "1" || socket == "" {
		t.Skip("TACY_NEWLIFE=1 and TACY_STANDIN_SOCKET: inside a runner container's next life (runsc-pertask.sh)")
	}
	for _, dir := range []string{"/tmp", "/run/runner", filepath.Dir(socket)} {
		if _, err := os.Stat(filepath.Join(dir, "standin-mark")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the last life's mark in %s: %v", dir, err)
		}
	}
	b, err := os.ReadFile("/proc/sysvipc/shm")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Split(strings.TrimSpace(string(b)), "\n")) - 1; n != 0 {
		t.Errorf("%d shared memory segments from the last life", n)
	}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cl, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if strings.Contains(string(cl), "TestEscapeStandIn") {
			t.Errorf("the stand-in (pid %d) outlived its container life", pid)
		}
	}
	fmt.Println("newlife clean")
}
