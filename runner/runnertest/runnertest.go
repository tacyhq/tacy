// Package runnertest runs a runnerd for tests (runner/v0 on a real unix socket) with the brain profile, so tests
// elsewhere (agentd's parity scenarios, the conformance suite) can put the brain behind it. With TACY_RUNSC (runsc,
// its gvisor-bin/ next to it) and TACY_BRAIN_BIN (cmd/brain built for this platform) set on Linux, the brain runs in
// real gVisor (TACY_RUNSC_PLATFORM, TACY_RUNSC_ROOTLESS=1 as in the CVM); otherwise in a sandbox.Fake that runs
// brain.Run in this process on the passed socket (no isolation, same lifecycle). Not part of any binary.
package runnertest

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tacyhq/tacy/brain"
	"github.com/tacyhq/tacy/runner"
	"github.com/tacyhq/tacy/sandbox"
)

// MaxSandboxes is the test runnerd's -max: sandboxes at once.
const MaxSandboxes = 8

// Env is a running runnerd.
type Env struct {
	Client *runner.Client
	Kind   string // "fake" or "runsc <platform>[ rootless]"
	rec    *recorder
}

// Real reports whether TACY_RUNSC and TACY_BRAIN_BIN ask for real gVisor.
func Real() bool {
	return runtime.GOOS == "linux" && os.Getenv("TACY_RUNSC") != "" && os.Getenv("TACY_BRAIN_BIN") != ""
}

// Start runs a runnerd with the brain profile until the test ends.
func Start(t testing.TB) *Env {
	t.Helper()
	var l sandbox.Launcher
	kind := "fake"
	if os.Getenv("TACY_REQUIRE_RUNSC") == "1" && !Real() {
		t.Fatal("TACY_REQUIRE_RUNSC: TACY_RUNSC and TACY_BRAIN_BIN must be set (Linux)")
	}
	if Real() {
		cfg := runner.Config{Runsc: os.Getenv("TACY_RUNSC"), Dir: t.TempDir(), Platform: os.Getenv("TACY_RUNSC_PLATFORM"),
			Rootless: os.Getenv("TACY_RUNSC_ROOTLESS") == "1"}
		t.Cleanup(func() { os.Chmod(filepath.Join(cfg.Dir, "brain-root"), 0o755) }) // read-only root: let TempDir remove it
		r, err := runner.BrainRunsc(cfg, os.Getenv("TACY_BRAIN_BIN"), "")
		if err != nil {
			t.Fatal(err)
		}
		l, kind = r, "runsc "+r.Platform
		if kind == "runsc " {
			kind += "systrap"
		}
		if cfg.Rootless {
			kind += " rootless"
		}
	} else {
		f := sandbox.NewFake()
		f.Init = FakeBrain
		l = f
	}
	logf := Logf(t)
	rec := &recorder{l: l, live: map[sandbox.Instance]bool{}}
	dir, err := os.MkdirTemp("", "rn") // short: unix socket paths are limited to about 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	ln, err := runner.Listen(dir+"/runner.sock", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	srv := &runner.Server{Profiles: map[string]runner.Profile{"brain": {Launch: rec, Files: 1, Prefix: "b-"}},
		PeerUID: -1, Max: MaxSandboxes, Logf: logf}
	if runtime.GOOS == "linux" {
		srv.PeerUID = os.Getuid()
	}
	go srv.Serve(ln)
	t.Cleanup(func() {
		ln.Close()
		rec.killAll()
		os.RemoveAll(dir)
	})
	return &Env{Client: &runner.Client{Path: dir + "/runner.sock"}, Kind: kind, rec: rec}
}

// Runners is a set of fake runner containers in this process, each serving one sandbox per container life as a
// one-life runnerd does (the per-task sandbox design §3; runner/life.go): a life empties its socket directory, listens, accepts one
// connection (runner.AcceptOne: the peer's uid checked, the socket removed), serves it in a "child"
// (Server.ServeConn, the brain on the fake sandbox) and holds its own copy (runner.Hold) until agentd's close or the
// child's end, and MinLife. Then the life ends as a container's does: its connection, sandbox and whatever
// RunnerOptions.Escape left are closed, and the next life starts after Restart. No isolation: the lifecycle only.
type Runners struct {
	Set *runner.Set // agentd's side, one Client per runner (UID: this process's)
	Env *Env        // KillBrains and Brains over every runner

	escape func(runner, life int, socket string) io.Closer
	mu     sync.Mutex
	lives  []*Life
	down   map[int]bool
}

// Life is one container life of a fake runner.
type Life struct {
	Runner, N            int
	Start, Accepted, End time.Time // Accepted zero: never connected; End zero: not over
	Sandboxes            []string  // the sandboxes made in this life
	Why                  string    // why it ended (runner.Hold's answer)
}

// RunnerOptions tune StartRunners; zero values: MinLife 150 ms, Restart 30 ms, Redial 50 ms, our brain (FakeBrain).
type RunnerOptions struct {
	MinLife, Restart, Redial time.Duration
	// Init is the fake sandbox's workload (sandbox.Fake's Init).
	Init func(ctx context.Context, id string, files []*os.File, log io.Writer) int
	// Escape, when set, runs right after a life accepted its connection, as a process that left gVisor would: what
	// it returns is closed when the life ends (the kernel ends every process of the container).
	Escape func(runner, life int, socket string) io.Closer
}

// StartRunners runs n fake runner containers until the test ends, and the Set agentd would use with them.
func StartRunners(t testing.TB, n int, o RunnerOptions) *Runners {
	t.Helper()
	o.MinLife = cmp.Or(o.MinLife, 150*time.Millisecond)
	o.Restart = cmp.Or(o.Restart, 30*time.Millisecond)
	o.Redial = cmp.Or(o.Redial, 50*time.Millisecond)
	logf := Logf(t)
	f := sandbox.NewFake()
	f.Init = o.Init
	if f.Init == nil {
		f.Init = FakeBrain
	}
	rec := &recorder{l: f, live: map[sandbox.Instance]bool{}}
	root, err := os.MkdirTemp("", "rs") // short: unix socket paths are limited to about 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	rs := &Runners{Env: &Env{Kind: "fake runners", rec: rec}, down: map[int]bool{}, escape: o.Escape}
	set := &runner.Set{Redial: o.Redial, Retry: 20 * time.Millisecond, Logf: logf}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for k := range n {
		dir := filepath.Join(root, fmt.Sprintf("runner-%02d", k))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		set.Runners = append(set.Runners, runner.Client{Path: filepath.Join(dir, "runner.sock"), UID: os.Getuid(),
			EndWait: o.MinLife + 5*time.Second})
		wg.Go(func() { rs.run(ctx, k, dir, rec, o, logf) })
	}
	rs.Set = set
	t.Cleanup(func() {
		cancel()
		rec.killAll()
		wg.Wait()
		os.RemoveAll(root)
	})
	return rs
}

// Down keeps runner k from starting its next life until Up (its container not back yet).
func (rs *Runners) Down(k int) {
	rs.mu.Lock()
	rs.down[k] = true
	rs.mu.Unlock()
}

// Up lets runner k start its next life.
func (rs *Runners) Up(k int) {
	rs.mu.Lock()
	delete(rs.down, k)
	rs.mu.Unlock()
}

// Lives is a copy of every life so far, in start order.
func (rs *Runners) Lives() []Life {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]Life, len(rs.lives))
	for i, l := range rs.lives {
		out[i] = *l
		out[i].Sandboxes = slices.Clone(l.Sandboxes)
	}
	return out
}

func (rs *Runners) run(ctx context.Context, k int, dir string, rec *recorder, o RunnerOptions, logf func(string, ...any)) {
	sock := filepath.Join(dir, "runner.sock")
	for n := 0; ctx.Err() == nil; n++ {
		for {
			rs.mu.Lock()
			down := rs.down[k]
			rs.mu.Unlock()
			if !down || ctx.Err() != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if ctx.Err() != nil {
			return
		}
		life := &Life{Runner: k, N: n, Start: time.Now()}
		rs.mu.Lock()
		rs.lives = append(rs.lives, life)
		rs.mu.Unlock()
		rs.live(ctx, life, dir, sock, rec, o, logf)
		rs.mu.Lock()
		if life.End.IsZero() { // a life that never served a connection
			life.End = time.Now()
		}
		rs.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(o.Restart):
		}
	}
}

// live is one life: PID 1's steps (cmd/runnerd's life) with the child as a goroutine.
func (rs *Runners) live(ctx context.Context, life *Life, dir, sock string, rec *recorder, o RunnerOptions, logf func(string, ...any)) {
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			c.Close()
		}
	}()
	if err := runner.EmptyDir(dir, 0o700); err != nil {
		logf("fake runner %d: %v", life.Runner, err)
		return
	}
	l, err := runner.Listen(sock, 0o600)
	if err != nil {
		logf("fake runner %d: %v", life.Runner, err)
		return
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	c, err := runner.AcceptOne(l, sock, os.Getuid(), logf)
	if err != nil {
		return
	}
	closers = append(closers, c)
	rs.mu.Lock()
	life.Accepted = time.Now()
	rs.mu.Unlock()
	if rs.escape != nil {
		if e := rs.escape(life.Runner, life.N, sock); e != nil {
			closers = append(closers, e)
		}
	}
	cc, err := dupConn(c) // the child's copy of the connection, as PID 1 hands it over
	if err != nil {
		logf("fake runner %d: %v", life.Runner, err)
		return
	}
	closers = append(closers, cc)
	srv := &runner.Server{Profiles: map[string]runner.Profile{"brain": {Launch: &lifeLauncher{l: rec, rs: rs, life: life},
		Files: 1, Prefix: "b-"}}, PeerUID: os.Getuid(), Max: 1, Logf: logf}
	child := make(chan struct{})
	go func() {
		defer close(child)
		srv.ServeConn(cc)
	}()
	why := runner.Hold(c, child, life.Start, o.MinLife)
	rs.mu.Lock()
	life.Why = why
	life.End = time.Now() // before the close agentd's Close waits for (a test reading Lives right after it sees the end)
	rs.mu.Unlock()
	c.Close() // the life ends: every copy of the connection with it, and the child's sandbox
	cc.Close()
	<-child
}

// lifeLauncher records the sandboxes a life makes.
type lifeLauncher struct {
	l    sandbox.Launcher
	rs   *Runners
	life *Life
}

func (l *lifeLauncher) Launch(ctx context.Context, id string, files []*os.File, log io.Writer) (sandbox.Instance, error) {
	l.rs.mu.Lock()
	l.life.Sandboxes = append(l.life.Sandboxes, id)
	l.rs.mu.Unlock()
	return l.l.Launch(ctx, id, files, log)
}

// dupConn is a second descriptor for c's socket, as a child process holds after PID 1 handed c over.
func dupConn(c *net.UnixConn) (*net.UnixConn, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd int
	var derr error
	if err := raw.Control(func(s uintptr) { fd, derr = syscall.Dup(int(s)) }); err != nil {
		return nil, err
	}
	if derr != nil {
		return nil, derr
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "child")
	defer f.Close()
	nc, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	return nc.(*net.UnixConn), nil
}

// Logf logs to t until t's cleanups end, then drops lines: runnerd's goroutines may log a sandbox's end after the
// test is over, which t.Logf turns into a panic. Call it before registering cleanups that should still log.
func Logf(t testing.TB) func(format string, args ...any) {
	var mu sync.Mutex
	done := false
	t.Cleanup(func() {
		mu.Lock()
		done = true
		mu.Unlock()
	})
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			t.Logf(format, args...)
		}
	}
}

// KillBrains kills every running brain sandbox (a crash, as the brain sees it: nothing more is sent) and returns
// how many there were.
func (e *Env) KillBrains() int { return e.rec.killAll() }

// Brains is the number of brain sandboxes running.
func (e *Env) Brains() int {
	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	return len(e.rec.live)
}

// FakeBrain is the fake sandbox's workload: our brain, in this process, on the passed socket.
func FakeBrain(ctx context.Context, _ string, files []*os.File, _ io.Writer) int {
	c, err := net.FileConn(files[0])
	if err != nil {
		return 1
	}
	if err := brain.Run(ctx, c); err != nil && ctx.Err() == nil {
		return 1
	}
	return 0
}

type recorder struct {
	l    sandbox.Launcher
	mu   sync.Mutex
	live map[sandbox.Instance]bool
}

func (r *recorder) Launch(ctx context.Context, id string, files []*os.File, log io.Writer) (sandbox.Instance, error) {
	in, err := r.l.Launch(ctx, id, files, log)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.live[in] = true
	r.mu.Unlock()
	go func() {
		<-in.Done()
		r.mu.Lock()
		delete(r.live, in)
		r.mu.Unlock()
	}()
	return in, nil
}

func (r *recorder) killAll() int {
	r.mu.Lock()
	var ins []sandbox.Instance
	for in := range r.live {
		ins = append(ins, in)
	}
	r.mu.Unlock()
	for _, in := range ins {
		in.Close()
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) { // until those are gone (agentd's pool may start new ones meanwhile)
		r.mu.Lock()
		n := 0
		for _, in := range ins {
			if r.live[in] {
				n++
			}
		}
		r.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return len(ins)
}
