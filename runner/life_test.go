package runner_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tacyhq/tacy/runner"
	"github.com/tacyhq/tacy/runner/runnertest"
)

// the per-task sandbox design §3 (review 2 M1): a runner container serves one sandbox per life, and agentd uses a runner again only in a
// new life. Proven here on fake runner containers (runnertest.Runners: the same AcceptOne, ServeConn and Hold as
// runnerd's PID 1 and child, the container's end simulated); what only a real container and gVisor show (PID 1 as
// the namespace's init, the kernel ending the rest, Docker's restart, non-dumpable against a real escape) is CI's
// sandbox-runsc job and the throwaway VM (the per-task sandbox design's last build slice).

func brainCreate(t *testing.T, ctx context.Context, create func(context.Context, string, ...*os.File) (*runner.Sandbox, error)) (net.Conn, *runner.Sandbox, error) {
	t.Helper()
	local, remote, err := runner.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	sb, err := create(ctx, "brain", remote)
	if err != nil {
		local.Close()
		return nil, nil, err
	}
	t.Cleanup(func() { local.Close() })
	return local, sb, nil
}

// One life, one connection, one sandbox: while a life's sandbox runs, nothing else can connect to that runner (its
// socket is gone); the life ends no sooner than MinLife after it started, and only then does agentd's Close return;
// the next sandbox on that runner is in a new life. A life also ends when its sandbox ends by itself, with agentd's
// side still open.
func TestRunnerOneLife(t *testing.T) {
	const minLife = 300 * time.Millisecond
	rs := runnertest.StartRunners(t, 1, runnertest.RunnerOptions{MinLife: minLife, Init: echoInit})
	cl := rs.Set.Runners[0]
	ctx := t.Context()

	waitLife(t, rs, 0)
	_, sb, err := brainCreate(t, ctx, cl.Create)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := brainCreate(t, ctx, cl.Create); err == nil {
		t.Fatal("a second connection reached a runner whose life serves a sandbox")
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	lives := rs.Lives()
	l0 := lives[0]
	if l0.End.IsZero() || l0.End.Sub(l0.Start) < minLife || len(l0.Sandboxes) != 1 {
		t.Fatalf("first life when Close returned: %+v", l0)
	}
	select {
	case <-sb.Ended():
	default:
		t.Fatal("Close returned before the runner's side closed")
	}
	if rs.Env.Brains() != 0 {
		t.Fatal("the first life's sandbox outlived it")
	}

	// The next sandbox: a new life, after the restart.
	waitLife(t, rs, 1)
	local, sb2, err := brainCreate(t, ctx, cl.Create)
	if err != nil {
		t.Fatal(err)
	}
	// Its workload ends by itself (killed, as an out-of-memory kill would): agentd learns it, and the runner's side
	// closes when the life ends, MinLife after its start, though agentd didn't close.
	rs.Env.KillBrains()
	select {
	case <-sb2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("no end of the sandbox")
	}
	select {
	case <-sb2.Ended():
	case <-time.After(5 * time.Second):
		t.Fatal("the life didn't end with its sandbox")
	}
	l1 := rs.Lives()[1]
	if len(l1.Sandboxes) != 1 || sb2.EndedAt().Sub(l1.Start) < minLife || l1.Why != "the child exited" {
		t.Fatalf("second life %+v, ended at +%s", l1, sb2.EndedAt().Sub(l1.Start))
	}
	local.Close()
	sb2.Close()
}

// waitLife waits until runner 0's life n listens.
func waitLife(t *testing.T, rs *runnertest.Runners, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if l := rs.Lives(); len(l) > n {
			if _, err := os.Stat(rs.Set.Runners[0].Path); err == nil {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("life %d never listened", n)
		}
	}
}

// A stopped child (a process that left gVisor can stop runnerd's child, never PID 1) doesn't keep a life alive: PID 1
// sees agentd's close on its own copy of the connection, with the destroy agentd sent still unread.
func TestRunnerHoldWithChildStopped(t *testing.T) {
	dir, err := os.MkdirTemp("", "rh")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "runner.sock")
	l, err := runner.Listen(sock, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *net.UnixConn, 1)
	go func() {
		c, err := runner.AcceptOne(l, sock, -1, nil)
		if err != nil {
			t.Error(err)
		}
		accepted <- c
	}()
	agentd, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c := <-accepted
	defer c.Close()
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("the socket is still there after the one connection: %v", err)
	}
	start := time.Now()
	held := make(chan string, 1)
	go func() { held <- runner.Hold(c, make(chan struct{}), start, 100*time.Millisecond) }() // a child that never ends
	if _, err := agentd.Write([]byte("a destroy nobody reads")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	select {
	case why := <-held:
		t.Fatalf("held only until %s: %s", time.Since(start), why)
	default:
	}
	agentd.(*net.UnixConn).CloseWrite()
	select {
	case why := <-held:
		if why != "agentd closed" || time.Since(start) < 100*time.Millisecond {
			t.Fatalf("%q after %s", why, time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PID 1 didn't see agentd's close while its child was stopped")
	}
}

// PID 1's copy of agentd's connection stays open while Hold waits, though nothing else references it and a GC runs
// (go-live review M1): Go closes an unreachable *net.UnixConn when a GC finalizes it, and agentd would then see the
// runner's side end as soon as the child's copy closed (the child exited or was killed) while PID 1, maybe still in
// MinLife, lives on. A socket pair stands for agentd and PID 1, a dup for the child's copy.
func TestRunnerHoldKeepsCopyThroughGC(t *testing.T) {
	agentd, rf, err := runner.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer agentd.Close()
	nc, err := net.FileConn(rf)
	rf.Close()
	if err != nil {
		t.Fatal(err)
	}
	fd := -1
	raw, err := nc.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(f uintptr) { fd = int(f) })
	var before, after syscall.Stat_t
	if err := syscall.Fstat(fd, &before); err != nil {
		t.Fatal(err)
	}
	childCopy, err := syscall.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan string, 1)
	go func(c *net.UnixConn) { held <- runner.Hold(c, make(chan struct{}), time.Now(), 0) }(nc.(*net.UnixConn))
	nc, raw = nil, nil // Hold's is the only reference left, as in runnerd's PID 1
	time.Sleep(50 * time.Millisecond)
	for range 5 {
		runtime.GC() // queues the finalizers of what is unreachable; their goroutine runs them
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Fstat(fd, &after); err != nil || after.Ino != before.Ino || after.Dev != before.Dev {
		t.Errorf("PID 1's copy of the connection was closed by a GC while Hold waited (fstat: %v)", err)
	}
	syscall.Close(childCopy) // the child exits, or an escaped process kills it
	agentd.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := agentd.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("agentd's read once the child's copy closed, PID 1 still holding: %v (want no end yet)", err)
	}
	agentd.(*net.UnixConn).CloseWrite()
	select {
	case why := <-held:
		if why != "agentd closed" {
			t.Fatalf("Hold: %q", why)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Hold didn't see agentd's close")
	}
}

// A new life empties its socket directory: files, directories, sockets and links an earlier life left (links are
// removed, not followed), also directories it locked with mode 0 and the volume itself at mode 0 (go-live review L4:
// the same uid owns them, so they would otherwise stop every later life); the volume gets its mode back.
func TestRunnerEmptyDir(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	keep := filepath.Join(outside, "keep")
	os.WriteFile(keep, []byte("x"), 0o600)
	outsideMode := func() os.FileMode { fi, _ := os.Stat(outside); return fi.Mode() }
	before := outsideMode()
	os.WriteFile(filepath.Join(dir, "left"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(dir, "sub", "deeper"), 0o700)
	os.Symlink(outside, filepath.Join(dir, "link"))
	os.Symlink(outside, filepath.Join(dir, "sub", "link"))
	if l, err := net.Listen("unix", filepath.Join(dir, "s")); err == nil {
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		l.Close()
	}
	os.MkdirAll(filepath.Join(dir, "locked", "inner"), 0o700)
	os.WriteFile(filepath.Join(dir, "locked", "inner", "f"), []byte("x"), 0o000)
	os.Chmod(filepath.Join(dir, "locked", "inner"), 0)
	os.Chmod(filepath.Join(dir, "locked"), 0)
	os.Chmod(dir, 0)
	if err := runner.EmptyDir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if e, _ := os.ReadDir(dir); len(e) != 0 {
		t.Fatalf("left: %v", e)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("the volume's mode afterwards: %v %v", fi.Mode(), err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("followed a link: %v", err)
	}
	if m := outsideMode(); m != before {
		t.Fatalf("a link's target changed: %v, was %v", m, before)
	}
}

// agentd refuses a runner socket whose listener isn't the runner's uid (a link at the socket path to another
// service's socket), before sending anything; the Set takes another runner. runnerd's PID 1 refuses a connection
// from any uid but agentd's and keeps listening.
func TestRunnerPeerUID(t *testing.T) {
	dir, err := os.MkdirTemp("", "rp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "other.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c)
		got <- b
	}()
	wrong := runner.Client{Path: sock, UID: os.Getuid() + 1}
	_, remote, _ := runner.SocketPair()
	defer remote.Close()
	if _, err := wrong.Create(t.Context(), "brain", remote); !errors.Is(err, runner.ErrPeer) {
		t.Fatalf("another uid's listener: %v", err)
	}
	if b := <-got; len(b) != 0 {
		t.Fatalf("sent %d bytes to a listener of another uid", len(b))
	}

	// The Set: runner 0's socket is another uid's (as agentd sees it), runner 1 is fine.
	rs := runnertest.StartRunners(t, 2, runnertest.RunnerOptions{Init: echoInit})
	rs.Set.Runners[0].UID = os.Getuid() + 1
	for range 3 {
		_, sb, err := brainCreate(t, t.Context(), rs.Set.Create)
		if err != nil {
			t.Fatal(err)
		}
		sb.Close()
	}
	st := rs.Set.Stats()
	if st.Refused == 0 || st.Conns[0] != 0 || st.Conns[1] != 3 {
		t.Fatalf("stats %+v", st)
	}

	// runnerd's side: a connection from another uid than agentd's is closed unanswered, and AcceptOne goes on.
	sock2 := filepath.Join(dir, "runner.sock")
	l2, err := runner.Listen(sock2, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := runner.AcceptOne(l2, sock2, os.Getuid()+1, nil)
		done <- err
	}()
	c, err := net.Dial("unix", sock2)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err != io.EOF || n != 0 {
		t.Fatalf("a refused connection: %d %v", n, err)
	}
	select {
	case err := <-done:
		t.Fatalf("AcceptOne stopped at a refused connection: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	l2.Close()
	<-done
}

// code review L2: a reply that doesn't decode (or is out of bounds) isn't the runner's close. The sandbox is over
// (Done), but Ended, which frees the runner in the Set, waits until the runner's side really closes: its life may
// still hold the connection.
func TestRunnerBadFrameNotEnded(t *testing.T) {
	for _, bad := range []struct {
		name  string
		frame []byte
	}{
		{"undecodable", frameOf("{not json")},
		{"too large", binary.BigEndian.AppendUint32(nil, runner.MaxFrame+1)},
		{"unknown member", frameOf(`{"sandbox":"x","surprise":1}`)},
	} {
		t.Run(bad.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "rb")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			sock := filepath.Join(dir, "runner.sock")
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			const holds = 300 * time.Millisecond
			closedAt := make(chan time.Time, 1)
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 4096)
				c.Read(buf) // the create
				c.Write(frameOf(`{"sandbox":"sb_1"}`))
				c.Write(bad.frame)
				time.Sleep(holds) // the runner's side stays open
				closedAt <- time.Now()
				c.Close()
			}()
			_, sb, err := brainCreate(t, t.Context(), (&runner.Client{Path: sock}).Create)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-sb.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the sandbox isn't over after a bad frame")
			}
			select {
			case <-sb.Ended():
				t.Fatal("Ended before the runner's side closed")
			case <-time.After(holds / 3):
			}
			at := <-closedAt
			select {
			case <-sb.Ended():
			case <-time.After(5 * time.Second):
				t.Fatal("Ended never came after the runner's side closed")
			}
			if sb.EndedAt().Before(at) {
				t.Fatalf("Ended at %s, before the runner's side closed at %s", sb.EndedAt(), at)
			}
		})
	}
}

// agentd dials a runner again only in its next life, and no sooner than Redial after the runner's side of the last
// connection closed: a process that left gVisor and listens at the runner's socket path while its life lasts never
// gets agentd's next connection; with every runner busy a create waits for one; a runner that isn't back yet is
// skipped; a new agentd dials no runner before NotBefore.
func TestRunnerNotReusedBeforeRestart(t *testing.T) {
	const redial = 60 * time.Millisecond
	var mu sync.Mutex
	stolen, escaped := 0, 0
	escape := func(_, _ int, sock string) io.Closer { // listens where the runner's socket was, as long as its life lasts
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			t.Errorf("escape: %v", err)
			return nil
		}
		mu.Lock()
		escaped++
		mu.Unlock()
		l.SetUnlinkOnClose(false) // its socket file stays: the next life must clear it
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				stolen++
				mu.Unlock()
				c.Close()
			}
		}()
		return l
	}
	rs := runnertest.StartRunners(t, 2, runnertest.RunnerOptions{MinLife: 120 * time.Millisecond, Redial: redial, Init: echoInit,
		Escape: escape})
	ctx := t.Context()
	// Sequential and concurrent sandboxes: 2 runners, up to 3 wanted at once.
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for g := range 3 {
		wg.Go(func() {
			for range 5 {
				cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				local, remote, _ := runner.SocketPair()
				sb, err := rs.Set.Create(cctx, "brain", remote)
				remote.Close()
				cancel()
				if err != nil {
					errs <- err
					local.Close()
					return
				}
				time.Sleep(time.Duration(g*7) * time.Millisecond)
				sb.Close()
				local.Close()
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("create: %v", err) // a busy set waits, it doesn't fail
	}
	mu.Lock()
	if stolen != 0 || escaped < 15 {
		t.Errorf("agentd connected %d times to what %d escapes left listening", stolen, escaped)
	}
	mu.Unlock()
	byRunner := map[int][]runnertest.Life{}
	used := 0
	for _, l := range rs.Lives() {
		if len(l.Sandboxes) > 1 {
			t.Errorf("runner %d life %d made %d sandboxes", l.Runner, l.N, len(l.Sandboxes))
		}
		used += len(l.Sandboxes)
		byRunner[l.Runner] = append(byRunner[l.Runner], l)
	}
	if used != 15 {
		t.Errorf("%d sandboxes in all, want 15", used)
	}
	for k, lives := range byRunner {
		for i := 1; i < len(lives); i++ {
			prev, cur := lives[i-1], lives[i]
			if !cur.Accepted.IsZero() && cur.Accepted.Sub(prev.End) < redial-10*time.Millisecond {
				t.Errorf("runner %d: life %d took a connection %s after life %d ended (redial %s)", k, cur.N,
					cur.Accepted.Sub(prev.End), prev.N, redial)
			}
		}
	}

	// A runner that isn't back: the Set uses the other.
	rs.Down(0)
	waitIdle(t, rs, 1)
	for range 2 {
		_, sb, err := brainCreate(t, ctx, rs.Set.Create)
		if err != nil {
			t.Fatal(err)
		}
		sb.Close()
	}
	rs.Up(0)

	// A new agentd: no dial before NotBefore.
	fresh := &runner.Set{Runners: rs.Set.Runners, Redial: redial, NotBefore: time.Now().Add(300 * time.Millisecond)}
	start := time.Now()
	_, sb, err := brainCreate(t, ctx, fresh.Create)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 290*time.Millisecond {
		t.Fatalf("dialed %s after start, before NotBefore", d)
	}
	sb.Close()
}

// waitIdle waits until runner k's current life listens with nothing connected.
func waitIdle(t *testing.T, rs *runnertest.Runners, k int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var last *runnertest.Life
		for _, l := range rs.Lives() {
			if l.Runner == k {
				l := l
				last = &l
			}
		}
		if last != nil && last.Accepted.IsZero() {
			if _, err := os.Stat(rs.Set.Runners[k].Path); err == nil {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("runner %d never idle", k)
		}
	}
}

// The handover from PID 1 to its child: ready, then the connection, which the child can use.
func TestRunnerHandOver(t *testing.T) {
	a, b, err := runner.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	child, err := net.FileConn(b)
	b.Close()
	if err != nil {
		t.Fatal(err)
	}
	pid1, ch := a.(*net.UnixConn), child.(*net.UnixConn)
	defer pid1.Close()
	defer ch.Close()
	go runner.SignalReady(ch)
	if err := runner.WaitReady(pid1); err != nil {
		t.Fatal(err)
	}
	l1, r1, _ := runner.SocketPair()
	defer l1.Close()
	r1c, _ := net.FileConn(r1)
	r1.Close()
	if err := runner.SendConn(pid1, r1c.(*net.UnixConn)); err != nil {
		t.Fatal(err)
	}
	r1c.Close() // PID 1 may close its copy: the child's works
	got, err := runner.RecvConn(ch)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	go got.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(l1, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%q %v", buf, err)
	}
}
