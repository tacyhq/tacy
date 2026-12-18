package runner

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// One task per container life (the per-task sandbox design §3, review 2 M1). With -one-life, runnerd's PID 1 serves one connection,
// hence one sandbox, then exits: the kernel kills every process left in the container's PID namespace, and Docker
// starts the container again with new PID and IPC namespaces, new tmpfs mounts and a new runnerd. Nothing a sandbox
// that escaped gVisor and runsc's jail left behind (it runs as the runner's uid) meets the next task. "Fresh" is
// held from outside that uid: PID 1 is non-dumpable (Confine), so a process of the same uid can't trace it, read its
// memory or take its descriptors, and a namespace's init gets no SIGSTOP or SIGKILL from inside its namespace. That is
// Linux's and Docker's documented behaviour; here it is proven only on fake runners (runnertest). As runnerd's PID 1
// under Docker with real gVisor it is shown by CI's sandbox-runsc job (runsc-pertask.sh) and the throwaway VM, which
// the runner shape's freeze waits for (code review M5).
//
// PID 1's steps (cmd/runnerd): Confine; EmptyDir on its socket volume; its child (the runnerd that runs runsc) starts
// and makes its checks; Listen, AcceptOne (agentd's uid only; the socket file removed, the listener closed); SendConn
// to the child, keeping a copy (referenced until it exits, so no GC closes it: go-live review M1); Hold; exit. agentd's side (Set): a runner is dialed again only after the runner's side
// of its last connection closed (PID 1 holds it until it exits) and Redial more.

// MinLife is the shortest container life: PID 1 doesn't exit sooner after its start. Docker keeps its restart delay at
// its 100 ms minimum only for containers that ran 10 s or more; it doubles for each quicker exit, up to a minute.
// agentd's Set also waits this long, plus Redial, from its own start before its first dial: a life an earlier agentd
// used can outlast that agentd's exit by up to MinLife.
const MinLife = 10 * time.Second

// Redial is how long after a runner's side of a connection closed (its container life over) agentd waits before it
// dials that runner again. The kernel kills every process of the old life once PID 1 exits, and Docker starts the
// next life only after they are all gone; but agentd sees the close when the last copy of the connection closes,
// which can come before a process of the old life (one that left gVisor and listens at the socket path) has died, if
// its death is slow (an uninterruptible wait, reclaim under the runner's memory limit). Measured with real Docker and
// rootless runsc (the throwaway gate, 2026-12-15, 6 lives): the old life's cgroup was empty 4-10 ms after agentd saw
// the close and Docker had its "die" event 51-81 ms after; the next life started about 150 ms after that (Docker's
// restart delay). 0.5 s keeps 5 times the slowest teardown seen as the margin (code review L2: it was 3 s until that
// measurement, which alone put the hourly restart's first dial at 13 s and normal starts after it past 2 s).
const Redial = 500 * time.Millisecond

// EmptyDir removes everything in dir (not dir itself): what an earlier life left in the socket volume. dir's mode is
// set back to mode first, and each directory under it is made its owner's to list and empty before it is removed, so
// nothing a process of the earlier life left with the runner's own uid (the volume or a directory at mode 0) stops
// every later life of that runner (go-live review L4). Links are removed, never followed.
func EmptyDir(dir string, mode os.FileMode) error {
	if err := os.Chmod(dir, mode); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := removeTree(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// removeTree removes path; a directory (never a link to one) is first made 0700 and emptied the same way.
func removeTree(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := removeTree(filepath.Join(path, e.Name())); err != nil {
				return err
			}
		}
	}
	return os.Remove(path)
}

// AcceptOne accepts connections on l until one comes from peerUID (-1: any; tests off Linux and macOS), refusing
// and closing the others, then removes the socket file at path and closes l: nothing else can connect in this life.
func AcceptOne(l *net.UnixListener, path string, peerUID int, logf func(string, ...any)) (*net.UnixConn, error) {
	defer l.Close()
	defer os.Remove(path) // first, then the close
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if peerUID >= 0 {
			if err := checkPeer(c, peerUID); err != nil {
				if logf != nil {
					logf("runner: refused a connection: %v", err)
				}
				c.Close()
				continue
			}
		}
		return c, nil
	}
}

// Hold returns, with why, once the peer has closed its sending side of c (agentd closed or shut it down: its task
// ended or agentd went away) or child is closed (the child exited), and not before min since start. It never reads
// from c: the child reads its frames from the same socket, and a child that is stopped or dead doesn't stop Hold
// from seeing the peer's close. c stays open until Hold returns, whatever else references it (go-live review M1: a GC
// closes a *net.UnixConn nothing reaches, and agentd would see the runner's side end with the child's copy while PID 1
// still lives); a caller that holds it past that keeps its own reference.
func Hold(c *net.UnixConn, child <-chan struct{}, start time.Time, min time.Duration) string {
	defer runtime.KeepAlive(c)
	stop := make(chan struct{})
	defer close(stop)
	closed, err := peerClosed(c, stop)
	why := ""
	if err != nil {
		why = "peer: " + err.Error() // can't watch it: the child's exit only
	}
	select {
	case <-closed:
		why = "agentd closed"
	case <-child:
		why = "the child exited"
	}
	if d := min - time.Since(start); d > 0 {
		time.Sleep(d)
	}
	return why
}

// SendConn hands c to another process over sp (a unix socket pair: PID 1 to its child), as SCM_RIGHTS with a
// one-byte frame. The caller keeps its own copy.
func SendConn(sp *net.UnixConn, c *net.UnixConn) error {
	raw, err := c.SyscallConn() // not File: its Fd would make the socket blocking for every holder
	if err != nil {
		return err
	}
	var werr error
	if err := raw.Control(func(fd uintptr) {
		_, _, werr = sp.WriteMsgUnix([]byte{'c'}, syscall.UnixRights(int(fd)), nil)
	}); err != nil {
		return err
	}
	return werr
}

// RecvConn is SendConn's other side: the connection handed over sp.
func RecvConn(sp *net.UnixConn) (*net.UnixConn, error) {
	buf := make([]byte, 1)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, flags, _, err := sp.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	files, err := parseRights(oob[:oobn])
	if err == nil && (flags&syscall.MSG_CTRUNC != 0 || n != 1 || buf[0] != 'c' || len(files) != 1) {
		err = errors.New("runner: not one handed-over connection")
	}
	if err != nil {
		closeFiles(files)
		return nil, err
	}
	defer files[0].Close()
	nc, err := net.FileConn(files[0])
	if err != nil {
		return nil, err
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		nc.Close()
		return nil, fmt.Errorf("runner: the handed-over connection isn't a unix socket")
	}
	return uc, nil
}

// SignalReady tells PID 1, over sp, that the child made its checks and can serve; WaitReady is PID 1's side.
func SignalReady(sp *net.UnixConn) error {
	_, err := sp.Write([]byte{'r'})
	return err
}

// WaitReady waits for the child's SignalReady; an error when the child went away first.
func WaitReady(sp *net.UnixConn) error {
	b := make([]byte, 1)
	if _, err := sp.Read(b); err != nil {
		return err
	}
	if b[0] != 'r' {
		return errors.New("runner: the child sent something else than ready")
	}
	return nil
}
