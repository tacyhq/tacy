package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// Client is agentd's side: it asks runnerd at Path for sandboxes.
type Client struct {
	Path string
	// UID, when above 0, is the uid the runner runs as: before sending anything agentd checks that the socket's
	// listener runs as it (SO_PEERCRED; macOS's LOCAL_PEERCRED in development), so a link at the socket path to
	// another service's socket is refused (ErrPeer). 0: not checked (one runnerd for every sandbox, as in v0.23.x's
	// compose; runnerd never runs as root).
	UID int
	// EndWait bounds how long Sandbox.Close waits for the runner's side of the connection to close; 0: MinLife + 10 s.
	EndWait time.Duration
}

// ErrPeer: the socket at a runner's path is served by another uid than the runner's.
var ErrPeer = errors.New("runner: the socket's listener isn't the runner's uid")

// Sandbox is a sandbox runnerd made for this client; it lives as long as its connection.
type Sandbox struct {
	ID string

	c       *net.UnixConn
	replies chan *Reply
	done    chan struct{} // the workload exited, or the connection is over
	ended   chan struct{} // the runner's side of the connection closed
	endedAt time.Time     // valid once ended is closed
	endWait time.Duration
	exit    int // valid after done
	mu      sync.Mutex
	once    sync.Once
	closing sync.Once
}

// Create asks for a sandbox of profile, passing files (the brain: its end of the harness socketpair). The caller
// may close its copies of files once Create returns.
func (cl *Client) Create(ctx context.Context, profile string, files ...*os.File) (*Sandbox, error) {
	c, err := cl.dial(ctx)
	if err != nil {
		return nil, err
	}
	s, err := open(ctx, c, profile, files, cl.EndWait)
	if err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

// dial connects to the runner and checks its uid. When it fails, nothing was sent.
func (cl *Client) dial(ctx context.Context) (*net.UnixConn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", cl.Path)
	if err != nil {
		return nil, err
	}
	c := nc.(*net.UnixConn)
	if cl.UID > 0 {
		if err := checkPeer(c, cl.UID); err != nil {
			c.Close()
			return nil, fmt.Errorf("%w: %s: %v", ErrPeer, cl.Path, err)
		}
	}
	return c, nil
}

// open sends the create on c and reads runnerd's answer. On failure c stays open: the caller ends it.
func open(ctx context.Context, c *net.UnixConn, profile string, files []*os.File, endWait time.Duration) (*Sandbox, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(60 * time.Second)
	}
	c.SetDeadline(deadline)
	if err := writeFrame(c, &Request{Op: OpCreate, Profile: profile}, files...); err != nil {
		return nil, err
	}
	r, err := readReply(c)
	if err == nil && r.Error != "" {
		err = fmt.Errorf("runner: %s", r.Error)
	}
	if err == nil && r.Sandbox == "" {
		err = errors.New("runner: no sandbox id")
	}
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Time{})
	if endWait <= 0 {
		endWait = MinLife + 10*time.Second
	}
	s := &Sandbox{ID: r.Sandbox, c: c, replies: make(chan *Reply, 2), done: make(chan struct{}), ended: make(chan struct{}),
		endWait: endWait, exit: -1}
	go s.read()
	return s, nil
}

func readReply(c *net.UnixConn) (*Reply, error) {
	b, err := readFrame(c)
	if err != nil {
		return nil, err
	}
	return decode[Reply](b)
}

// read takes runnerd's replies until the runner's side of the connection closes. After "exited" it goes on reading:
// a one-life runner's PID 1 keeps its side open until its container life ends, and that close is what Ended reports.
// Only the runner's close is Ended (EOF; a frame cut short; a reset, its last copy closed with data unread). A frame
// that doesn't decode or is out of bounds leaves the runner's side open: the sandbox is over (Done), this side's
// sending half closes and what comes is discarded until the runner's side closes, and only then Ended (code review
// L2: the Set never frees a runner while its life may still hold the connection).
func (s *Sandbox) read() {
	var err error
	defer func() {
		if errors.Is(err, net.ErrClosed) { // this side's own full close
			s.once.Do(func() { close(s.done) })
			return
		}
		if !runnerClosed(err) {
			s.once.Do(func() { close(s.done) })
			s.c.CloseWrite()
			io.Copy(io.Discard, s.c) // until the runner's side closes (EOF or a reset)
		}
		s.endedAt = time.Now()
		close(s.ended)
		s.c.Close()
		s.once.Do(func() { close(s.done) })
	}()
	for {
		var r *Reply
		if r, err = readReply(s.c); err != nil {
			return
		}
		if r.Exited != nil {
			s.exit = *r.Exited
			s.once.Do(func() { close(s.done) })
			continue
		}
		select {
		case s.replies <- r:
		default: // a reply nobody asked for
		}
	}
}

// runnerClosed reports whether a read error means the runner's side of the connection closed.
func runnerClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
}

// Done is closed when the sandbox is gone: its workload exited, it was destroyed, or runnerd went away.
func (s *Sandbox) Done() <-chan struct{} { return s.done }

// Ended is closed when the runner's side of the connection closed: for a one-life runner, its container life is
// over. EndedAt is when this side saw it.
func (s *Sandbox) Ended() <-chan struct{} { return s.ended }

// EndedAt is when the runner's side closed (valid once Ended is closed).
func (s *Sandbox) EndedAt() time.Time { <-s.ended; return s.endedAt }

// ExitCode is the workload's exit code once Done (-1: unknown, destroyed or runnerd gone).
func (s *Sandbox) ExitCode() int {
	<-s.done
	return s.exit
}

// Exec runs a command in a hands sandbox, one at a time.
func (s *Sandbox) Exec(ctx context.Context, argv []string, stdin []byte, timeout time.Duration) (*ExecResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeFrame(s.c, &Request{Op: OpExec, Argv: argv, Stdin: stdin, TimeoutMs: timeout.Milliseconds()}); err != nil {
		return nil, err
	}
	select {
	case r := <-s.replies:
		if r.Error != "" || r.Exec == nil {
			return nil, fmt.Errorf("runner: exec: %s", r.Error)
		}
		return r.Exec, nil
	case <-s.done:
		// runnerd sends the last command's result, then the sandbox's end (an out-of-memory kill): keep the result.
		select {
		case r := <-s.replies:
			if r.Error == "" && r.Exec != nil {
				return r.Exec, nil
			}
		default:
		}
		return nil, errors.New("runner: the sandbox is gone")
	case <-ctx.Done():
		s.c.CloseWrite() // runnerd destroys the sandbox when this side ends; its own close is still seen (Ended)
		return nil, ctx.Err()
	}
}

// Close ends the sandbox: a destroy, waiting (up to 10 s) until runnerd says it's gone, then this side's sending half
// closed, then waiting (up to EndWait) until the runner's side closes. A one-life runner's PID 1 holds its side until
// its container life ends (life.go), so when Close returns with no error the runner's processes of this life are gone.
// If the runner's side doesn't close in time, Close returns an error and Ended still reports the close when it comes.
func (s *Sandbox) Close() error {
	var err error
	s.closing.Do(func() {
		s.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if writeFrame(s.c, &Request{Op: OpDestroy}) == nil {
			select {
			case <-s.done:
			case <-s.replies:
			case <-time.After(10 * time.Second):
			}
		}
		s.c.CloseWrite()
		select {
		case <-s.ended:
		case <-time.After(s.endWait):
			err = fmt.Errorf("runner: sandbox %s: the runner's side didn't close within %s", s.ID, s.endWait)
		}
	})
	return err
}

// endConn ends a connection whose create failed after it reached the runner: this side's sending half closed, then
// whatever the runner sends discarded until its side closes. It returns when that happened.
func endConn(c *net.UnixConn) time.Time {
	c.SetDeadline(time.Time{})
	c.CloseWrite()
	io.Copy(io.Discard, c)
	at := time.Now()
	c.Close()
	return at
}

// SocketPair is a connected unix stream socket pair, both ends close-on-exec: local for this process, remote to
// pass to a sandbox.
func SocketPair() (local net.Conn, remote *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	lf := os.NewFile(uintptr(fds[0]), "harness")
	defer lf.Close()
	local, err = net.FileConn(lf)
	if err != nil {
		syscall.Close(fds[1])
		return nil, nil, err
	}
	return local, os.NewFile(uintptr(fds[1]), "harness-brain"), nil
}
