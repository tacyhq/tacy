package runner

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

// Set is agentd's side of the runner containers (the per-task sandbox design §3): each runs a runnerd that serves one sandbox per
// container life (life.go). Create takes a free runner and asks it for a sandbox. A runner is free only once the
// runner's side of its last connection closed (its PID 1 holds it until its life ends) and Redial more, and never
// before NotBefore; so agentd's next sandbox on a runner is always in a new container life, whatever the last one
// left behind. A runner that can't be dialed (restarting: no socket yet) is tried again after Retry, as is one whose
// socket's listener isn't its uid (logged). While every runner is busy or restarting, Create waits.
type Set struct {
	Runners []Client
	// NotBefore: no runner is dialed before it. agentd sets its own start plus MinLife and Redial: a life an earlier
	// agentd used can outlast that agentd by up to MinLife, and this one has no record of it.
	NotBefore time.Time
	Redial    time.Duration // 0: Redial
	Retry     time.Duration // after a failed dial; 0: 250 ms
	Logf      func(format string, args ...any)

	once    sync.Once
	mu      sync.Mutex
	st      []runnerState
	changed chan struct{}
	next    int // where the next search for a free runner starts (round robin)
	refused int
}

type runnerState struct {
	busy      bool
	notBefore time.Time
	conns     int // connections that sent a create (one per container life)
}

func (s *Set) init() {
	s.once.Do(func() {
		s.st = make([]runnerState, len(s.Runners))
		s.changed = make(chan struct{})
	})
}

func (s *Set) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Len is the number of runners: the most sandboxes at once.
func (s *Set) Len() int { return len(s.Runners) }

// Create asks a free runner for a sandbox of profile, passing files (as Client.Create), waiting while none is free
// until ctx ends. A runner the create reached is free again only once its side of the connection closed: when the
// sandbox ends (Sandbox.Close), or right after a create it refused.
func (s *Set) Create(ctx context.Context, profile string, files ...*os.File) (*Sandbox, error) {
	s.init()
	var last error
	for {
		i, wait, changed := s.take(time.Now())
		if i < 0 {
			if wait < 0 {
				wait = time.Hour // until a release
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, errors.Join(ctx.Err(), last)
			case <-changed:
			case <-t.C:
			}
			t.Stop()
			continue
		}
		cl := &s.Runners[i]
		c, err := cl.dial(ctx)
		if err != nil { // nothing sent: try the others, this one again after Retry
			if errors.Is(err, ErrPeer) {
				s.logf("runner: %v", err)
				s.mu.Lock()
				s.refused++
				s.mu.Unlock()
			}
			s.release(i, time.Now().Add(s.retry()))
			last = err
			if ctx.Err() != nil {
				return nil, errors.Join(ctx.Err(), last)
			}
			continue
		}
		s.mu.Lock()
		s.st[i].conns++
		s.mu.Unlock()
		sb, err := open(ctx, c, profile, files, cl.EndWait)
		if err != nil { // this life is used: free once its side closed
			go func() { s.release(i, endConn(c).Add(s.redial())) }()
			return nil, err
		}
		go func() {
			<-sb.Ended()
			s.release(i, sb.EndedAt().Add(s.redial()))
		}()
		return sb, nil
	}
}

// take marks a free runner busy and returns it; else -1, how long until one may be free (-1: when one is released)
// and a channel closed at the next release.
func (s *Set) take(now time.Time) (int, time.Duration, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wait := time.Duration(-1)
	n := len(s.st)
	for k := range n {
		j := (s.next + k) % n
		r := &s.st[j]
		if r.busy {
			continue
		}
		at := r.notBefore
		if s.NotBefore.After(at) {
			at = s.NotBefore
		}
		if !now.Before(at) {
			r.busy = true
			s.next = (j + 1) % n
			return j, 0, nil
		}
		if d := at.Sub(now); wait < 0 || d < wait {
			wait = d
		}
	}
	return -1, wait, s.changed
}

func (s *Set) release(i int, notBefore time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st[i].busy, s.st[i].notBefore = false, notBefore
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Set) redial() time.Duration {
	if s.Redial > 0 {
		return s.Redial
	}
	return Redial
}

func (s *Set) retry() time.Duration {
	if s.Retry > 0 {
		return s.Retry
	}
	return 250 * time.Millisecond
}

// SetStats is a Set's state, for tests and diagnostics.
type SetStats struct {
	Busy    int   // runners with a connection open or a dial in progress
	Conns   []int // per runner, the connections that sent a create
	Refused int   // dials refused for their listener's uid
}

// Stats reports the Set's state.
func (s *Set) Stats() SetStats {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := SetStats{Refused: s.refused}
	for _, r := range s.st {
		if r.busy {
			st.Busy++
		}
		st.Conns = append(st.Conns, r.conns)
	}
	return st
}
