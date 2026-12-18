package harness

import (
	"context"
	"net"
	"sync"
	"time"
)

// Pool backoff: launches that fail, and brains that end before they had a task, wait from PoolBackoff to
// PoolBackoffMax before the next launch.
const (
	PoolBackoff    = 250 * time.Millisecond
	PoolBackoffMax = 10 * time.Second
)

// Pool keeps brains connected to a Runtime, one per task (the per-task sandbox design): Ready of them ready at all times (launching,
// connecting, or connected without a task) plus one for each task waiting that would start now with a brain
// (Runtime.Demand: under its caps and MaxStarted), so tasks arriving together start in one round of launches, at
// most Max launched at once. A brain serves one task and its connection ends with it (or with a crash, or the runtime
// refusing a frame); the pool then stops it (its sandbox is destroyed) and launches another when one is wanted. No
// brain is ever given a second task.
type Pool struct {
	Runtime *Runtime
	// Launch starts one brain and returns the runtime's end of its connection, which must end when the brain does,
	// and stop, which ends the brain (destroys its sandbox) and returns once it is gone and what it ran in is free for
	// another (a runner container: its next life). The pool calls stop once the connection is over; until stop
	// returns, the caps charge the brain's task's owner for it (go-live review M3).
	Launch func(ctx context.Context) (conn net.Conn, stop func(), err error)
	// Ready is how many ready brains to keep; 0: 2.
	Ready int
	// Max is how many brains may be launched at once, counting those being stopped; 0: the runtime's MaxStarted +
	// Ready.
	Max int
	// Logf, when set, gets a line per failed launch and per brain that ended without a task (no ids).
	Logf func(format string, args ...any)

	mu       sync.Mutex
	live     int           // launched and not yet stopped
	wait     time.Duration // the current backoff (0: none)
	next     time.Time     // no launch before this
	launched int           // launches so far (tests)
}

func (p *Pool) ready() int {
	if p.Ready > 0 {
		return p.Ready
	}
	return 2
}

func (p *Pool) max() int {
	if p.Max > 0 {
		return p.Max
	}
	return p.Runtime.maxStarted() + p.ready()
}

func (p *Pool) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Run keeps the pool until ctx ends, then waits for its brains to stop.
func (p *Pool) Run(ctx context.Context) {
	r := p.Runtime
	r.init()
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		changed := r.Changed()
		ready, wanting := r.Demand()
		want := p.ready() + wanting
		p.mu.Lock()
		until, room := time.Until(p.next), p.live < p.max()
		launch := ready < want && room && until <= 0
		if launch {
			p.live++
			p.launched++
		}
		p.mu.Unlock()
		if launch {
			r.reserve() // counted ready now, so the next round doesn't launch it again
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.one(ctx)
			}()
			continue
		}
		var backoff <-chan time.Time
		if ready < want && room && until > 0 {
			backoff = time.After(until)
		}
		select {
		case <-changed:
		case <-backoff:
		case <-ctx.Done():
		}
	}
}

// one launches a brain, serves its connection until it ends and stops it.
func (p *Pool) one(ctx context.Context) {
	r := p.Runtime
	defer func() {
		p.mu.Lock()
		p.live--
		p.mu.Unlock()
		r.mu.Lock()
		r.noteLocked() // a place freed under Max
		r.mu.Unlock()
	}()
	conn, stop, err := p.Launch(ctx)
	if err != nil {
		r.unreserve()
		if ctx.Err() == nil {
			p.logf("brain: launch failed: %v", err)
			p.backoff()
		}
		return
	}
	start := time.Now()
	got, err := r.serve(ctx, conn)
	stop()
	r.freed(got.sess) // its task's owner was charged for it until now (the caps, go-live review M3)
	switch {
	case ctx.Err() != nil:
	case got.task || time.Since(start) > time.Minute:
		p.mu.Lock()
		p.wait = 0
		p.mu.Unlock()
	default: // it never said hello, or it ended (or was killed) while ready
		p.logf("brain: ended without a task (%v)", err)
		p.backoff()
	}
}

// backoff delays the next launch, longer with each failure in a row.
func (p *Pool) backoff() {
	p.mu.Lock()
	p.wait = min(max(2*p.wait, PoolBackoff), PoolBackoffMax)
	p.next = time.Now().Add(p.wait)
	p.mu.Unlock()
	r := p.Runtime
	r.mu.Lock()
	r.noteLocked()
	r.mu.Unlock()
}

// Launched is how many brains the pool has launched so far.
func (p *Pool) Launched() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.launched
}

// LocalBrains keeps a Pool of brains running in this process on rt until ctx ends: run serves one brain connection
// (brain.Run). For local development, labs and tests: no sandbox, nothing isolates one brain from another.
func LocalBrains(ctx context.Context, rt *Runtime, run func(context.Context, net.Conn) error) {
	(&Pool{Runtime: rt, Launch: LocalLaunch(run)}).Run(ctx)
}

// LocalLaunch is a Pool's Launch for brains running in this process (run serves one connection).
func LocalLaunch(run func(context.Context, net.Conn) error) func(context.Context) (net.Conn, func(), error) {
	return func(ctx context.Context) (net.Conn, func(), error) {
		rc, bc := net.Pipe()
		bctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			run(bctx, bc)
			bc.Close() // the brain is gone: its connection ends with it
		}()
		return rc, func() {
			cancel()
			bc.Close()
			<-done
		}, nil
	}
}
