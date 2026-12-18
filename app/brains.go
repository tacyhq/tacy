package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/runner"
)

// readyBrains is how many brains agentd keeps started and waiting for a task (the per-task sandbox design §3: a pool of 2).
const readyBrains = 2

// A machine with fewer vCPUs than smallMachineCPUs (the Worker's c4-standard-2 fallback: 2 vCPUs, 7 GB) runs at most
// smallMachineRuns tasks at once, read at boot (the per-task sandbox design §7, code review L10): 24 tasks' runners would have 6.5 GiB of
// memory limits there, and it has a quarter of the CPU per task of c3-standard-4's. Scheduled runs keep a third.
const (
	smallMachineCPUs = 4
	smallMachineRuns = 12
)

// smallMachineLimits is l on a machine under smallMachineCPUs: MaxRuns at most smallMachineRuns, and the scheduled
// runs' share (UnattendedRuns) at most a third of it, so people keep two thirds.
func smallMachineLimits(l Limits) Limits {
	l.MaxRuns = min(l.MaxRuns, smallMachineRuns)
	l.UnattendedRuns = min(l.UnattendedRuns, l.MaxRuns/3)
	return l
}

// sandboxes is where brain sandboxes come from: one runnerd for all of them (runner.Client, v0.23.x's runner), or the
// runner containers, each serving one sandbox per container life (runner.Set, the per-task sandbox design §3).
type sandboxes interface {
	Create(ctx context.Context, profile string, files ...*os.File) (*runner.Sandbox, error)
}

// runBrains keeps brains in gVisor sandboxes that runnerd starts (runner/v0, docs/22-sandbox-runner.md), one per
// task (the per-task sandbox design): readyBrains of them ready, more as tasks take them, at most max at once (runnerd's -max, or the
// number of runner containers). Each brain gets one socketpair, one end passed to runnerd with the create (the
// brain's fd 3: no socket path, no listener, nothing else can connect), the other served as its harness/v1
// connection, which carries one task. When either side ends (its task ended, the brain crashed or exited, the runtime
// closed a broken or hung brain, runnerd restarted) the sandbox is destroyed; a task that didn't end resumes in
// another brain from its checkpoint (safe reads interrupted by a runtime restart run again, docs/20).
func runBrains(ctx context.Context, rt *harness.Runtime, sb sandboxes, max int) {
	var free time.Duration
	if set, ok := sb.(*runner.Set); ok { // its runner is dialed again Redial after its side closed
		free = set.Redial
		if free <= 0 {
			free = runner.Redial
		}
	}
	(&harness.Pool{Runtime: rt, Launch: sandboxLaunch(sb, free), Ready: readyBrains, Max: max, Logf: log.Printf}).Run(ctx)
}

// runnerSet is agentd's side of n runner containers (-runners): runner NN's socket is dir/runner-NN/runner.sock (its
// own socket volume) and its listener must run as uid+NN (uid 0: not checked, local runs only). No runner is dialed
// before started + runner.MinLife + runner.Redial: a runner life an earlier agentd used can outlast it by MinLife.
func runnerSet(dir string, n, uid int, started time.Time) *runner.Set {
	s := &runner.Set{NotBefore: started.Add(runner.MinLife + runner.Redial), Logf: log.Printf}
	for k := range n {
		c := runner.Client{Path: filepath.Join(dir, fmt.Sprintf("runner-%02d", k), "runner.sock")}
		if uid > 0 {
			c.UID = uid + k
		}
		s.Runners = append(s.Runners, c)
	}
	return s
}

// sandboxesKilled counts, since this process started, brain sandboxes that ended by themselves without an exit code
// (runnerd went away under them, as when its container is killed), not destroyed by agentd: GET /load's
// sandboxes_killed. A count only.
var sandboxesKilled atomic.Int64

// sandboxLaunch is the pool's Launch: a brain sandbox from runnerd, its connection ending when the sandbox does. The
// create's 30 s include waiting for a runner container to be back from its restart. Stopping a brain destroys its
// sandbox and waits until the runner's side closed (a runner container's life is then over: runner.Sandbox.Close),
// then free more (a runner set's Redial: the runner is free again), so the caps charge the task's owner for the
// runner until then (harness.Pool, go-live review M3).
func sandboxLaunch(sb sandboxes, free time.Duration) func(context.Context) (net.Conn, func(), error) {
	return func(ctx context.Context) (net.Conn, func(), error) {
		local, remote, err := runner.SocketPair()
		if err != nil {
			return nil, nil, err
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		s, err := sb.Create(cctx, "brain", remote)
		cancel()
		remote.Close() // the sandbox holds the only other copy
		if err != nil {
			local.Close()
			return nil, nil, err
		}
		var destroying atomic.Bool
		go func() {
			<-s.Done() // the sandbox ended first: end the connection too
			if !destroying.Load() && s.ExitCode() < 0 {
				sandboxesKilled.Add(1)
			}
			local.Close()
		}()
		return local, func() {
			destroying.Store(true)
			if s.Close() != nil { // that runner isn't dialed again until its side closes (runner.Set)
				log.Printf("brain: a runner's side didn't close after its sandbox ended")
				return
			}
			t := time.NewTimer(time.Until(s.EndedAt().Add(free)))
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done(): // agentd stopping: nothing to start on it
			}
		}, nil
	}
}
