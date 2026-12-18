package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/tacyhq/tacy/brain"
	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/runner"
	"github.com/tacyhq/tacy/runner/runnertest"
)

// agentd's pool over runner containers that each serve one sandbox per life (the per-task sandbox design §3, review 2 M1; fake runners,
// the same lifecycle as runnerd's -one-life): two accounts' tasks each run in a runner life of their own, no life
// serves two sandboxes, and a runner serves again only in a new life, after the last one ended. The pool keeps its
// ready brains while runners restart.
func TestSandboxPerTaskOnRunners(t *testing.T) {
	const n = 5 // 3 tasks + 2 ready
	rs := runnertest.StartRunners(t, n, runnertest.RunnerOptions{MinLife: 200 * time.Millisecond})
	f := harness.NewFake()
	f.MaxStarted = 3
	release := make(chan struct{})
	f.Model = func(ctx context.Context, _ *harness.TaskInfo, _ *harness.ModelCall) (*harness.ModelResult, error) {
		select {
		case <-release:
			return harness.Text("ok"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go runBrains(ctx, f.Runtime, rs.Set, rs.Set.Len())
	start := func(id, space string) {
		t.Helper()
		s := harness.Start{Space: space, Attempt: 1, Agent: harness.AgentRef{ID: "a", Version: "1", Digest: "00"},
			Models: []string{"m"}, Input: []harness.Message{{Role: "user", Content: "hi " + id}},
			Limits: harness.TaskLimits{MaxSteps: 2, MaxModelCalls: 3}}
		if err := f.Start(id, s); err != nil {
			t.Fatal(err)
		}
	}
	waitBusy := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			ready, busy := f.Brains()
			if busy == want && ready == readyBrains {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("brains: %d ready, %d busy; want %d busy, %d ready", ready, busy, want, readyBrains)
			}
		}
	}
	waitBusy(0)
	start("a1", "s_alice") // account A
	start("b1", "s_bob")   // account B
	start("a2", "s_alice")
	waitBusy(3)
	close(release)
	wctx, wcancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer wcancel()
	for _, id := range []string{"a1", "b1", "a2"} {
		if o, err := f.Wait(wctx, id); err != nil || o.State != harness.OutcomeSucceeded {
			t.Fatalf("%s: %+v %v", id, o, err)
		}
	}
	// A second round, more tasks than ready brains: the rest wait for runners back from their restart, in new lives.
	start("b2", "s_bob")
	start("a3", "s_alice")
	start("b3", "s_bob")
	for _, id := range []string{"b2", "a3", "b3"} {
		if o, err := f.Wait(wctx, id); err != nil || o.State != harness.OutcomeSucceeded {
			t.Fatalf("%s: %+v %v", id, o, err)
		}
	}
	waitBusy(0)
	served, again := 0, 0
	last := map[int]runnertest.Life{}
	for _, l := range rs.Lives() {
		if len(l.Sandboxes) > 1 {
			t.Errorf("runner %d life %d served %d sandboxes", l.Runner, l.N, len(l.Sandboxes))
		}
		if p, ok := last[l.Runner]; ok {
			if !l.Accepted.IsZero() && l.Accepted.Before(p.End) {
				t.Errorf("runner %d: life %d connected before life %d ended", l.Runner, l.N, p.N)
			}
			if len(l.Sandboxes) > 0 && len(p.Sandboxes) > 0 {
				again++ // a runner that served before, now in a new life
			}
		}
		last[l.Runner] = l
		served += len(l.Sandboxes)
	}
	// 6 tasks, each in a life of its own (one task per brain, one brain per life), some on runners used before.
	if served < 6 || again == 0 {
		t.Errorf("%d sandboxes over %d lives, %d in a runner's later life", served, len(rs.Lives()), again)
	}
	for _, id := range []string{"a1", "b1", "a2", "b2", "a3", "b3"} {
		if st, _ := f.Status(id); st.Failures != 0 {
			t.Errorf("%s: %d failures", id, st.Failures)
		}
	}
	if st := rs.Set.Stats(); st.Refused != 0 {
		t.Errorf("refused peers: %+v", st)
	}
}

// The runner set agentd builds from its flags: one socket per runner in its own directory, uid base + NN, no dial
// before MinLife + Redial after agentd's start.
func TestRunnerSetFlags(t *testing.T) {
	started := time.Now()
	s := runnerSet("/run/tacy", 28, 20000, started)
	if s.Len() != 28 || s.Runners[0].Path != "/run/tacy/runner-00/runner.sock" || s.Runners[27].Path != "/run/tacy/runner-27/runner.sock" ||
		s.Runners[0].UID != 20000 || s.Runners[27].UID != 20027 || !s.NotBefore.Equal(started.Add(runner.MinLife+runner.Redial)) {
		t.Fatalf("%+v", s)
	}
	if local := runnerSet("/tmp/x", 3, 0, started); local.Runners[2].UID != 0 {
		t.Fatalf("uid 0 (local): %+v", local.Runners[2])
	}
}

// /run waits for the brain pool (the per-task sandbox design §4, review 1 L1), not for any connected brain: it goes on once a brain is
// ready or says hello while it waits, and gives up (agent_unavailable) when the pool can't start one.
func TestRunWaitsForPool(t *testing.T) {
	f := harness.NewFake()
	s := &server{rt: f.Runtime}
	ctx := t.Context()
	if s.waitPool(ctx, 100*time.Millisecond) {
		t.Fatal("up with no brain")
	}

	// A pool whose launches wait until released: the run waits, then goes on at the first hello.
	gate := make(chan struct{})
	local := harness.LocalLaunch(brain.Run)
	launch := func(ctx context.Context) (net.Conn, func(), error) {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		return local(ctx)
	}
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go (&harness.Pool{Runtime: f.Runtime, Launch: launch, Ready: 1, Max: 2}).Run(pctx)
	got := make(chan bool, 1)
	go func() { got <- s.waitPool(ctx, 5*time.Second) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-got:
		t.Fatal("went on before any brain")
	default:
	}
	close(gate)
	select {
	case up := <-got:
		if !up {
			t.Fatal("not up after a hello")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after a hello")
	}
	if !s.waitPool(ctx, 10*time.Millisecond) { // a ready brain: at once
		t.Fatal("not up with a ready brain")
	}

	// A pool that can't start brains (every launch fails): not up.
	g := harness.NewFake()
	s2 := &server{rt: g.Runtime}
	go (&harness.Pool{Runtime: g.Runtime, Launch: func(context.Context) (net.Conn, func(), error) {
		return nil, nil, errors.New("no runner")
	}}).Run(pctx)
	if s2.waitPool(ctx, 300*time.Millisecond) {
		t.Fatal("up though no brain can start")
	}
}

// the per-task sandbox design §7 (code review L10): on a machine under 4 vCPUs (c4-standard-2, 7 GB) agentd runs at most 12 tasks at
// once, 4 of them scheduled runs; a lower -max-runs stays as given.
func TestSmallMachineLimits(t *testing.T) {
	l := smallMachineLimits(defaultLimits)
	if l.MaxRuns != 12 || l.UnattendedRuns != 4 || l.AccountRuns != defaultLimits.AccountRuns || l.MaxQueue != defaultLimits.MaxQueue {
		t.Fatalf("%+v", l)
	}
	low := defaultLimits
	low.MaxRuns = 6
	if l := smallMachineLimits(low); l.MaxRuns != 6 || l.UnattendedRuns != 2 {
		t.Fatalf("%+v", l)
	}
	if defaultLimits.MaxRuns != 24 || defaultLimits.UnattendedRuns != 8 {
		t.Fatal("the defaults changed")
	}
}
