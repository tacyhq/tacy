package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/queue"
	"github.com/tacyhq/tacy/runner/runnertest"
)

// blockingSearch holds the first search until release, telling started when it's there.
type blockingSearch struct {
	*paritySearch
	started, release chan struct{}
	first            bool
}

func (b *blockingSearch) Search(ctx context.Context, q string, n int) ([]SearchResult, error) {
	if !b.first {
		b.first = true
		close(b.started)
		<-b.release
	}
	return b.paritySearch.Search(ctx, q, n)
}

// Every brain sandbox dies while the task's search runs (its brain and the ready ones, as when runnerd restarts):
// agentd's pool starts new sandboxes through runnerd, the runtime resumes the task from its checkpoint in one of
// them, and the run's events are exactly the recorded ones; the search ran once and the model wasn't asked again
// for the step it had answered. The ready brains that died as the task was given to them count no failure: it
// resumes and succeeds. In real gVisor with TACY_RUNSC and TACY_BRAIN_BIN.
func TestBrainCrashBehindRunner(t *testing.T) {
	var sc parityScenario
	for _, s := range parityScenarios {
		if s.name == "search" {
			sc = s
		}
	}
	pm := &parityModel{replies: sc.model}
	model := httptest.NewServer(pm)
	defer model.Close()
	ps := &blockingSearch{paritySearch: &paritySearch{}, started: make(chan struct{}), release: make(chan struct{})}
	s, env := parityServerEnv(t, "gatewayd+runner", model, ps, newParityWeb())
	errs := make(chan string, 2)
	go func() {
		defer close(ps.release)
		<-ps.started
		if n := env.KillBrains(); n < 1 {
			errs <- fmt.Sprintf("killed %d brains, want the task's and the ready ones", n)
		}
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if _, busy := s.rt.Brains(); busy == 1 {
				return // the task has a new brain
			}
			if time.Now().After(deadline) {
				errs <- "no new brain took the task"
				return
			}
		}
	}()
	got := normalize(runParity(t, s, sc.req))
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	b, _ := json.MarshalIndent(got, "", " ")
	want, err := os.ReadFile(filepath.Join("testdata", "parity", "search.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(b)) {
		t.Errorf("events after a brain crash differ from the recorded run\nwant %s\ngot  %s", types(mustRecord(want).Events), types(got.Events))
	}
	if len(ps.queries) != 1 || pm.n != 2 {
		t.Errorf("searches %d, model calls %d: want 1 and 2", len(ps.queries), pm.n)
	}
}

func mustRecord(b []byte) parityRecord {
	var r parityRecord
	json.Unmarshal(b, &r)
	return r
}

// One brain sandbox per task behind runnerd (the per-task sandbox design; the fake runner, same lifecycle as runsc): agentd's pool
// keeps two ready, each task takes its own, and tasks restored from a queue file an earlier process wrote each get
// a sandbox of their own too. A sandbox ends with its task; no failure is counted for the restart.
func TestOwnSandboxPerTask(t *testing.T) {
	env := runnertest.Start(t)
	path := filepath.Join(t.TempDir(), "queue.db")
	release := make(chan struct{})
	boot := func() (*harness.Fake, *deadQueue, context.CancelFunc) {
		q, err := queue.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { q.Close() })
		dq := &deadQueue{Store: q}
		f := harness.NewFakeOn(dq)
		f.MaxStarted = 4
		f.Model = func(ctx context.Context, _ *harness.TaskInfo, _ *harness.ModelCall) (*harness.ModelResult, error) {
			select {
			case <-release:
				return harness.Text("ok"), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if _, err := f.Restore(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go runBrains(ctx, f.Runtime, env.Client, runnertest.MaxSandboxes)
		return f, dq, cancel
	}
	busy := func(f *harness.Fake, want int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			ready, b := f.Brains()
			if b == want && ready == readyBrains && env.Brains() == want+readyBrains {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("brains: %d ready, %d busy, %d sandboxes; want %d busy", ready, b, env.Brains(), want)
			}
		}
	}
	f1, dq1, stop1 := boot()
	ids := []string{"t1", "t2", "t3"}
	for _, id := range ids {
		s := harness.Start{Space: "s_" + id, Attempt: 1, Agent: harness.AgentRef{ID: "a", Version: "1", Digest: "00"},
			Models: []string{"m"}, Input: []harness.Message{{Role: "user", Content: "hi"}},
			Limits: harness.TaskLimits{MaxSteps: 2, MaxModelCalls: 3}}
		if err := f1.Start(id, s); err != nil {
			t.Fatal(err)
		}
	}
	busy(f1, 3)          // three sandboxes, one task each, and two ready
	dq1.dead.Store(true) // agentd restarts: its brains go with it
	stop1()
	for deadline := time.Now().Add(10 * time.Second); env.Brains() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d sandboxes left after agentd stopped", env.Brains())
		}
	}

	f2, _, _ := boot()
	busy(f2, 3) // the restored tasks, a sandbox each
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, id := range ids {
		o, err := f2.Wait(ctx, id)
		if err != nil || o.State != harness.OutcomeSucceeded {
			t.Fatalf("%s: %+v %v", id, o, err)
		}
		if st, _ := f2.Status(id); st.Failures != 0 || st.Attempt != 2 {
			t.Errorf("%s: %+v, want attempt 2 and no failure", id, st)
		}
	}
	busy(f2, 0) // their sandboxes are gone; two ready remain
}
