package main

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/tacyhq/tacy/agentclient"
	"github.com/tacyhq/tacy/guard"
	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/proto"
)

// the per-task sandbox design §4 in agentd: the caps per user tag over the task API, and parking on the queue file across a restart.

// waitParked waits until agentd's runtime has the task parked (it gave its brain back) and no brain is busy.
func waitParkedIn(t *testing.T, p *taskProc, id string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		st, err := p.s.rt.Status(id)
		_, busy := p.s.rt.Brains()
		if err == nil && st.Parked && busy == 0 {
			if st.State != harness.StateWaiting || st.Sub != harness.WaitApproval || len(st.Held) != 1 || st.Failures != 0 {
				t.Fatalf("parked as %+v", st)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("not parked: %+v %v, %d brains busy", st, err, busy)
		}
	}
}

// A task waiting for a person's approval is parked (its brain goes, its slot frees) and stays parked through an
// agentd restart on the same queue file: the new process's ready brains don't take it, /load says it's parked. The
// person's approval after the restart resumes it once: the search runs once, the model isn't asked again for the step
// it had answered, and the stream ends done with every event once.
func TestTasksParkedAcrossRestart(t *testing.T) {
	bootParkAfter = 100 * time.Millisecond
	t.Cleanup(func() { bootParkAfter = 0 })
	path := filepath.Join(t.TempDir(), "queue.db")
	fs := &fakeSearch{}
	m := newStepModel(t, pCalls([3]string{"c1", "web_search", `{"query":"dstack release"}`}), pText("v0.6.1 [1]."))
	p1 := bootTasks(t, path, m, fs, true)
	c1 := p1.conn(t, tasksUser)
	tk, err := c1.StartTask(context.Background(), proto.RunRequest{Permissions: guard.AllowAll(), Messages: user1("latest dstack?")}, "")
	if err != nil {
		t.Fatal(err)
	}
	waitTask(t, c1, tk.Task, func(s *agentclient.Task) bool {
		return s.State == harness.StateWaiting && s.Sub == harness.WaitApproval && s.Held == 1
	})
	waitParkedIn(t, p1, tk.Task)
	if l := p1.s.loadNow(time.Now()); l.Parked != 1 || l.Running != 1 || l.Waiting != 1 {
		t.Fatalf("/load while parked: %+v", l)
	}
	p1.kill()

	p2 := bootTasks(t, path, m, fs, true)
	c2 := p2.conn(t, tasksUser)
	c2.SetTaskSecret(tk.Task, c1.TaskSecret(tk.Task))
	waitParkedIn(t, p2, tk.Task)
	time.Sleep(300 * time.Millisecond) // the new process's ready brains are up: none takes it
	if _, busy := p2.s.rt.Brains(); busy != 0 {
		t.Fatalf("%d brains busy after the restart, want none", busy)
	}
	if st, _ := c2.TaskStatus(context.Background(), tk.Task); st.State != harness.StateWaiting || st.Held != 1 {
		t.Fatalf("the person sees %+v, want waiting with one held", st)
	}
	if l := p2.s.loadNow(time.Now()); l.Parked != 1 {
		t.Fatalf("/load after the restart: %+v", l)
	}
	st, _ := p2.s.rt.Status(tk.Task)
	if err := p2.s.rt.Release(tk.Task, st.Held[0].ID, true, ""); err != nil {
		t.Fatal(err)
	}
	evs := followAll(t, c2, tk.Task, 0)
	contiguous(t, evs, 1)
	if e := evs[len(evs)-1].ev; e.Type != "done" {
		t.Fatalf("events %s", evTypes(evs))
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.queries) != 1 || m.calls.Load() != 2 {
		t.Fatalf("searches %v, model calls %d: want one search and two calls", fs.queries, m.calls.Load())
	}
	if st, _ := p2.s.rt.Status(tk.Task); st.Attempt != 2 || st.Failures != 0 {
		t.Fatalf("status %+v, want attempt 2 and no failure", st)
	}
}

// One user tag holds at most guard.DefaultLimits.AccountRuns brains, its /tasks and /run together: its next task
// waits queued (nothing refused), another tag's task starts at once beside it, and the waiting one starts when one of
// the first tag's ends.
func TestTasksAccountCap(t *testing.T) {
	n := defaultLimits.AccountRuns
	replies := make([]string, n+3)
	for i := range replies {
		replies[i] = "block"
	}
	m := newStepModel(t, replies...)
	p := bootTasks(t, filepath.Join(t.TempDir(), "queue.db"), m, &fakeSearch{}, false)
	const otherUser = "fedcba9876543210fedc"
	ca, cb := p.conn(t, tasksUser), p.conn(t, otherUser)
	req := proto.RunRequest{Permissions: guard.AllowAll(), Messages: user1("hi")}
	var ids []string
	for i := range n + 1 {
		tk, err := ca.StartTask(context.Background(), req, fmt.Sprintf("k-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tk.Task)
	}
	waitCalls(t, m, int32(n))
	b, err := cb.StartTask(context.Background(), req, "")
	if err != nil {
		t.Fatal(err)
	}
	waitTask(t, cb, b.Task, func(s *agentclient.Task) bool { return s.State == harness.StateRunning })
	waitCalls(t, m, int32(n+1))
	time.Sleep(100 * time.Millisecond)
	if got := m.calls.Load(); got != int32(n+1) {
		t.Fatalf("model calls %d, want %d: the tag's task over its cap ran", got, n+1)
	}
	last := ids[n]
	if st, _ := ca.TaskStatus(context.Background(), last); st.State != harness.StateQueued {
		t.Fatalf("the tag's task over its cap: %+v, want queued", st)
	}
	for _, id := range ids[:n] {
		if st, _ := ca.TaskStatus(context.Background(), id); st.State != harness.StateRunning {
			t.Fatalf("%s: %+v, want running", id, st)
		}
	}
	if _, err := ca.CancelTask(context.Background(), ids[0]); err != nil {
		t.Fatal(err)
	}
	waitTask(t, ca, last, func(s *agentclient.Task) bool { return s.State == harness.StateRunning })
	for _, id := range ids[1:] {
		ca.CancelTask(context.Background(), id)
	}
	cb.CancelTask(context.Background(), b.Task)
}
