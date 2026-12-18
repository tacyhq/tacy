package harness

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"testing"
	"time"
)

// Parking (the per-task sandbox design §4, review 2 M2), the release gate's tests: a task waiting on a person gives its brain back, takes
// none through restarts, and only a decision, a steer or a cancel ends its park.

// testParkAfter is the tests' ParkAfter: short, so a task parks within the test.
const testParkAfter = 50 * time.Millisecond

// waitParked waits until the task is parked: waiting for the approval of its held mail, with no brain.
func waitParked(t *testing.T, rt *Runtime, id string) TaskStatus {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		st, err := rt.Status(id)
		if err == nil && st.Parked {
			if st.State != StateWaiting || st.Sub != WaitApproval || len(st.Held) != 1 {
				t.Fatalf("parked as %+v, want waiting for approval", st)
			}
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("task %s not parked: %+v %v", id, st, err)
		}
	}
}

// noTaskFor checks that the brain c is given no task for a while.
func noTaskFor(t *testing.T, ctx context.Context, c *Client, what string) {
	t.Helper()
	actx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if tk, err := c.Accept(actx); err == nil {
		t.Fatalf("%s: a brain was given %s", what, tk.ID)
	}
}

// parkHeld boots a process parking after testParkAfter, starts t1 on a brain and holds its mail until it parks: its
// brain's connection closes, no failure is counted, and the mark is in the queue.
func parkHeld(t *testing.T, mem *MemStore) *process {
	t.Helper()
	p := bootWith(t, mem, testParkAfter)
	if err := p.f.Start("t1", restartTask()); err != nil {
		t.Fatal(err)
	}
	p.connect(t)
	p.sendHeld(t)
	st := waitParked(t, p.f.Runtime, "t1")
	waitClosed(t, p.c, "the parked task's brain")
	if st.Failures != 0 || st.Attempt != 1 {
		t.Fatalf("parked: %+v, want no failure", st)
	}
	waitBrains(t, p.f.Runtime, 0, 0)
	if l := p.f.Load(time.Minute); l.Parked != 1 || l.Running != 1 || l.Waiting != 1 || l.Queued != 0 {
		t.Fatalf("load while parked %+v", l)
	}
	if s, _ := mem.Task("t1"); s == nil || !s.Parked || s.State != StateWaiting || s.Sub != WaitApproval {
		t.Fatalf("stored %+v, want parked", s)
	}
	return p
}

// A parked task takes no brain through runtime restarts (review 2 M2: today's restart handed every held task to a
// brain). After three restarts with a brain connected and idle each time, it's still parked with no failure; approved
// after the last one, it resumes in that brain once and its mail goes out once.
func TestParkedSurvivesRestart(t *testing.T) {
	mem := NewMemStore()
	p := parkHeld(t, mem)
	for restart := 1; restart <= 3; restart++ {
		p.kill()
		p = bootWith(t, mem, testParkAfter)
		st := waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
		if !st.Parked || st.Failures != 0 || len(st.Held) != 1 {
			t.Fatalf("restart %d: %+v", restart, st)
		}
		p.c = brainConn(t, p.ctx, p.f.Runtime, 1)
		noTaskFor(t, p.ctx, p.c, "a parked task after a restart")
		if _, busy := p.f.Brains(); busy != 0 {
			t.Fatalf("restart %d: %d brains busy", restart, busy)
		}
		if l := p.f.Load(time.Minute); l.Parked != 1 || l.Running != 1 {
			t.Fatalf("restart %d: load %+v", restart, l)
		}
	}
	if err := p.f.Release("t1", "s1.a0", true, ""); err != nil {
		t.Fatal(err)
	}
	tk, err := p.c.Accept(p.ctx)
	if err != nil || tk.ID != "t1" || tk.Start.Attempt != 2 {
		t.Fatalf("after the decision: %+v %v, want t1 at attempt 2", tk, err)
	}
	p.task = tk
	if err := <-p.sendHeld(t); err != nil {
		t.Fatalf("approved mail: %v", err)
	}
	if n := p.f.ActionRuns("t1", "mail.send"); n != 1 {
		t.Fatalf("mail.send ran %d times", n)
	}
	if err := p.task.Done(p.ctx, "d", Done{Outcome: OutcomeSucceeded, Text: "sent"}); err != nil {
		t.Fatal(err)
	}
	if o, err := p.f.Wait(p.ctx, "t1"); err != nil || o.State != OutcomeSucceeded {
		t.Fatalf("outcome %+v %v", o, err)
	}
	if s, _ := mem.Task("t1"); s.Parked || s.Failures != 0 {
		t.Fatalf("stored after the end %+v", s)
	}
}

// A decision while the task is parked in this process: its held mail goes out at once, once, with no brain
// connected, and is journaled; the new brain that resumes the task re-sends the model call and the mail and both are
// answered from the journal (the model isn't asked again, the mail isn't sent again).
func TestParkedDecision(t *testing.T) {
	mem := NewMemStore()
	p := parkHeld(t, mem)
	if err := p.f.Release("t1", "s1.a0", true, ""); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); p.f.ActionRuns("t1", "mail.send") != 1; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the approved mail didn't run with no brain")
		}
	}
	st := waitState(t, p.f.Runtime, "t1", StateRunning, "")
	if st.Parked || st.Failures != 0 {
		t.Fatalf("after the decision %+v", st)
	}
	if s, _ := mem.Task("t1"); s.Parked {
		t.Fatal("the mark outlived the decision")
	}
	recs, _ := mem.Journal("t1")
	if len(recs) != 2 || !recs[1].Done || recs[1].Err != nil {
		t.Fatalf("journal %+v, want the mail done", recs)
	}
	p.connect(t)
	if p.task.Start.Attempt != 2 {
		t.Fatalf("resumed at attempt %d", p.task.Start.Attempt)
	}
	if err := <-p.sendHeld(t); err != nil {
		t.Fatalf("the re-sent mail: %v", err)
	}
	if n, m := p.f.ActionRuns("t1", "mail.send"), p.f.ModelCalls("t1"); n != 1 || m != 1 {
		t.Fatalf("mail.send ran %d times, the model was asked %d times: want once each", n, m)
	}
	if err := p.task.Done(p.ctx, "d", Done{Outcome: OutcomeSucceeded, Text: "sent"}); err != nil {
		t.Fatal(err)
	}
	if o, _ := p.f.Wait(p.ctx, "t1"); o.State != OutcomeSucceeded {
		t.Fatalf("outcome %+v", o)
	}
}

// A decision for a task an earlier process parked: no live hold, so the decision waits for the brain's re-send
// (r.decided); the task is un-parked at once and resumes once. A denial the same way: the mail never goes out.
func TestParkedDecisionAfterRestart(t *testing.T) {
	for _, allow := range []bool{true, false} {
		t.Run(map[bool]string{true: "approved", false: "denied"}[allow], func(t *testing.T) {
			mem := NewMemStore()
			p := parkHeld(t, mem)
			p.kill()
			p = bootWith(t, mem, testParkAfter)
			waitParked(t, p.f.Runtime, "t1")
			if err := p.f.Release("t1", "s1.a0", allow, "not now"); err != nil {
				t.Fatal(err)
			}
			if st, _ := p.f.Status("t1"); st.Parked {
				t.Fatalf("still parked after the decision: %+v", st)
			}
			if s, _ := mem.Task("t1"); s.Parked {
				t.Fatal("the mark outlived the decision")
			}
			p.connect(t)
			err := <-p.sendHeld(t)
			switch {
			case allow && err != nil:
				t.Fatalf("approved mail: %v", err)
			case !allow && (err == nil || err.Error() != "denied: not now"):
				t.Fatalf("denied mail: %v", err)
			}
			want := map[bool]int{true: 1, false: 0}[allow]
			if n := p.f.ActionRuns("t1", "mail.send"); n != want {
				t.Fatalf("mail.send ran %d times, want %d", n, want)
			}
			if st, _ := p.f.Status("t1"); st.Failures != 0 || st.Attempt != 2 {
				t.Fatalf("status %+v", st)
			}
		})
	}
}

// Only a decision, a steer or a cancel ends a park (a deadline is a cancel).
func TestParkEnds(t *testing.T) {
	// A steer un-parks it: a new brain gets the message after its start, re-sends the held mail, which waits again,
	// and the task parks again. Approved then, the mail goes out once.
	t.Run("steer", func(t *testing.T) {
		mem := NewMemStore()
		p := parkHeld(t, mem)
		n, err := p.f.Steer("t1", "cc me too")
		if err != nil || n != 1 {
			t.Fatalf("steer: %d %v", n, err)
		}
		if st, _ := p.f.Status("t1"); st.Parked {
			t.Fatal("still parked after a steer")
		}
		p.connect(t)
		if p.task.Start.Attempt != 2 {
			t.Fatalf("attempt %d", p.task.Start.Attempt)
		}
		var got []Steer
		for deadline := time.Now().Add(3 * time.Second); len(got) == 0; time.Sleep(2 * time.Millisecond) {
			got = p.task.Steers() // takes them
			if time.Now().After(deadline) {
				t.Fatal("the new brain didn't get the steer")
			}
		}
		if len(got) != 1 || got[0].N != 1 || got[0].Text != "cc me too" {
			t.Fatalf("steers %+v", got)
		}
		p.sendHeld(t)
		waitParked(t, p.f.Runtime, "t1") // waits for the person again, then parks again
		waitClosed(t, p.c, "the steered brain after it parked again")
		if err := p.f.Release("t1", "s1.a0", true, ""); err != nil {
			t.Fatal(err)
		}
		p.connect(t)
		if err := <-p.sendHeld(t); err != nil {
			t.Fatal(err)
		}
		if n := p.f.ActionRuns("t1", "mail.send"); n != 1 {
			t.Fatalf("mail.send ran %d times", n)
		}
		if st, _ := p.f.Status("t1"); st.Failures != 0 || st.Attempt != 3 {
			t.Fatalf("status %+v", st)
		}
	})
	// A cancel ends a parked task at once (no brain to tell): its mail never goes out and a late decision is refused.
	t.Run("cancel", func(t *testing.T) {
		mem := NewMemStore()
		p := parkHeld(t, mem)
		if err := p.f.Cancel("t1", "person"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(p.ctx, time.Second)
		defer cancel()
		if o, err := p.f.Wait(ctx, "t1"); err != nil || o.State != OutcomeCancelled {
			t.Fatalf("outcome %+v %v", o, err)
		}
		if err := p.f.Release("t1", "s1.a0", true, ""); err == nil {
			t.Fatal("a cancelled task's mail was approved")
		}
		if p.f.ActionRuns("t1", "mail.send") != 0 {
			t.Fatal("the held mail ran")
		}
		if s, _ := mem.Task("t1"); s.Parked {
			t.Fatal("an ended task is parked")
		}
		p.connect2(t)
	})
	// A cancel of a task an earlier process parked: the same.
	t.Run("cancel after a restart", func(t *testing.T) {
		mem := NewMemStore()
		p := parkHeld(t, mem)
		p.kill()
		p = bootWith(t, mem, testParkAfter)
		waitParked(t, p.f.Runtime, "t1")
		if err := p.f.Cancel("t1", "person"); err != nil {
			t.Fatal(err)
		}
		if o, err := p.f.Wait(p.ctx, "t1"); err != nil || o.State != OutcomeCancelled {
			t.Fatalf("outcome %+v %v", o, err)
		}
		p.connect2(t)
	})
	// The deadline cancels a parked task.
	t.Run("deadline", func(t *testing.T) {
		mem := NewMemStore()
		p := bootWith(t, mem, testParkAfter)
		s := restartTask()
		s.Limits.Deadline = time.Now().Add(500 * time.Millisecond).UTC().Format(time.RFC3339Nano)
		if err := p.f.Start("t1", s); err != nil {
			t.Fatal(err)
		}
		p.connect(t)
		p.sendHeld(t)
		waitParked(t, p.f.Runtime, "t1")
		if o, err := p.f.Wait(p.ctx, "t1"); err != nil || o.State != OutcomeCancelled {
			t.Fatalf("outcome %+v %v", o, err)
		}
		if p.f.ActionRuns("t1", "mail.send") != 0 {
			t.Fatal("the held mail ran")
		}
	})
}

// connect2 checks that a brain connecting now is given nothing (the ended task isn't resumed).
func (p *process) connect2(t *testing.T) {
	t.Helper()
	noTaskFor(t, p.ctx, brainConn(t, p.ctx, p.f.Runtime, 1), "an ended task")
}

// Parking is only for a person: a parent waiting on its children, and a task with anything else in flight beside a
// held request (a search still running), keep their brain past ParkAfter. Once the search is done and only the held
// request is left, the task parks.
func TestParkOnlyForPeople(t *testing.T) {
	t.Run("children", func(t *testing.T) {
		f := NewFake()
		f.ParkAfter = testParkAfter
		f.Holds = map[string]string{"task.wait": WaitChildren}
		f.Model = Script(Calls(ToolCall{ID: "c1", Name: "task.wait", Args: jsontext.Value(`{}`)}))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Start("t1", isoStart("s1", "x", "task.wait")); err != nil {
			t.Fatal(err)
		}
		c := brainConn(t, ctx, f.Runtime, 1)
		tk, err := c.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tk.ModelCall(ctx, "s1.m", ModelCall{Model: "m", Messages: []Message{{Role: "user", Content: "x"}}}); err != nil {
			t.Fatal(err)
		}
		go tk.Action(ctx, "s1.a0", Action{Name: "task.wait", Args: jsontext.Value(`{}`), Call: "c1"})
		waitState(t, f.Runtime, "t1", StateWaiting, WaitChildren)
		time.Sleep(6 * testParkAfter)
		if st, _ := f.Status("t1"); st.Parked {
			t.Fatal("a parent waiting on its children was parked")
		}
		if _, busy := f.Brains(); busy != 1 {
			t.Fatalf("%d brains busy, want the parent's", busy)
		}
	})
	t.Run("search in flight", func(t *testing.T) {
		f := NewFake()
		f.ParkAfter = testParkAfter
		f.Holds = map[string]string{"mail.send": WaitApproval}
		release := make(chan struct{})
		f.Actions["web.search"] = func(ctx context.Context, _ *TaskInfo, _ jsontext.Value) (*ActionResult, error) {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return &ActionResult{Status: ActionDone, Output: jsontext.Value(`{"results":[]}`)}, nil
		}
		f.Model = Script(Calls(ToolCall{ID: "c1", Name: "mail.send", Args: jsontext.Value(`{}`)},
			ToolCall{ID: "c2", Name: "web.search", Args: jsontext.Value(`{}`)}))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Start("t1", restartTask()); err != nil {
			t.Fatal(err)
		}
		c := brainConn(t, ctx, f.Runtime, 1)
		tk, err := c.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tk.ModelCall(ctx, "s1.m", heldCall); err != nil {
			t.Fatal(err)
		}
		go tk.Action(ctx, "s1.a0", Action{Name: "mail.send", Args: jsontext.Value(`{}`), Call: "c1"})
		searched := make(chan error, 1)
		go func() {
			_, err := tk.Action(ctx, "s1.a1", Action{Name: "web.search", Args: jsontext.Value(`{}`), Call: "c2"})
			searched <- err
		}()
		waitState(t, f.Runtime, "t1", StateWaiting, WaitApproval)
		time.Sleep(6 * testParkAfter)
		if st, _ := f.Status("t1"); st.Parked {
			t.Fatal("parked while a search ran")
		}
		close(release)
		if err := <-searched; err != nil {
			t.Fatalf("the search: %v", err)
		}
		waitParked(t, f.Runtime, "t1")
		waitClosed(t, c, "the brain once only the held mail was left")
		if st, _ := f.Status("t1"); st.Failures != 0 {
			t.Fatalf("status %+v", st)
		}
	})
}

// A stored mark on a task no request of which is held for a person (a release before parking resumed it after a
// rollback, and it went on) is dropped at the next restore: the task gets a brain.
func TestParkedMarkWithoutHold(t *testing.T) {
	mem := NewMemStore()
	p := boot(t, mem)
	if err := p.f.Start("t1", restartTask()); err != nil {
		t.Fatal(err)
	}
	p.connect(t)
	if err := p.task.Status(Status{Note: "working"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.SetParked("t1", true); err != nil { // what a rollback and a roll forward can leave
		t.Fatal(err)
	}
	p.kill()
	p = boot(t, mem)
	if st, _ := p.f.Status("t1"); st.Parked {
		t.Fatalf("restored parked with nothing held: %+v", st)
	}
	if s, _ := mem.Task("t1"); s.Parked {
		t.Fatal("the stale mark is still stored")
	}
	p.connect(t)
	if p.task.ID != "t1" || p.task.Start.Attempt != 2 {
		t.Fatalf("resumed %+v", p.task.Start)
	}
}

// A mark that can't be stored doesn't park: the task keeps its brain (a restart would hand it one anyway).
func TestParkNeedsTheMark(t *testing.T) {
	mem := NewMemStore()
	p := bootWith(t, mem, testParkAfter)
	p.f.Store = &noParkStore{Store: mem}
	if err := p.f.Start("t1", restartTask()); err != nil {
		t.Fatal(err)
	}
	p.connect(t)
	p.sendHeld(t)
	waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
	time.Sleep(6 * testParkAfter)
	if st, _ := p.f.Status("t1"); st.Parked {
		t.Fatal("parked without its mark")
	}
	if n := p.f.Load(time.Minute).StoreErrors; n < 1 { // each try counted (GET /load's store_errors, code review L6)
		t.Fatalf("store errors %d: the refused marks weren't counted", n)
	}
	select {
	case <-p.c.Closed():
		t.Fatal("the brain was let go without the mark")
	default:
	}
}

type noParkStore struct{ Store }

func (noParkStore) SetParked(string, bool) error { return errors.New("store unavailable") }
