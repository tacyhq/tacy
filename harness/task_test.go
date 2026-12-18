package harness

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// The task model in the runtime (docs/27 slice 1): lifecycle states as requests are held and decided, held
// requests across runtime restarts, the attempts cap counting brain failures only, and once-only task ids.

// deadStore is a Store whose process can die: after kill, every write is dropped and every read still works (the
// file stays; the process that wrote it is gone). A test's "restart" kills the old runtime's store and opens a
// new runtime on the same one, so nothing the old runtime does afterwards (noticing its brain is gone, a timer)
// reaches the store, as when the process exits.
type deadStore struct {
	Store
	dead atomic.Bool
}

var errDead = errors.New("process gone")

func (d *deadStore) AddTask(id string, start, opts jsontext.Value) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.AddTask(id, start, opts)
}
func (d *deadStore) SetAttempt(id string, a, f int) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.SetAttempt(id, a, f)
}
func (d *deadStore) SetState(id, state, sub string) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.SetState(id, state, sub)
}
func (d *deadStore) SetTaint(id, by string) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.SetTaint(id, by)
}
func (d *deadStore) AddSteer(id string, st Steer) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.AddSteer(id, st)
}
func (d *deadStore) SetParked(id string, parked bool) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.SetParked(id, parked)
}
func (d *deadStore) SetCancelled(id string) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.SetCancelled(id)
}
func (d *deadStore) EndTask(id string, o Outcome) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.EndTask(id, o)
}
func (d *deadStore) DeleteTask(id string) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.DeleteTask(id)
}
func (d *deadStore) Begin(task, id, kind string, h [32]byte, req jsontext.Value) (Record, bool, error) {
	if d.dead.Load() {
		return Record{}, false, errDead
	}
	return d.Store.Begin(task, id, kind, h, req)
}
func (d *deadStore) Hold(task, id, sub string) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.Hold(task, id, sub)
}
func (d *deadStore) Finish(task, id string, body jsontext.Value, e *Error) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.Finish(task, id, body, e)
}
func (d *deadStore) SaveCheckpoint(task string, cp *Checkpoint) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.SaveCheckpoint(task, cp)
}
func (d *deadStore) AddEvents(task string, evs []StoredEvent) error {
	if d.dead.Load() {
		return errDead
	}
	return d.Store.AddEvents(task, evs)
}

// process is one runtime process on the shared store.
type process struct {
	f     *Fake
	store *deadStore
	ctx   context.Context
	stop  context.CancelFunc
	c     *Client
	task  *Task
}

// boot starts a runtime process on mem (restoring what an earlier one left) with mail.send held for approval.
func boot(t *testing.T, mem *MemStore) *process { return bootWith(t, mem, 0) }

// bootWith is boot with the runtime's ParkAfter (0: the default, longer than any of these tests).
func bootWith(t *testing.T, mem *MemStore, parkAfter time.Duration) *process {
	t.Helper()
	ds := &deadStore{Store: mem}
	f := NewFakeOn(ds)
	f.ParkAfter = parkAfter
	f.Holds = map[string]string{"mail.send": WaitApproval}
	f.Model = Script(Calls(ToolCall{ID: "c1", Name: "mail.send", Args: jsontext.Value(`{"to":"client"}`)}), Text("sent"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	if _, err := f.Restore(); err != nil {
		t.Fatal(err)
	}
	return &process{f: f, store: ds, ctx: ctx, stop: cancel}
}

// connect gives the process a brain and accepts the task.
func (p *process) connect(t *testing.T) {
	t.Helper()
	p.c, p.task = brainOn(t, p.ctx, p.f)
}

// kill ends the process: its store writes stop, its brain's connection closes.
func (p *process) kill() {
	p.store.dead.Store(true)
	if p.c != nil {
		p.c.Close()
	}
	p.stop()
}

var (
	heldCall = ModelCall{Model: "m", Messages: []Message{{Role: "user", Content: "send it"}}}
	heldMail = Action{Name: "mail.send", Args: jsontext.Value(`{"to":"client"}`), Call: "c1"}
)

// sendHeld replays the brain's steps up to the held action (ids from its own progress, as a brain must), and
// returns the action's result when it comes.
func (p *process) sendHeld(t *testing.T) <-chan error {
	t.Helper()
	if _, err := p.task.ModelCall(p.ctx, "s1.m", heldCall); err != nil {
		t.Fatal(err)
	}
	out := make(chan error, 1)
	go func() {
		r, err := p.task.Action(p.ctx, "s1.a0", heldMail)
		if err == nil && r.Status != ActionDone {
			err = errors.New(r.Status + ": " + r.Error)
		}
		out <- err
	}()
	return out
}

func waitState(t *testing.T, rt *Runtime, id, state, sub string) TaskStatus {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		st, err := rt.Status(id)
		if err == nil && st.State == state && st.Sub == sub {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("task %s: %+v %v, want %s/%s", id, st, err, state, sub)
		}
	}
}

// A held request survives runtime restarts held, not interrupted, and three restarts while it waits don't fail
// the task (the attempts cap counts brain failures only). Approved after the last restart, the mail goes out once.
// Here each restart comes before the task was parked (it has waited less than ParkAfter), so each new process hands
// it a brain, which re-sends the held request; a parked task takes none (TestParkedSurvivesRestart).
func TestHeldSurvivesRestarts(t *testing.T) {
	mem := NewMemStore()
	p := boot(t, mem)
	if err := p.f.Start("t1", restartTask()); err != nil {
		t.Fatal(err)
	}
	if st, _ := p.f.Status("t1"); st.State != StateQueued {
		t.Fatalf("before a brain: %+v", st)
	}
	p.connect(t)
	waitState(t, p.f.Runtime, "t1", StateRunning, "")
	p.sendHeld(t)
	st := waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
	if len(st.Held) != 1 || st.Held[0].ID != "s1.a0" || st.Held[0].Kind != TypeAction {
		t.Fatalf("held: %+v", st.Held)
	}
	if s, _ := mem.Task("t1"); s.State != StateWaiting || s.Sub != WaitApproval {
		t.Fatalf("stored state %+v", s)
	}
	for restart := 1; restart <= 4; restart++ {
		p.kill()
		p = boot(t, mem)
		// Waiting again at once, before any brain: the queue says why.
		st := waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
		if len(st.Held) != 1 || st.Failures != 0 {
			t.Fatalf("restart %d: %+v", restart, st)
		}
		p.connect(t)
		if p.task.Start.Attempt != restart+1 {
			t.Fatalf("restart %d: attempt %d", restart, p.task.Start.Attempt)
		}
		res := p.sendHeld(t)
		select {
		case err := <-res:
			t.Fatalf("restart %d: the held mail answered %v", restart, err)
		case <-time.After(50 * time.Millisecond):
		}
		waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
		if restart == 4 {
			if err := p.f.Release("t1", "s1.a0", true, ""); err != nil {
				t.Fatal(err)
			}
			if err := <-res; err != nil {
				t.Fatalf("approved mail: %v", err)
			}
		}
	}
	waitState(t, p.f.Runtime, "t1", StateRunning, "")
	if n := p.f.ActionRuns("t1", "mail.send"); n != 1 {
		t.Fatalf("mail.send ran %d times", n)
	}
	if err := p.task.Done(p.ctx, "d", Done{Outcome: OutcomeSucceeded, Text: "sent"}); err != nil {
		t.Fatal(err)
	}
	if o, err := p.f.Wait(p.ctx, "t1"); err != nil || o.State != OutcomeSucceeded {
		t.Fatalf("outcome %+v %v", o, err)
	}
	if st, _ := p.f.Status("t1"); st.State != StateDone || st.Outcome == nil {
		t.Fatalf("status %+v", st)
	}
	recs, _ := mem.Journal("t1")
	for _, r := range recs {
		if r.Err != nil && r.Err.Code == CodeInterrupted {
			t.Fatalf("%s came back interrupted", r.ID)
		}
	}
	p.kill()
	if st, _ := boot(t, mem).f.Status("t1"); st.State != StateDone { // from the store, no process holds it
		t.Fatalf("status after the end, from the store: %+v", st)
	}
}

// A decision made after a restart, before the brain re-sent the held request, applies when it does.
func TestReleaseBeforeResend(t *testing.T) {
	mem := NewMemStore()
	p := boot(t, mem)
	p.f.Start("t1", restartTask())
	p.connect(t)
	p.sendHeld(t)
	waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
	p.kill()
	p = boot(t, mem)
	if err := p.f.Release("t1", "s1.a0", false, "not this one"); err != nil {
		t.Fatal(err)
	}
	if err := p.f.Release("t1", "nope", true, ""); err == nil {
		t.Fatal("a request that isn't held was released")
	}
	p.connect(t)
	if err := <-p.sendHeld(t); err == nil || err.Error() != "denied: not this one" {
		t.Fatalf("denied mail: %v", err)
	}
	if p.f.ActionRuns("t1", "mail.send") != 0 {
		t.Fatal("a denied mail ran")
	}
	waitState(t, p.f.Runtime, "t1", StateRunning, "")
}

// A cancel during the brain's grace survives a restart (the per-task sandbox design slice 7; slice 2's property test found it held in
// memory only): the mark is in the store before the brain hears the cancel, and a runtime restarted within the grace
// ends the task as cancelled at restore, with no brain, instead of resuming it. A brain that sends done within the
// grace ends it as before, and the mark goes with the end.
func TestCancelSurvivesRestart(t *testing.T) {
	t.Run("restart within the grace", func(t *testing.T) {
		mem := NewMemStore()
		p := boot(t, mem)
		p.f.Limits.CancelGraceMs = 30_000 // the grace outlasts the test: only the restart can end the task
		if err := p.f.Start("t1", restartTask()); err != nil {
			t.Fatal(err)
		}
		p.connect(t)
		if _, err := p.task.ModelCall(p.ctx, "s1.m", heldCall); err != nil {
			t.Fatal(err)
		}
		if err := p.f.Cancel("t1", "person"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-p.task.Cancelled():
		case <-time.After(2 * time.Second):
			t.Fatal("the brain wasn't told")
		}
		if s, _ := mem.Task("t1"); s == nil || !s.Cancelled || !s.Ended.IsZero() {
			t.Fatalf("stored when the brain heard the cancel: %+v, want open with the mark", s)
		}
		p.kill() // within the grace: the brain never sends done
		for restart := 1; restart <= 2; restart++ {
			p = boot(t, mem)
			if st, err := p.f.Status("t1"); err != nil || st.State != StateCancelled {
				t.Fatalf("restart %d: %+v %v, want cancelled", restart, st, err)
			}
			p.connect2(t) // no brain is given the task
			if _, err := p.f.Wait(p.ctx, "t1"); err == nil {
				t.Fatal("the ended task is in the new process")
			}
			p.kill()
		}
		s, _ := mem.Task("t1")
		if s == nil || s.Outcome != OutcomeCancelled || s.Cancelled || s.Attempt != 1 || string(s.Start) != "{}" {
			t.Fatalf("stored after the restarts %+v, want ended cancelled at attempt 1, scrubbed, no mark", s)
		}
		if open, _ := mem.OpenTasks(); len(open) != 0 {
			t.Fatalf("still open: %+v", open)
		}
	})
	t.Run("done within the grace", func(t *testing.T) {
		mem := NewMemStore()
		p := boot(t, mem)
		p.f.Limits.CancelGraceMs = 30_000
		p.f.Start("t1", restartTask())
		p.connect(t)
		if err := p.f.Cancel("t1", "person"); err != nil {
			t.Fatal(err)
		}
		<-p.task.Cancelled()
		p.task.Done(p.ctx, "d", Done{Outcome: OutcomeCancelled})
		if o, _ := p.f.Wait(p.ctx, "t1"); o.State != OutcomeCancelled {
			t.Fatalf("outcome %+v", o)
		}
		if s, _ := mem.Task("t1"); s == nil || s.Cancelled || s.Outcome != OutcomeCancelled {
			t.Fatalf("stored %+v", s)
		}
	})
	// No brain holds the task (queued, or parked): it ends at once, as before, with no mark to keep.
	t.Run("no brain", func(t *testing.T) {
		mem := NewMemStore()
		p := boot(t, mem)
		p.f.Start("t1", restartTask())
		if err := p.f.Cancel("t1", "person"); err != nil {
			t.Fatal(err)
		}
		if s, _ := mem.Task("t1"); s == nil || s.Cancelled || s.Outcome != OutcomeCancelled {
			t.Fatalf("stored %+v", s)
		}
	})
	// A mark that can't be stored: the cancel still holds in this process (the brain is told, the task ends cancelled
	// after the grace); only a restart within the grace would resume it.
	t.Run("mark not stored", func(t *testing.T) {
		f := NewFakeOn(noCancelStore{NewMemStore()})
		f.Limits.CancelGraceMs = 100
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		f.Start("t1", restartTask())
		c, tk := brainOn(t, ctx, f)
		defer c.Close()
		if err := f.Cancel("t1", "person"); err != nil {
			t.Fatal(err)
		}
		<-tk.Cancelled()
		if o, err := f.Wait(ctx, "t1"); err != nil || o.State != OutcomeCancelled {
			t.Fatalf("outcome %+v %v", o, err)
		}
		if n := f.Load(time.Minute).StoreErrors; n != 1 { // GET /load's store_errors (code review L6)
			t.Fatalf("store errors %d, want the cancel's 1", n)
		}
	})
}

type noCancelStore struct{ Store }

func (noCancelStore) SetCancelled(string) error { return errors.New("store unavailable") }

// Cancelling a task while a request is held: the request ends cancelled and never runs, the task ends cancelled,
// and a late decision is refused.
func TestCancelWhileHeld(t *testing.T) {
	mem := NewMemStore()
	p := boot(t, mem)
	p.f.Limits.CancelGraceMs = 200
	p.f.Start("t1", restartTask())
	p.connect(t)
	res := p.sendHeld(t)
	waitState(t, p.f.Runtime, "t1", StateWaiting, WaitApproval)
	if err := p.f.Cancel("t1", "person"); err != nil {
		t.Fatal(err)
	}
	var pe *Error
	if err := <-res; !errors.As(err, &pe) || pe.Code != CodeCancelled {
		t.Fatalf("held request after the cancel: %v", err)
	}
	select {
	case <-p.task.Cancelled():
	case <-time.After(2 * time.Second):
		t.Fatal("the brain wasn't told")
	}
	p.task.Done(p.ctx, "d", Done{Outcome: OutcomeCancelled})
	if o, _ := p.f.Wait(p.ctx, "t1"); o.State != OutcomeCancelled {
		t.Fatalf("outcome %+v", o)
	}
	if err := p.f.Release("t1", "s1.a0", true, ""); err == nil {
		t.Fatal("a cancelled task's request was approved")
	}
	if p.f.ActionRuns("t1", "mail.send") != 0 {
		t.Fatal("the held mail ran")
	}
	// The task ended, so its journal keeps only each request's id, hash and done mark (Store.Scrub): the held one is
	// done (it can't run any more), its body and error gone with the rest of the run's content.
	recs, _ := mem.Journal("t1")
	if len(recs) != 2 || !recs[1].Done || recs[1].Held != WaitApproval || recs[1].Err != nil || recs[0].Req != nil || recs[0].Body != nil {
		t.Fatalf("journal %+v", recs)
	}
	if st, _ := p.f.Status("t1"); st.State != StateCancelled || len(st.Held) != 0 {
		t.Fatalf("status %+v", st)
	}
}

// The attempts cap: the brain failing three times fails the task (a crash each time, after the task went on in it:
// a checkpoint stored), while restarts don't count.
func TestBrainFailuresCap(t *testing.T) {
	mem := NewMemStore()
	p := boot(t, mem)
	p.f.Start("t1", restartTask())
	for i := 1; i <= 3; i++ {
		p.connect(t)
		if p.task.Start.Attempt != i {
			t.Fatalf("attempt %d, want %d", p.task.Start.Attempt, i)
		}
		if err := p.task.Checkpoint(p.ctx, fmt.Sprintf("cp%d", i), Checkpoint{Seq: i, State: []byte("{}")}); err != nil {
			t.Fatal(err) // the task went on in this brain
		}
		p.c.Close() // the brain crashes
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if st, _ := p.f.Status("t1"); st.Failures == i || time.Now().After(deadline) {
				break
			}
		}
	}
	// A runtime restart here doesn't reset the count (it's in the store) and doesn't add to it.
	p.kill()
	p = boot(t, mem)
	if st, _ := p.f.Status("t1"); st.Failures != 3 || st.State != StateRunning {
		t.Fatalf("after the restart: %+v", st)
	}
	rc, bc := net.Pipe()
	go p.f.Serve(p.ctx, rc)
	Connect(bc, Hello{Brain: Info{Name: "test", Version: "1"}})
	o, err := p.f.Wait(p.ctx, "t1")
	if err != nil || o.State != OutcomeFailed || o.Done == nil || o.Done.Error != "the brain stopped too often" {
		t.Fatalf("outcome %+v %v", o, err)
	}
}

// Once-only ids: a task id can't be started twice, ended or not, until it's forgotten.
func TestTaskExists(t *testing.T) {
	mem := NewMemStore()
	p := boot(t, mem)
	id := DeriveTaskID([]byte("k"), "start", "u", "same key")
	if err := p.f.Start(id, restartTask()); err != nil {
		t.Fatal(err)
	}
	if err := p.f.Start(id, restartTask()); !errors.Is(err, ErrTaskExists) {
		t.Fatalf("second start: %v", err)
	}
	p.f.Cancel(id, "person")
	p.f.Wait(p.ctx, id)
	p.kill()
	p = boot(t, mem) // a new process: the task isn't in its memory, only in the queue
	if err := p.f.Start(id, restartTask()); !errors.Is(err, ErrTaskExists) {
		t.Fatalf("start after it ended: %v", err)
	}
	if err := p.f.Forget(id); err != nil {
		t.Fatal(err)
	}
	if err := p.f.Start(id, restartTask()); err != nil {
		t.Fatalf("start after forget: %v", err)
	}
}
