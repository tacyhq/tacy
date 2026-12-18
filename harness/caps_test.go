package harness

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// The caps per account and for unattended runs (the per-task sandbox design §4), the release gate's tests on the runtime: a task over a
// cap waits in the queue, the oldest task under every cap starts first, and other accounts' tasks never wait behind it.

// capOwner is the tests' OwnerOf: the options name the account, or say the run is unattended.
func capOwner(_ *Start, opts jsontext.Value) Owner {
	var o struct {
		User       string `json:"user"`
		Unattended bool   `json:"unattended"`
	}
	json.Unmarshal(opts, &o)
	return Owner{Account: o.User, Unattended: o.Unattended}
}

// startFor queues task id for account (or, with account "", an unattended run) in space.
func startFor(t *testing.T, f *Fake, id, account, space string) {
	t.Helper()
	opts := fmt.Sprintf(`{"user":%q}`, account)
	if account == "" {
		opts = `{"unattended":true}`
	}
	if err := f.StartWith(id, isoStart(space, "x"), jsontext.Value(opts)); err != nil {
		t.Fatal(err)
	}
}

// started collects which task each brain got, by task.
func started(t *testing.T, got <-chan accepted, n int) map[string]int {
	t.Helper()
	out := map[string]int{}
	for range n {
		select {
		case a := <-got:
			out[a.id] = a.n
		case <-time.After(3 * time.Second):
			t.Fatalf("started %v, want %d", out, n)
		}
	}
	return out
}

func nothingMore(t *testing.T, got <-chan accepted, what string) {
	t.Helper()
	select {
	case a := <-got:
		t.Fatalf("%s: %s started", what, a.id)
	case <-time.After(150 * time.Millisecond):
	}
}

// One account's tasks hold at most Caps.Account brains: its next one waits (queued), while another account's later
// task starts at once; when one of the first account's tasks ends, its waiting one starts.
func TestCapPerAccount(t *testing.T) {
	f := NewFake()
	f.MaxStarted, f.Caps, f.OwnerOf = 10, Caps{Account: 2}, capOwner
	f.Limits.CancelGraceMs = 100
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	startFor(t, f, "a1", "A", "s_a")
	startFor(t, f, "a2", "A", "s_a")
	startFor(t, f, "a3", "A", "s_a2") // another space of the same account: the same cap
	startFor(t, f, "b1", "B", "s_b")
	var cs []*Client
	for range 5 {
		cs = append(cs, brainConn(t, ctx, f.Runtime, 1))
	}
	got := acceptAll(ctx, cs)
	s := started(t, got, 3)
	if _, ok := s["a3"]; ok || len(s) != 3 {
		t.Fatalf("started %v, want a1, a2 and b1", s)
	}
	nothingMore(t, got, "A at its cap")
	if st, _ := f.Status("a3"); st.State != StateQueued {
		t.Fatalf("a3 %+v, want queued", st)
	}
	if l := f.Load(time.Minute); l.Running != 3 || l.Queued != 1 {
		t.Fatalf("load %+v", l)
	}
	if err := f.Cancel("a1", "person"); err != nil {
		t.Fatal(err)
	}
	if a := <-got; a.id != "a3" {
		t.Fatalf("%s started, want a3", a.id)
	}
}

// One account's brain starts are at most Caps.AccountStarts within the window, whether or not its tasks end: the
// next waits until the window lets it (nothing else wakes the queue), while other accounts start at once.
func TestCapStartsPerWindow(t *testing.T) {
	const window = 300 * time.Millisecond
	f := NewFake()
	f.MaxStarted, f.Caps, f.OwnerOf = 10, Caps{AccountStarts: 2, StartWindow: window}, capOwner
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t0 := time.Now()
	for _, id := range []string{"a1", "a2", "a3"} {
		startFor(t, f, id, "A", "s_a")
	}
	startFor(t, f, "b1", "B", "s_b")
	var cs []*Client
	for range 5 {
		cs = append(cs, brainConn(t, ctx, f.Runtime, 1))
	}
	got := acceptAll(ctx, cs)
	s := started(t, got, 3)
	if _, ok := s["a3"]; ok {
		t.Fatalf("started %v: A's third start within the window", s)
	}
	select {
	case a := <-got:
		if a.id != "a3" || time.Since(t0) < window-50*time.Millisecond {
			t.Fatalf("%s started after %v", a.id, time.Since(t0))
		}
	case <-time.After(3 * window):
		t.Fatal("a3 never started once the window passed")
	}
}

// A cancelled task's brain counts against its account until the brain is over and its runner free again (go-live
// review M3): while the Pool's stop for it hasn't returned (a runner container still in its minimum life after a quick
// cancel), the account's next task waits queued, though its cancelled one has ended, and another account's task
// starts at once; when the stop returns, the waiting task starts.
func TestCapChargesTeardown(t *testing.T) {
	f := NewFake()
	f.MaxStarted, f.Caps, f.OwnerOf = 10, Caps{Account: 1}, capOwner
	f.Limits.CancelGraceMs = 100
	b := newTestBrains()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	teardown := make(chan struct{}) // closed: the cancelled task's runner is free again
	var freeOnce sync.Once
	free := func() { freeOnce.Do(func() { close(teardown) }) }
	defer free()
	stopping := make(chan struct{}, 8)
	local := LocalLaunch(b.run)
	launch := func(ctx context.Context) (net.Conn, func(), error) {
		conn, stop, err := local(ctx)
		if err != nil {
			return nil, nil, err
		}
		return conn, func() { stop(); stopping <- struct{}{}; <-teardown }, nil
	}
	starts := make(chan string, 16)
	f.Observe = func(in bool, e *Envelope) {
		if !in && e.Type == TypeStart {
			starts <- e.Task
		}
	}
	next := func(what string) string {
		t.Helper()
		select {
		case id := <-starts:
			return id
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: nothing started", what)
			return ""
		}
	}
	go (&Pool{Runtime: f.Runtime, Launch: launch, Ready: 2, Max: 8}).Run(ctx)
	startFor(t, f, "a1", "A", "s_a")
	if id := next("a1"); id != "a1" {
		t.Fatalf("%s started, want a1", id)
	}
	startFor(t, f, "a2", "A", "s_a") // A at its cap: waits
	if err := f.Cancel("a1", "person"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Wait(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopping: // a1's brain is gone; its runner isn't free yet
	case <-time.After(3 * time.Second):
		t.Fatal("a1's brain was never stopped")
	}
	select {
	case id := <-starts:
		t.Fatalf("%s started while A's cancelled task's runner was still tearing down", id)
	case <-time.After(200 * time.Millisecond):
	}
	if st, _ := f.Status("a2"); st.State != StateQueued {
		t.Fatalf("a2 %+v, want queued", st)
	}
	startFor(t, f, "b1", "B", "s_b")
	if id := next("b1"); id != "b1" {
		t.Fatalf("%s started, want b1 (another account, not held by A's teardown)", id)
	}
	free()
	if id := next("a2 after the teardown"); id != "a2" {
		t.Fatalf("%s started, want a2", id)
	}
}

// The tasks Restore put back (the open tasks of the hourly restart) get their first brain Caps.ResumeEvery apart,
// oldest first, however many brains are ready; only the one whose turn it is counts as wanting a brain (a Pool
// launches no more for the rest); a task started in the new process isn't held behind them (go-live review M2).
func TestResumeSpaced(t *testing.T) {
	const every = 200 * time.Millisecond
	mem := NewMemStore()
	f1 := NewFakeWith(mem)
	f1.OwnerOf = capOwner
	for _, a := range []string{"A", "B", "C", "D"} {
		startFor(t, f1, "r"+a, a, "s_"+a) // queued when the process goes; the store has them open
	}
	f2 := NewFakeWith(mem)
	f2.MaxStarted, f2.Caps, f2.OwnerOf = 10, Caps{Account: 4, ResumeEvery: every}, capOwner
	if ids, err := f2.Restore(); err != nil || len(ids) != 4 {
		t.Fatalf("restored %v, %v", ids, err)
	}
	if _, wanting := f2.Demand(); wanting != 1 {
		t.Fatalf("%d restored tasks want a brain at once, want 1 (the one whose turn it is)", wanting)
	}
	startFor(t, f2, "n1", "E", "s_E")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var cs []*Client
	for range 6 {
		cs = append(cs, brainConn(t, ctx, f2.Runtime, 1))
	}
	got := acceptAll(ctx, cs)
	t0 := time.Now()
	at := map[string]time.Duration{}
	var order []string
	for range 5 {
		select {
		case a := <-got:
			at[a.id] = time.Since(t0)
			if a.id != "n1" {
				order = append(order, a.id)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("started %v", at)
		}
	}
	nothingMore(t, got, "every task has a brain")
	if !slices.Equal(order, []string{"rA", "rB", "rC", "rD"}) {
		t.Fatalf("restored tasks started in the order %v, want oldest first", order)
	}
	if at["n1"] > every/2 {
		t.Errorf("the new task started %v in, behind the restored ones", at["n1"])
	}
	for i := 1; i < len(order); i++ {
		if gap := at[order[i]] - at[order[i-1]]; gap < every-30*time.Millisecond || gap > every+300*time.Millisecond {
			t.Errorf("%s started %v after %s, want about %v", order[i], gap, order[i-1], every)
		}
	}
}

// Unattended runs: at most Caps.Unattended across the VM and Caps.UnattendedSpace per space hold a brain, whatever
// their accounts; people's tasks aren't counted with them. A run over a cap waits; the oldest one under the caps
// starts when a slot frees.
func TestCapUnattended(t *testing.T) {
	f := NewFake()
	f.MaxStarted, f.Caps, f.OwnerOf = 10, Caps{Account: 4, Unattended: 2, UnattendedSpace: 1}, capOwner
	f.Limits.CancelGraceMs = 100
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	startFor(t, f, "u1", "", "s1")
	startFor(t, f, "u2", "", "s1") // the space's second: waits for u1
	startFor(t, f, "u3", "", "s2")
	startFor(t, f, "u4", "", "s3") // the VM's third: waits
	startFor(t, f, "a1", "A", "s1")
	var cs []*Client
	for range 6 {
		cs = append(cs, brainConn(t, ctx, f.Runtime, 1))
	}
	got := acceptAll(ctx, cs)
	s := started(t, got, 3)
	for _, id := range []string{"u1", "u3", "a1"} {
		if _, ok := s[id]; !ok {
			t.Fatalf("started %v, want u1, u3 and a1", s)
		}
	}
	nothingMore(t, got, "unattended runs at their caps")
	f.Cancel("u1", "person")
	if a := <-got; a.id != "u2" {
		t.Fatalf("%s started after u1 ended, want u2 (the oldest under the caps)", a.id)
	}
	nothingMore(t, got, "u4 behind the VM's cap")
	f.Cancel("u3", "person")
	if a := <-got; a.id != "u4" {
		t.Fatalf("%s started after u3 ended, want u4", a.id)
	}
}

// A burst by a few accounts against the caps (the per-task sandbox design §7's scheduled-burst and churn cases in small): 3 accounts start
// 8 tasks each and 3 spaces 4 unattended runs each, all at once, on a pool of brains; tasks end in a random order,
// some by cancel. Throughout, sampled under the runtime's lock, no account holds more than its cap, unattended runs
// stay within theirs, every account's brain starts stay within the rate, and at the busiest moment every account and
// the unattended runs sit exactly at their caps (so the caps, not the brains, held them). Every task ends.
func TestCapsBurst(t *testing.T) {
	const window = 250 * time.Millisecond
	caps := Caps{Account: 4, AccountStarts: 6, StartWindow: window, Unattended: 3, UnattendedSpace: 2}
	f := NewFake()
	f.MaxStarted, f.Caps, f.OwnerOf = 20, caps, capOwner
	f.Limits.CancelGraceMs = 200
	b := newTestBrains()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var mu sync.Mutex
	starts := map[string][]time.Time{} // account -> when its tasks' starts were written to a brain
	owner := map[string]string{}       // task -> account ("" unattended)
	f.Observe = func(in bool, e *Envelope) {
		if !in && e.Type == TypeStart {
			mu.Lock()
			if a := owner[e.Task]; a != "" {
				starts[a] = append(starts[a], time.Now())
			}
			mu.Unlock()
		}
	}
	var ids []string
	for i := range 8 {
		for _, a := range []string{"A", "B", "C"} {
			id := fmt.Sprintf("%s%d", a, i)
			mu.Lock()
			owner[id] = a
			mu.Unlock()
			startFor(t, f, id, a, "s_"+a)
			ids = append(ids, id)
		}
	}
	for i := range 4 {
		for _, sp := range []string{"s1", "s2", "s3"} {
			id := fmt.Sprintf("u%s.%d", sp, i)
			startFor(t, f, id, "", sp)
			ids = append(ids, id)
		}
	}
	// Sample the caps while the pool runs.
	var peak struct {
		account    map[string]int
		unattended int
	}
	peak.account = map[string]int{}
	sampled := make(chan struct{})
	stopSampling := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			f.Runtime.mu.Lock()
			h := f.holdingLocked()
			for a, n := range h.account {
				if n > caps.Account {
					t.Errorf("account %s holds %d brains, cap %d", a, n, caps.Account)
				}
				peak.account[a] = max(peak.account[a], n)
			}
			if h.unattended > caps.Unattended {
				t.Errorf("%d unattended runs hold a brain, cap %d", h.unattended, caps.Unattended)
			}
			for sp, n := range h.space {
				if n > caps.UnattendedSpace {
					t.Errorf("space %s: %d unattended runs, cap %d", sp, n, caps.UnattendedSpace)
				}
			}
			peak.unattended = max(peak.unattended, h.unattended)
			f.Runtime.mu.Unlock()
			select {
			case <-stopSampling:
				return
			case <-time.After(200 * time.Microsecond):
			}
		}
	}()
	go (&Pool{Runtime: f.Runtime, Launch: LocalLaunch(b.run), Ready: 2, Max: 24}).Run(ctx)
	// The busiest moment: every account at its cap, the unattended runs at theirs.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		f.Runtime.mu.Lock()
		h := f.holdingLocked()
		full := h.unattended == caps.Unattended && h.account["A"] == caps.Account && h.account["B"] == caps.Account &&
			h.account["C"] == caps.Account
		f.Runtime.mu.Unlock()
		if full {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never at the caps: %+v", h)
		}
	}
	// End them in a random order, some by cancel.
	rng := rand.New(rand.NewPCG(7, 7))
	order := slices.Clone(ids)
	rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	for _, id := range order {
		if rng.IntN(4) == 0 {
			f.Cancel(id, "person")
		} else {
			b.finish(id)
		}
		time.Sleep(time.Duration(rng.IntN(3)) * time.Millisecond)
	}
	for _, id := range ids {
		if _, err := f.Wait(ctx, id); err != nil {
			t.Fatalf("%s never ended: %v", id, err)
		}
	}
	close(stopSampling)
	<-sampled
	for _, a := range []string{"A", "B", "C"} {
		if peak.account[a] != caps.Account {
			t.Errorf("account %s peaked at %d, want its cap %d", a, peak.account[a], caps.Account)
		}
	}
	if peak.unattended != caps.Unattended {
		t.Errorf("unattended runs peaked at %d, want %d", peak.unattended, caps.Unattended)
	}
	// The start rate: no half window held more than AccountStarts of one account's starts. (Times are when each start
	// frame was written, a little after the start on a busy machine, so a whole window can't be checked exactly; with
	// no rate, an account's tasks here start well within half a window.)
	mu.Lock()
	defer mu.Unlock()
	for a, ss := range starts {
		for i := range ss {
			n := 0
			for _, s := range ss[i:] {
				if s.Sub(ss[i]) < window/2 {
					n++
				}
			}
			if n > caps.AccountStarts {
				t.Errorf("account %s: %d starts within %v, cap %d", a, n, window/2, caps.AccountStarts)
			}
		}
		if len(ss) < caps.Account {
			t.Errorf("account %s: %d starts, want at least %d", a, len(ss), caps.Account)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for n, got := range b.got {
		if len(got) > 1 {
			t.Errorf("brain %d was given %v", n, got)
		}
	}
}
