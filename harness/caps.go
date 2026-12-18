package harness

import "time"

// Caps (the per-task sandbox design §4): under MaxStarted, the count across every brain, the tasks that hold a brain at once are bounded
// by whom they're for. A task over a cap isn't refused: it stays in the queue (queued, or started without a brain)
// and dispatch starts the oldest task under every cap, so one account's waiting tasks never hold back another's. What
// may be open at all is bounded at the doors (guard.Host.MaxOpen for POST /tasks, the /run scheduler,
// guard.MaxTriggeredOpen per schedule). A parked task (park.go) holds no brain and counts against nothing.

// Owner is whom a task is for, as the caps count it. Account is the relay's per-account tag (an HMAC of the account
// per UTC day; "" when the request carried none, a bucket shared by all such tasks). Unattended is a run nobody
// started through the relay (a scheduled run): it carries only its sponsor's self-certified identity, so no
// per-account cap can hold for it, and it is counted across the VM and per space instead.
type Owner struct {
	Account    string
	Unattended bool
}

// Caps bound the tasks holding a brain at once by Owner. A zero field is no cap.
type Caps struct {
	// Account is how many of one account's tasks (POST /tasks and /run together) may hold a brain at once.
	Account int
	// AccountStarts is how many brains one account's tasks may be given within StartWindow: a new task, a resumed
	// one and an un-parked one each cost a sandbox start, while a cancel before any model call costs the account
	// little (the per-task sandbox design review 2 L9).
	AccountStarts int
	// StartWindow is AccountStarts' window; 0: a minute.
	StartWindow time.Duration
	// Unattended is how many unattended tasks may hold a brain at once across the VM: the rest of MaxStarted stays
	// for people, however many spaces and schedules made the runs (the per-task sandbox design review 2 M3).
	Unattended int
	// UnattendedSpace is how many of one space's unattended tasks may hold a brain at once.
	UnattendedSpace int
	// ResumeEvery spaces the tasks Restore put back to run (the open tasks an earlier process left, as after the
	// hourly restart of every container): each gets its first brain in this process at least this long after the one
	// before, so they don't all resume, and lease the VM's shared keys, in the same second (go-live review M2). Tasks
	// started in this process and parked tasks resuming on their decision aren't spaced. 0: no spacing.
	ResumeEvery time.Duration
}

func (c Caps) window() time.Duration {
	if c.StartWindow > 0 {
		return c.StartWindow
	}
	return time.Minute
}

// holding counts the tasks that hold a brain, by what the caps count.
type holding struct {
	total      int
	account    map[string]int
	unattended int
	space      map[string]int // unattended tasks, by space
}

// holdingLocked counts the tasks holding a brain now, and charges each task's owner for the brains it let go of (it
// ended, parked or lost them) that aren't over yet: a runner container's teardown and its minimum life (MinLife, up to
// 10 s after a quick cancel) count against the account that used it until the runner is free again (go-live review
// M3), so a few accounts starting and cancelling can't hold every runner. Those aren't counted in total (MaxStarted is
// tasks holding a brain; the Pool's Max bounds brains, stopping ones included).
func (r *Runtime) holdingLocked() *holding {
	h := &holding{account: map[string]int{}, space: map[string]int{}}
	for _, t := range r.order {
		if t.lc.Started() && t.sess != nil {
			h.add(t)
		}
	}
	for s := range r.charged {
		if t := s.task; t != nil && t.sess != s {
			h.charge(t)
		}
	}
	return h
}

func (h *holding) add(t *task) {
	h.total++
	h.charge(t)
}

// charge counts t against its owner's caps (not total).
func (h *holding) charge(t *task) {
	if t.owner.Unattended {
		h.unattended++
		h.space[t.start.Space]++
	} else {
		h.account[t.owner.Account]++
	}
}

// underCapsLocked reports whether t may take a brain now, with h holding and pending more starts per account than
// recorded (dispatch's count of the tasks it would start with more brains; nil: none). When only its account's start
// rate holds it back, at is when the rate lets it start.
func (r *Runtime) underCapsLocked(t *task, h *holding, now time.Time, pending map[string]int) (ok bool, at time.Time) {
	c := r.Caps
	if t.owner.Unattended {
		return (c.Unattended <= 0 || h.unattended < c.Unattended) &&
			(c.UnattendedSpace <= 0 || h.space[t.start.Space] < c.UnattendedSpace), time.Time{}
	}
	a := t.owner.Account
	if c.Account > 0 && h.account[a] >= c.Account {
		return false, time.Time{}
	}
	if c.AccountStarts > 0 {
		if ss := r.recentStartsLocked(a, now); len(ss)+pending[a] >= c.AccountStarts {
			if len(ss) < c.AccountStarts { // held back only by starts not made yet: dispatch runs again when they are
				return false, time.Time{}
			}
			return false, ss[len(ss)-c.AccountStarts].Add(c.window())
		}
	}
	return true, time.Time{}
}

// recentStartsLocked is account's brain starts within the window before now, oldest first (older ones are dropped).
func (r *Runtime) recentStartsLocked(account string, now time.Time) []time.Time {
	ss := r.starts[account]
	i := 0
	for i < len(ss) && !ss[i].After(now.Add(-r.Caps.window())) {
		i++
	}
	if i == len(ss) {
		delete(r.starts, account)
		return nil
	}
	ss = ss[i:]
	r.starts[account] = ss
	return ss
}

// noteStartLocked counts a brain given to t, for its account's start rate.
func (r *Runtime) noteStartLocked(t *task, now time.Time) {
	if t.owner.Unattended || r.Caps.AccountStarts <= 0 {
		return
	}
	if r.starts == nil {
		r.starts = map[string][]time.Time{}
	}
	for a := range r.starts { // accounts gone quiet go (a tag changes every day)
		r.recentStartsLocked(a, now)
	}
	r.starts[t.owner.Account] = append(r.starts[t.owner.Account], now)
}

// reopenLocked dispatches again at at, when a start rate lets a waiting task start (nothing else would wake the
// queue then), unless an earlier wake-up is set.
func (r *Runtime) reopenLocked(at time.Time) {
	if !r.reopenAt.IsZero() && !at.Before(r.reopenAt) {
		return
	}
	if r.reopen != nil {
		r.reopen.Stop()
	}
	r.reopenAt = at
	r.reopen = time.AfterFunc(time.Until(at)+time.Millisecond, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.reopenAt = time.Time{}
		r.dispatchLocked()
	})
}
