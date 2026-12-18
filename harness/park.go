package harness

import "time"

// Parking (the per-task sandbox design §4, review 2 M2): a task waiting on a person gives its brain back. Once its brain has had nothing
// in flight for ParkAfter but requests held for a person (an approval, a permission or an answer; never a parent
// waiting on its children), the runtime records the task as parked (Store.SetParked) and closes the brain's
// connection without counting a failure: its sandbox ends and its slot frees, under MaxStarted and its Caps. Its
// lifecycle stays waiting with its sub-state, so what people and /load see doesn't change.
//
// A parked task takes no brain, in this process and after a restart (Restore keeps the mark), until one of:
//   - a decision (Release): the mark goes first. A request held in this process keeps its live hold through the
//     park, so it runs (or is denied) at once with no brain connected and its outcome is journaled; a request an
//     earlier process held is decided when the next brain re-sends it (r.decided), as after any restart. The task
//     then waits for a brain like any resumed task, and the new brain's re-send is answered from the journal, or
//     waits on the call still running;
//   - a steer: un-parked so a new brain gets the message; its held requests are re-sent and wait again, and the task
//     parks again after ParkAfter;
//   - a cancel (a deadline is one): it ends at once, as any task without a brain.

// DefaultParkAfter is how long a task waits on a person with its brain before it's parked.
const DefaultParkAfter = 30 * time.Second

func (r *Runtime) parkAfter() time.Duration {
	if r.ParkAfter == 0 {
		return DefaultParkAfter
	}
	return r.ParkAfter
}

// personWait: a wait sub-state for a person (a parked task waits only on those).
func personWait(sub string) bool {
	return sub == WaitApproval || sub == WaitPermission || sub == WaitAnswer
}

// parkableLocked: t's brain has requests in flight and every one of them is held, undecided, for a person.
func (r *Runtime) parkableLocked(t *task) bool {
	s := t.sess
	if s == nil || t.parked || t.cancelled != "" || t.lc.State != StateWaiting || len(s.inflight) == 0 {
		return false
	}
	for key := range s.inflight {
		h := r.holds[key]
		if h == nil || !personWait(h.sub) {
			return false
		}
		select {
		case <-h.decided: // decided: it runs now
			return false
		default:
		}
	}
	return true
}

// notePark starts t's park timer when its brain has just come to wait only on a person, and stops it when it no
// longer does. Called at every change in what t's brain has in flight.
func (r *Runtime) notePark(t *task) {
	if !r.parkableLocked(t) {
		r.stopParkLocked(t)
		return
	}
	if t.parkTimer != nil || r.parkAfter() < 0 {
		return // counting already, or parking is off
	}
	gen := t.parkGen
	t.parkTimer = time.AfterFunc(r.parkAfter(), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if t.parkGen != gen {
			return // stopped meanwhile
		}
		t.parkTimer = nil
		if r.parkableLocked(t) {
			r.parkLocked(t)
		}
	})
}

// stopParkLocked stops t's park timer (a timer already firing sees the new generation and does nothing).
func (r *Runtime) stopParkLocked(t *task) {
	t.parkGen++
	if t.parkTimer != nil {
		t.parkTimer.Stop()
		t.parkTimer = nil
	}
}

// parkLocked parks t: the mark is stored first, then its brain's connection closes. A mark that can't be stored
// leaves t with its brain (a restart would hand it one anyway), and parking is tried again after ParkAfter.
func (r *Runtime) parkLocked(t *task) {
	if err := r.Store.SetParked(t.id, true); err != nil {
		r.storeErrLocked(err)
		r.notePark(t)
		return
	}
	s := t.sess
	t.parked, t.sess = true, nil // its brain lets go before its connection closes: detach counts no failure
	r.stopParkLocked(t)
	s.close()
	r.noteLocked()
	r.dispatchLocked() // its slot is free
}

// unparkLocked ends t's park (a decision, a steer): the mark goes first, then t waits for a brain like any task that
// lost its brain. A no-op when t isn't parked.
func (r *Runtime) unparkLocked(t *task) {
	if !t.parked {
		return
	}
	r.storeErrLocked(r.Store.SetParked(t.id, false)) // best effort, counted: a stale mark is dropped at the next restore unless a request is still held
	t.parked = false
	r.dispatchLocked()
}
