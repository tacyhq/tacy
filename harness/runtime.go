package harness

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// Guard does what a brain asks for, after the runtime's own checks (task state, tool and model lists, limits).
// The real one is the model gateway, the connectors and the hands runner; Fake's is scripted.
// It runs with the task's context, which ends when the task is cancelled or done. An *Error goes to the brain as
// it is; any other error becomes "internal".
type Guard interface {
	ModelCall(ctx context.Context, t *TaskInfo, req *ModelCall) (*ModelResult, error)
	Action(ctx context.Context, t *TaskInfo, id string, req *Action) (*ActionResult, error)
	Exec(ctx context.Context, t *TaskInfo, id string, req *Exec) (*ExecResult, error)
}

type requestIDKey struct{}

// WithRequestID is ctx carrying the id of the request a Guard call serves (the runtime sets it; gatewayd sets it
// from gateway/v0).
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestID is the id of the request a Guard call serves (from the ctx the runtime passes it): the brain's id for
// the model call, action or exec, as journaled. A connector ties its records (a vault lease, an egress decision)
// to it. "" outside a runtime call.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// ReplayGuard is a Guard that says which requests are "replay: safe" (docs/20 "Replay and idempotency"):
// reads that send or change nothing (a model call, a web search). A safe request a previous runtime process
// recorded but never finished is run again after a restart instead of answered "interrupted". Anything else (a
// mail sent, an exec) is never repeated. A Guard that isn't a ReplayGuard has nothing safe.
type ReplayGuard interface {
	Guard
	// ReplaySafe reports whether req (*ModelCall, *Action or *Exec) may run again after an interruption.
	ReplaySafe(t *TaskInfo, req any) bool
}

// TaintGuard is a Guard that says which requests bring untrusted content into a task (docs/27 section 5): anything
// no person typed or signed (web pages, search results, mail, files, tool output). Once such a request's result
// reaches the brain the task is tainted, for good: the runtime records it (Store.SetTaint) before the brain sees
// the result, and every request proposed after that carries TaskInfo.Tainted. The guard can't follow data through
// the brain (untrusted code), so taint is per task, not per value.
type TaintGuard interface {
	Guard
	// Untrusted reports whether req's result, when it succeeded (an action done, an exec run), carries untrusted
	// content to the brain.
	Untrusted(t *TaskInfo, req any) bool
}

// StartTaintGuard is a TaintGuard that also says whether a task is untrusted from its start: its input already
// holds text no person typed (an earlier assistant turn of a chat may carry web-derived text; docs/27
// section 5). The runtime records that taint (Store.SetTaint, by the reason returned) before the brain gets the
// task, and again on Restore if a crash came between storing the task and its taint.
type StartTaintGuard interface {
	TaintGuard
	// TaintedAtStart returns why the task is tainted from its start ("history"), or "".
	TaintedAtStart(s *Start) string
}

// TaskInfo is what the guard gets to know about the task a request belongs to. Read-only.
type TaskInfo struct {
	ID    string
	Start *Start
	// Options is the runtime side's own data for the task, given to StartWith and stored with the task (the
	// person's choices for it: reasoning effort, prompt-cache scope, whose tool caps). Never sent to the brain.
	Options jsontext.Value
	// Journal returns the task's journal so far, in the order requests were recorded. A connector rebuilds its
	// per-task state from it (citation numbers, image slots, site icons seen) when this runtime process hasn't
	// seen the task before: after a runtime restart, nothing else remembers it.
	Journal func() ([]Record, error)
	// Tainted: the task had received untrusted content (TaintGuard) when the brain proposed this request. Set per
	// request: the guard gets a copy of the task's info for each one. A tainted change or send will need a person's
	// approval (docs/27 section 4, slice 5); for now it is recorded (the task's state, the activity record).
	Tainted bool
}

// Store holds the runtime's queue: the tasks (with their start, options, attempts, state and steering), the journal
// (the outbox: every model call, action and exec by task and request id), the brain's checkpoints and the events
// people follow (docs/27 section 2). The real one is the space's SQLite on the VM's encrypted disk (../queue; the
// runtime is the only writer); MemStore keeps them in memory. Each method is one transaction.
type Store interface {
	// AddTask records a new task: its start as first given (attempt 1, no checkpoint) and the runtime side's
	// options (TaskInfo.Options). It fails if the id exists, ended or not, until DeleteTask: a derived id (a
	// repeated start, a schedule slot) can't make a second task.
	AddTask(id string, start jsontext.Value, opts jsontext.Value) error
	// SetAttempt records that a brain was given the task for the nth time (attempts count across restarts) and how
	// many times its brain failed (crash, idle timeout, bad frame): only those count toward the attempts cap.
	SetAttempt(id string, attempt, failures int) error
	// SetState records the task's lifecycle state and sub-state (docs/27 section 1).
	SetState(id, state, sub string) error
	// SetTaint records that the task received untrusted content (TaintGuard), first through request by. Taint is
	// never lifted: once set, later calls change nothing.
	SetTaint(id, by string) error
	// AddSteer records a steering message.
	AddSteer(id string, st Steer) error
	// SetParked records that a started task waiting on a person gave its brain back (parked: park.go), or that it no
	// longer is. A restarted runtime keeps a parked task parked (Restore). EndTask and DeleteTask drop the mark.
	SetParked(id string, parked bool) error
	// SetCancelled records that an open task was cancelled while a brain held it, before the brain hears the cancel
	// (Cancel): the task ends once the brain sends done or its grace is over, and a restarted runtime ends it as
	// cancelled instead of resuming it (Restore). EndTask and DeleteTask drop the mark; an ended task gets none.
	SetCancelled(id string) error
	// EndTask records how the task ended (its state becomes done, failed or cancelled). Ended tasks aren't restored.
	EndTask(id string, o Outcome) error
	// OpenTasks returns the tasks that haven't ended, oldest first, with their steering.
	OpenTasks() ([]StoredTask, error)
	// Task returns a task, ended or not (without its steering), or nil when there is none.
	Task(id string) (*StoredTask, error)
	// EndedBefore returns the tasks that ended before t (retention).
	EndedBefore(t time.Time) ([]string, error)
	// DeleteTask removes a task and everything recorded for it: steering, journal, checkpoints, events.
	DeleteTask(id string) error
	// Scrub drops what only an ended task's run needed, as soon as it ended: its start (kept as {}), its steering,
	// its checkpoints and the request and result bodies in its journal (each record's id, type, hash and done mark
	// stay, so a request id still can't run twice), and replaces its options with opts. Its state, outcome, times
	// and events (the result its starter collects) stay until DeleteTask. A task that hasn't ended is left alone.
	Scrub(id string, opts jsontext.Value) error

	// Begin records a request (its type, hash and body) as pending before it runs. If (task, id) was recorded
	// before, it records nothing and returns that record with fresh false.
	Begin(task, id, kind string, hash [32]byte, req jsontext.Value) (rec Record, fresh bool, err error)
	// Hold marks a pending request held: checked, waiting for a decision, not started (sub says for what). A held
	// request survives a restart as held, never interrupted.
	Hold(task, id, sub string) error
	// Finish stores a request's outcome: its result body or its error.
	Finish(task, id string, body jsontext.Value, e *Error) error
	// Journal returns the task's records in the order they were begun.
	Journal(task string) ([]Record, error)
	SaveCheckpoint(task string, cp *Checkpoint) error
	// Checkpoint returns the task's latest checkpoint, or nil.
	Checkpoint(task string) (*Checkpoint, error)

	// AddEvents appends events people follow (opaque to the runtime: the guard's proto.Events) to a task's stream,
	// in Seq order.
	AddEvents(task string, evs []StoredEvent) error
	// Events returns up to limit of a task's events after seq after, in order.
	Events(task string, after, limit int) ([]StoredEvent, error)
}

// StoredTask is a task as the Store keeps it: enough for a restarted runtime to queue it again (Restore).
type StoredTask struct {
	ID       string
	Start    jsontext.Value // the Start, as AddTask got it
	Options  jsontext.Value
	Attempt  int // brain starts so far
	Failures int // brain failures so far (the attempts cap counts these)
	State    string
	Sub      string
	Steers   []Steer
	Created  time.Time
	Ended    time.Time // zero while it runs
	Outcome  string    // succeeded, failed or cancelled, once ended
	Taint    string    // the request whose result first brought untrusted content in ("": not tainted)
	Parked   bool      // parked (SetParked): waiting on a person without a brain
	// Cancelled: cancelled while a brain held it (SetCancelled), not ended yet; a restarted runtime ends it.
	Cancelled bool
}

// StoredEvent is one event of a task's stream.
type StoredEvent struct {
	Seq  int
	Data []byte
}

// Record is one journal entry.
type Record struct {
	ID   string // the request id
	Kind string
	Hash [32]byte
	Req  jsontext.Value // the request body
	Done bool           // false: recorded, not finished (still running, held, or the runtime stopped while it ran)
	// Held is the wait sub-state when the request was held for a decision before it ran ("" never held). With
	// Done false it is still held: a restarted runtime waits for the decision again instead of answering
	// interrupted.
	Held string
	Body jsontext.Value
	Err  *Error
}

// Outcome is how a task ended. State is succeeded, failed or cancelled, decided by the runtime (a cancelled task
// is cancelled whatever the brain says).
type Outcome struct {
	State string
	Done  *Done // what the brain sent, if it sent done
}

// HoldGuard is a Guard that may hold a request before it runs, for a person's decision (an approval, a
// permission prompt, an answer: docs/27 sections 4, 6, 7). The runtime asks once per fresh request, after its own
// checks and the journal; a held request makes the task wait (its result is late, as the protocol allows) until
// Release decides it or the task is cancelled. Hold returns the wait sub-state, or "" to run it now.
type HoldGuard interface {
	Guard
	Hold(t *TaskInfo, id string, req any) string
}

// maxLost is how many brains a task may lose in one process before they made it go on (see MaxAttempts and
// session.heard): enough for every ready brain of a pool dying at once, few enough that a brain that dies on every
// resume (a checkpoint it can't read) doesn't start sandboxes forever.
const maxLost = 10

// ErrTaskExists: a task with that id exists (or existed and wasn't deleted).
var ErrTaskExists = errors.New("harness: task exists")

// Runtime is the runtime side of harness/v1: it serves brain connections, starts and resumes tasks on them, checks
// every frame and request, journals requests in the Store before the Guard runs them, and answers a repeated id
// from the journal. Set the exported fields before Serve.
//
// One task per brain (the per-task sandbox design): a connection serves exactly one task for its whole life. A connected brain without
// a task is ready; dispatch gives it the oldest task waiting for a brain, and from then on every frame it sends
// must name that task: a frame naming any other task, whether it exists or not, closes the connection with the
// same error (CodeProtocol), so a brain learns nothing about other tasks. When the task ends the connection is
// closed, and a resumed task (its brain crashed, the runtime restarted) gets a new brain, never one that held
// another task. Pool keeps brains ready. Under MaxStarted, Caps bound the tasks holding a brain by whom they're for
// (caps.go), and a task waiting on a person gives its brain back (parked: park.go).
type Runtime struct {
	Guard  Guard
	Store  Store
	Info   Info
	Limits Limits // zero: DefaultLimits; MaxTasks is always 1 (one task per brain)
	// MaxStarted is how many tasks may hold a brain at once, across all brains; 0: 8.
	MaxStarted int
	// Caps bound the tasks holding a brain at once per account and for unattended runs (caps.go); zero: none.
	Caps Caps
	// OwnerOf says whom a task is for, from its start and options, as Caps count it (asked once per task in this
	// process); nil: every task is the account "".
	OwnerOf func(s *Start, opts jsontext.Value) Owner
	// ParkAfter is how long a task waits on a person with its brain before it gives the brain back (park.go); 0:
	// DefaultParkAfter; negative: never.
	ParkAfter time.Duration
	// MaxAttempts is how many times a task's brain may fail (crash, idle timeout, bad frame) before the task fails;
	// 0: 3. A runtime or VM restart doesn't count: a task waiting a week for an approval mustn't fail because
	// the VM slept three times. start.attempt still goes up by one per start. Nor does a brain lost before it made
	// its task go on (session.heard: a ready brain that died as it was given the task, as when every sandbox goes at
	// once, after replaying from the journal): those count apart, and maxLost of them in one process fail the task too.
	MaxAttempts int
	// OnReject, when set, is told about every frame from the brain the runtime refused (and closed for).
	OnReject func(error)
	// Observe, when set, sees every frame read from (in) or written to the brain: tests, a dev transcript.
	Observe func(in bool, e *Envelope)
	// KeepOptions, when set, is what of a task's options the Store keeps once the task ended (Store.Scrub): the
	// guard's side drops their content (the person's question, files, images) and keeps the ids its starter's calls
	// are checked with. nil: the options stay as they are.
	KeepOptions func(opts jsontext.Value) jsontext.Value

	once  sync.Once
	mu    sync.Mutex
	tasks map[string]*task
	order []*task // not ended, oldest first
	// brains are the connections past their hello, oldest first: each serves one task (busy) or none yet (ready).
	brains []*session
	// dialing counts connections before their hello (and launches a Pool reserved them for): ready soon.
	dialing int
	// hellos counts brains that said hello since this process started (Hellos).
	hellos uint64
	// changed is closed at the next change in the brains (Changed).
	changed chan struct{}
	// foreign counts frames refused for naming a task their connection doesn't serve, since this process started.
	foreign int
	// wanting is how many waiting tasks the last dispatch left without a brain that it would have started with one
	// (each under its caps and MaxStarted): what a Pool launches for beyond its Ready (Demand).
	wanting int
	// storeErrors counts marks the Store refused since this process started: a cancel, a park or an un-park (each
	// best effort; Load, GET /load's store_errors).
	storeErrors int
	calls       map[string]*call // requests running in this process, by task\x00id
	holds       map[string]*hold // held requests waiting in this process, by task\x00id
	// decided are decisions for requests held by an earlier process that no brain has re-sent yet, by task\x00id.
	decided map[string]decision
	// ends are the latest tasks' end times and durations (load.go), at most endsKept: no ids.
	ends []taskEnd
	// starts are each account's brain starts within Caps.StartWindow, oldest first (caps.go).
	starts map[string][]time.Time
	// reopen dispatches again when a start rate lets a waiting task start (at reopenAt).
	reopen   *time.Timer
	reopenAt time.Time
	// resumeNext is the earliest the next task Restore put back may get its brain (Caps.ResumeEvery).
	resumeNext time.Time
	// charged are the brains given a task that aren't over yet: a Pool's stopped (its sandbox destroyed and its runner
	// free again), Serve's connection closed (freed). After its task let go of one (ended, parked, or lost it), the
	// caps still charge the task's owner for it (holdingLocked; go-live review M3).
	charged map[*session]bool
}

type task struct {
	id         string
	start      Start
	info       TaskInfo
	lc         Lifecycle
	outcome    Outcome
	finished   chan struct{}
	ctx        context.Context
	stop       context.CancelFunc
	sess       *session // the brain that holds it now; nil when none
	attempt    int
	failures   int     // brain failures (the attempts cap)
	lost       int     // brains lost in this process before they made the task go on (maxLost)
	steers     []Steer // all steering, n = index + 1
	sent       int     // highest steer n sent on sess
	applied    int     // steer_applied of the latest checkpoint
	cpSeq      int
	modelCalls int // fresh model calls (replays don't count)
	cancelled  string
	// taint is the request whose result first brought untrusted content in ("": none yet); see TaintGuard.
	taint string
	// restored is the requests an earlier process held, counted in lc.Holds before the brain re-sends them.
	restored map[string]bool
	// requested is the tool calls of the task's latest model result (fresh or replayed), id -> action name: what
	// an action's call must name.
	requested map[string]string
	// claimed is which action carries out each of those tool calls, call id -> action request id: one action per
	// tool call (a second id naming the same call is refused). Rebuilt from the journal with every model result.
	claimed map[string]string
	// added is when this process queued the task (StartTainted); zero for one restored from the Store, whose start
	// this process didn't see: its time isn't measured (Load).
	added time.Time
	// owner is whom the task is for (OwnerOf), as the caps count it.
	owner Owner
	// parked: waiting on a person without a brain (park.go); dispatch skips it. parkTimer runs while its brain has
	// only requests held for a person in flight; parkGen tells a stale timer from the current one.
	parked    bool
	parkTimer *time.Timer
	parkGen   int
	// resume: Restore put it back to run and it has had no brain in this process yet; its first is spaced from the
	// other such tasks' (Caps.ResumeEvery).
	resume bool
}

// call is a request running in this process; a repeat of its id waits for it.
type call struct {
	done chan struct{}
	body jsontext.Value
	err  *Error
}

// hold is a held request waiting for its decision.
type hold struct {
	decided chan struct{}
	d       decision
	sub     string // what it waits for (a wait sub-state)
}

// decision is how a held request was decided.
type decision struct {
	allow  bool
	reason string
}

type session struct {
	conn    net.Conn
	peerMax int
	// task is the one task this connection serves, from its start frame to the connection's end (guarded by
	// Runtime.mu); nil while the brain is ready. It is never replaced: the connection closes when the task ends.
	task *task
	// heard: the brain made its task go on (guarded by Runtime.mu): it asked for something the runtime runs for it (a
	// request neither the journal nor a call running in this process answers), stored a checkpoint, or broke the
	// protocol. Losing it then is a brain failure. Replaying what the journal answers, or a status, isn't: a ready
	// brain given a task as it dies (runsc ends a runner's sandboxes one by one) replays the task's last step first.
	heard      bool
	out        chan outItem
	closed     chan struct{}
	closeOnce  sync.Once
	writerDone chan struct{}
	inflight   map[string]bool // task\x00id; guarded by Runtime.mu
	perTask    map[string]int
}

type outItem struct {
	e   *Envelope
	raw []byte // written as is (Fake.SendRaw)
}

func (s *session) close() { s.closeOnce.Do(func() { close(s.closed) }) }

// send queues a frame without blocking; a brain that lets 1024 frames pile up is dropped.
func (s *session) send(it outItem) {
	select {
	case <-s.closed:
	case s.out <- it:
	default:
		s.close()
	}
}

func (s *session) reply(req *Envelope, body jsontext.Value, e *Error) {
	if e != nil {
		body = nil
	}
	s.send(outItem{e: &Envelope{Type: TypeResult, Task: req.Task, Re: req.ID, Body: body, Error: e}})
}

func (r *Runtime) init() {
	r.once.Do(func() {
		r.tasks = map[string]*task{}
		r.calls = map[string]*call{}
		r.holds = map[string]*hold{}
		r.decided = map[string]decision{}
		r.changed = make(chan struct{})
	})
}

func (r *Runtime) limits() Limits {
	l, d := r.Limits, DefaultLimits
	for _, f := range []struct{ v, d *int }{{&l.MaxFrame, &d.MaxFrame},
		{&l.MaxInflight, &d.MaxInflight}, {&l.IdleTimeoutMs, &d.IdleTimeoutMs}, {&l.CancelGraceMs, &d.CancelGraceMs},
		{&l.MaxCheckpoint, &d.MaxCheckpoint}} {
		if *f.v <= 0 {
			*f.v = *f.d
		}
	}
	l.MaxTasks = 1 // one task per brain, for the brain's whole life
	l.MaxFrame = min(max(l.MaxFrame, MinFrame), MaxFrame)
	l.MaxCheckpoint = min(max(l.MaxCheckpoint, 1), MaxCheckpoint)
	return l
}

// maxStarted is MaxStarted, or its default.
func (r *Runtime) maxStarted() int {
	if r.MaxStarted > 0 {
		return r.MaxStarted
	}
	return 8
}

// noteLocked tells Changed's waiters that the brains changed (r.mu held).
func (r *Runtime) noteLocked() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// Changed returns a channel that is closed at the next change in the brains: one connecting, saying hello, taking
// its task or going away. Read it before Brains, so no change between the two is missed.
func (r *Runtime) Changed() <-chan struct{} {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.changed
}

// Brains counts the brains: ready (connecting, or connected without a task yet) and busy (serving their task).
func (r *Runtime) Brains() (ready, busy int) {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.brainsLocked()
}

func (r *Runtime) brainsLocked() (ready, busy int) {
	ready = r.dialing
	for _, s := range r.brains {
		if s.task == nil {
			ready++
		} else {
			busy++
		}
	}
	return ready, busy
}

// Demand is what a Pool launches for: the ready brains (as Brains counts them) and the waiting tasks the last
// dispatch would have started had it had a brain for each, under their caps and MaxStarted (the per-task sandbox design §7: a burst
// starts in one round of sandbox starts, not in rounds of Ready). Changed is closed when wanting changes.
func (r *Runtime) Demand() (ready, wanting int) {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	ready, _ = r.brainsLocked()
	return ready, r.wanting
}

// storeErrLocked counts a mark the Store refused (best effort where it's made).
func (r *Runtime) storeErrLocked(err error) {
	if err != nil {
		r.storeErrors++
	}
}

// Hellos is how many brains said hello since this process started, and how many are connected without a task now:
// whether brains are being served (a caller waiting for the pool compares n with an earlier value).
func (r *Runtime) Hellos() (n uint64, idle int) {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.brains {
		if s.task == nil {
			idle++
		}
	}
	return r.hellos, idle
}

// ForeignFrames is how many frames this process refused (closing their connection) for naming a task their
// connection doesn't serve. A count only: which tasks they named is never kept or logged.
func (r *Runtime) ForeignFrames() int {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.foreign
}

func (r *Runtime) observe(in bool, e *Envelope) {
	if r.Observe != nil {
		r.Observe(in, e)
	}
}

func (r *Runtime) reject(err error) *Error {
	var pe *Error
	if !errors.As(err, &pe) {
		pe = Errf(CodeBadFrame, "%v", err)
	}
	if r.OnReject != nil {
		r.OnReject(pe)
	}
	return pe
}

// move applies a lifecycle event to t and records the new state (best effort, like EndTask: the store's state is
// for people and for tasks no process holds; a restart derives the running ones' state again).
func (r *Runtime) moveLocked(t *task, ev LifecycleEvent) {
	n, err := Next(t.lc, ev)
	if err != nil {
		return
	}
	changed := n.State != t.lc.State || n.Sub != t.lc.Sub
	t.lc = n
	if changed && !Terminal(n.State) {
		r.Store.SetState(t.id, n.State, n.Sub)
	}
}

// ---- tasks: what the queue calls ----------------------------------------------------------------------------

// Start queues a task without options. It is sent to the brain when one is connected and has room.
func (r *Runtime) Start(id string, s Start) error { return r.StartWith(id, s, nil) }

// StartWith queues a task with the runtime side's options for it (TaskInfo.Options; a JSON value or nil). The
// task is in the Store before StartWith returns, so a restarted runtime picks it up again (Restore). An id that
// exists, or existed and wasn't forgotten, is refused with ErrTaskExists.
func (r *Runtime) StartWith(id string, s Start, opts jsontext.Value) error {
	return r.StartTainted(id, s, opts, "")
}

// StartTainted is StartWith for a task whose input the runtime side already knows is untrusted (a task an inbound
// event started: no person typed what it carries, docs/27 section 5): taint, when set, is recorded as the task's
// taint before the brain gets the task, as for StartTaintGuard's. A StartTaintGuard's reason wins when it has one.
func (r *Runtime) StartTainted(id string, s Start, opts jsontext.Value, taint string) error {
	r.init()
	s.Attempt, s.Checkpoint = 1, nil
	if !ValidID(id) {
		return errf("bad task id")
	}
	if err := s.validate(); err != nil {
		return err
	}
	if opts != nil && !opts.IsValid() {
		return errf("bad task options")
	}
	b, err := json.Marshal(&s)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tasks[id] != nil {
		return ErrTaskExists
	}
	if err := r.Store.AddTask(id, b, opts); err != nil {
		if st, _ := r.Store.Task(id); st != nil {
			return ErrTaskExists
		}
		return Errf(CodeInternal, "task not stored: %v", err)
	}
	if t := r.startTaint(&s); t != "" {
		taint = t
	}
	if taint != "" {
		if err := r.Store.SetTaint(id, taint); err != nil {
			r.Store.DeleteTask(id)
			return Errf(CodeInternal, "taint not recorded: %v", err)
		}
	}
	r.addLocked(id, s, opts.Clone(), 0, 0, nil, nil)
	r.tasks[id].taint = taint
	r.tasks[id].added = time.Now()
	r.dispatchLocked()
	return nil
}

// startTaint is why a task is tainted from its start (StartTaintGuard), or "".
func (r *Runtime) startTaint(s *Start) string {
	if g, ok := r.Guard.(StartTaintGuard); ok {
		return g.TaintedAtStart(s)
	}
	return ""
}

// addLocked puts a task in memory: queued (attempt 0) or started without a brain (resumed by the next dispatch),
// waiting while it has requests an earlier process held.
func (r *Runtime) addLocked(id string, s Start, opts jsontext.Value, attempt, failures int, steers []Steer, held map[string]string) {
	t := &task{id: id, start: s, lc: NewLifecycle(), finished: make(chan struct{}), attempt: attempt, failures: failures, steers: steers}
	if attempt > 0 {
		t.lc = Lifecycle{State: StateRunning}
		for hid, sub := range held {
			t.lc, _ = Next(t.lc, LifecycleEvent{Kind: EvHold, Sub: sub})
			if t.restored == nil {
				t.restored = map[string]bool{}
			}
			t.restored[hid] = true
		}
	}
	t.info = TaskInfo{ID: id, Start: &t.start, Options: opts, Journal: func() ([]Record, error) { return r.Store.Journal(id) }}
	if r.OwnerOf != nil {
		t.owner = r.OwnerOf(&t.start, opts)
	}
	t.ctx, t.stop = context.WithCancel(context.Background())
	r.tasks[id] = t
	r.order = append(r.order, t)
	if s.Limits.Deadline != "" {
		d, _ := time.Parse(time.RFC3339, s.Limits.Deadline)
		time.AfterFunc(time.Until(d), func() { r.Cancel(id, "deadline") })
	}
}

// Restore queues again the tasks a previous runtime process left open in the Store (call it once, before Serve):
// with their options and steering, resumed from their latest checkpoint, attempts counted on. A request the old
// process held stays held (the task waits again; the brain re-sends it and gets its decision). A parked task stays
// parked, with no brain, until a decision, a steer or a cancel (park.go); a parked mark on a task with no request
// held for a person (one a release without parking resumed meanwhile) is dropped. A task past its deadline is
// cancelled at once. A task cancelled while its brain had the grace to send done (the cancel's mark, SetCancelled)
// ends as cancelled here, with no brain, and isn't restored: an earlier process's part of its run was recorded as
// interrupted at boot, as for any restart. It returns the ids restored, oldest first.
func (r *Runtime) Restore() ([]string, error) {
	r.init()
	open, err := r.Store.OpenTasks()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for _, st := range open {
		var s Start
		if r.tasks[st.ID] != nil || json.Unmarshal(st.Start, &s) != nil || s.validate() != nil {
			r.Store.EndTask(st.ID, Outcome{State: OutcomeFailed, Done: &Done{Outcome: OutcomeFailed, Error: "task unreadable"}})
			r.Store.Scrub(st.ID, r.keptOptions(st.Options))
			continue
		}
		if st.Cancelled {
			// Best effort, like every end: a task the store still has open is ended at the next restore.
			r.Store.EndTask(st.ID, Outcome{State: OutcomeCancelled})
			r.Store.Scrub(st.ID, r.keptOptions(st.Options))
			continue
		}
		var held map[string]string
		if st.Attempt > 0 {
			recs, err := r.Store.Journal(st.ID)
			if err != nil {
				return nil, err
			}
			for _, rec := range recs {
				if rec.Held != "" && !rec.Done {
					if held == nil {
						held = map[string]string{}
					}
					held[rec.ID] = rec.Held
				}
			}
		}
		taint := st.Taint
		if taint == "" {
			if taint = r.startTaint(&s); taint != "" {
				if err := r.Store.SetTaint(st.ID, taint); err != nil {
					return nil, err
				}
			}
		}
		parked := st.Parked && st.Attempt > 0 && len(held) > 0
		for _, sub := range held {
			parked = parked && personWait(sub)
		}
		if st.Parked && !parked {
			r.storeErrLocked(r.Store.SetParked(st.ID, false)) // best effort: the next restore checks again
		}
		r.addLocked(st.ID, s, st.Options, st.Attempt, st.Failures, st.Steers, held)
		r.tasks[st.ID].taint = taint
		r.tasks[st.ID].parked = parked
		r.tasks[st.ID].resume = !parked // a parked one resumes on its decision, at people's pace
		ids = append(ids, st.ID)
	}
	r.dispatchLocked()
	return ids, nil
}

// keptOptions is what of opts the Store keeps once the task ended (KeepOptions).
func (r *Runtime) keptOptions(opts jsontext.Value) jsontext.Value {
	if r.KeepOptions == nil {
		return opts
	}
	return r.KeepOptions(opts)
}

// DeliveryStore is a Store that also remembers when an ended task's result reached its starter (guard.Host.Delivered),
// so the task is deleted soon after that instead of after its keep, also across a restart. Optional: a Store
// without it keeps a delivered task until its keep. DeleteTask forgets the mark with the task.
type DeliveryStore interface {
	// MarkDelivered records that the ended task id was delivered at at (the first time counts).
	MarkDelivered(id string, at time.Time) error
	// DeliveredBefore returns the tasks delivered before t.
	DeliveredBefore(t time.Time) ([]string, error)
}

// Forget deletes an ended task from the Store: its start, options, steering, journal, checkpoints and events. A
// task still running can't be forgotten.
func (r *Runtime) Forget(id string) error {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.tasks[id]; t != nil {
		if !Terminal(t.lc.State) {
			return errf("task %s hasn't ended", id)
		}
		delete(r.tasks, id)
	} else if st, err := r.Store.Task(id); err == nil && st != nil && st.Ended.IsZero() {
		return errf("task %s hasn't ended", id)
	}
	return r.Store.DeleteTask(id)
}

// Connected reports whether any brain is connected (ready or serving its task).
func (r *Runtime) Connected() bool {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.brains) > 0
}

// TaskStatus is a task's state for people (GET a task).
type TaskStatus struct {
	ID       string
	State    string
	Sub      string
	Attempt  int
	Failures int
	Outcome  *Outcome // once ended
	Held     []Held   // requests held now
	Options  jsontext.Value
	Taint    string // the request whose result first brought untrusted content in ("": not tainted)
	Parked   bool   // waiting on a person without a brain (park.go); its State stays waiting
}

// Held is a request waiting for a decision.
type Held struct {
	ID   string
	Kind string
	Sub  string
}

// Status is a task's state, from this process or (an ended task, or one no process holds) from the Store. A task
// that doesn't exist is unknown_task.
func (r *Runtime) Status(id string) (TaskStatus, error) {
	r.init()
	r.mu.Lock()
	t := r.tasks[id]
	var st TaskStatus
	if t != nil {
		st = TaskStatus{ID: id, State: t.lc.State, Sub: t.lc.Sub, Attempt: t.attempt, Failures: t.failures, Options: t.info.Options,
			Taint: t.taint, Parked: t.parked}
		if Terminal(t.lc.State) {
			o := t.outcome
			st.Outcome = &o
		}
	}
	r.mu.Unlock()
	if t == nil {
		s, err := r.Store.Task(id)
		if err != nil {
			return TaskStatus{}, Errf(CodeInternal, "queue unavailable")
		}
		if s == nil {
			return TaskStatus{}, Errf(CodeUnknownTask, "")
		}
		st = TaskStatus{ID: id, State: s.State, Sub: s.Sub, Attempt: s.Attempt, Failures: s.Failures, Options: s.Options,
			Taint: s.Taint, Parked: s.Parked && s.Ended.IsZero()}
		if !s.Ended.IsZero() {
			st.State, st.Sub, st.Outcome = EndState(s.Outcome), "", &Outcome{State: s.Outcome}
		}
	}
	if st.State == StateWaiting || st.State == StatePaused {
		recs, _ := r.Store.Journal(id)
		for _, rec := range recs {
			if rec.Held != "" && !rec.Done {
				st.Held = append(st.Held, Held{ID: rec.ID, Kind: rec.Kind, Sub: rec.Held})
			}
		}
	}
	return st, nil
}

// Steer adds a steering message to a queued or running task and returns its n. A parked task is un-parked, so a new
// brain resumes it and gets the message (park.go).
func (r *Runtime) Steer(id, text string) (int, error) {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tasks[id]
	switch {
	case t == nil:
		return 0, Errf(CodeUnknownTask, "")
	case Terminal(t.lc.State):
		return 0, Errf(CodeTaskClosed, "")
	case t.cancelled != "":
		return 0, Errf(CodeCancelled, "")
	case len(t.steers)-t.applied >= MaxPendingSteers:
		return 0, Errf(CodeLimit, "too many steering messages waiting")
	}
	st := Steer{N: len(t.steers) + 1, Text: text}
	if err := st.validate(); err != nil {
		return 0, err
	}
	if err := r.Store.AddSteer(id, st); err != nil {
		return 0, Errf(CodeInternal, "steering not stored")
	}
	t.steers = append(t.steers, st)
	if t.sess != nil {
		r.sendLocked(t.sess, TypeSteer, t.id, &st)
		t.sent = st.N
	}
	r.unparkLocked(t)
	return st.N, nil
}

// Cancel cancels a task: requests in flight (held ones included) end with "cancelled", the brain gets cancel and
// has the grace period to send done; after that, or at once when no brain has the task (a parked one included), it
// ends as cancelled. While a brain has the grace the cancel is stored first (SetCancelled), so a restart within it
// ends the task instead of resuming it (Restore); a mark that can't be stored still cancels in this process.
func (r *Runtime) Cancel(id, reason string) error {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tasks[id]
	switch {
	case t == nil:
		return Errf(CodeUnknownTask, "")
	case Terminal(t.lc.State):
		return Errf(CodeTaskClosed, "")
	case t.cancelled != "":
		return nil
	}
	t.cancelled = reason
	t.stop()
	if t.sess == nil {
		r.endLocked(t, Outcome{State: OutcomeCancelled})
		r.dispatchLocked()
		return nil
	}
	r.notePark(t)                              // a cancelled task isn't parked: its brain sends done within the grace
	r.storeErrLocked(r.Store.SetCancelled(id)) // before the brain hears it; best effort (see above), counted
	r.sendLocked(t.sess, TypeCancel, t.id, &Cancel{Reason: reason})
	time.AfterFunc(time.Duration(r.limits().CancelGraceMs)*time.Millisecond, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !Terminal(t.lc.State) {
			r.endLocked(t, Outcome{State: OutcomeCancelled})
			r.dispatchLocked()
		}
	})
	return nil
}

// Release decides a held request: allow runs it through the guard; deny answers it without running it (an action:
// status denied with reason, which the model sees; a model call or exec: not_allowed). A request an earlier
// process held is decided when the brain re-sends it. unknown_task when no such request is held. A parked task is
// un-parked (park.go): a request held in this process runs (or is denied) at once, with no brain, and the next
// brain's re-send is answered from the journal.
func (r *Runtime) Release(task, id string, allow bool, reason string) error {
	r.init()
	key := task + "\x00" + id
	d := decision{allow: allow, reason: reason}
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.holds[key]; h != nil {
		select {
		case <-h.decided:
			return Errf(CodeInvalid, "already decided")
		default:
		}
		// A cancelled task's hold may still be here until its request notices: its decision is refused, as once the
		// task ended (a parked task ends at once on a cancel).
		if t := r.tasks[task]; t != nil && (Terminal(t.lc.State) || t.cancelled != "") {
			return Errf(CodeCancelled, "")
		}
		if t := r.tasks[task]; t != nil {
			r.unparkLocked(t)
		}
		h.d = d
		close(h.decided)
		if t := r.tasks[task]; t != nil {
			r.notePark(t)
		}
		return nil
	}
	t := r.tasks[task]
	switch {
	case t == nil:
		return Errf(CodeUnknownTask, "")
	case Terminal(t.lc.State):
		return Errf(CodeTaskClosed, "")
	case !t.restored[id]:
		return Errf(CodeUnknownTask, "no request %s is held", id)
	}
	r.unparkLocked(t)
	r.decided[key] = d
	return nil
}

// Wait returns the task's outcome once it ends.
func (r *Runtime) Wait(ctx context.Context, id string) (Outcome, error) {
	r.init()
	r.mu.Lock()
	t := r.tasks[id]
	r.mu.Unlock()
	if t == nil {
		return Outcome{}, Errf(CodeUnknownTask, "")
	}
	select {
	case <-t.finished:
		r.mu.Lock()
		defer r.mu.Unlock()
		return t.outcome, nil
	case <-ctx.Done():
		return Outcome{}, ctx.Err()
	}
}

// endLocked ends a task, and with it the connection of the brain that held it: that brain never gets another task
// (frames already queued for it, such as the result of its done, are still written before the close).
func (r *Runtime) endLocked(t *task, o Outcome) {
	if Terminal(t.lc.State) {
		return
	}
	if t.sess != nil {
		t.sess.close()
	}
	r.stopParkLocked(t)
	t.lc = Lifecycle{State: EndState(o.State)}
	t.outcome, t.sess, t.parked = o, nil, false // EndTask drops the parked mark
	r.noteEndLocked(t)
	r.Store.EndTask(t.id, o) // best effort: a task the store still has open is restored and resumed once more
	// What only the run needed goes now (best effort too: guard.Host.ScrubEnded repeats it at a start).
	r.Store.Scrub(t.id, r.keptOptions(t.info.Options))
	t.stop()
	close(t.finished)
	r.order = slices.DeleteFunc(r.order, func(x *task) bool { return x == t })
	for k := range r.decided {
		if strings.HasPrefix(k, t.id+"\x00") {
			delete(r.decided, k)
		}
	}
}

// dispatchLocked gives ready brains the tasks waiting for one, oldest first: queued tasks, and started ones whose
// brain went away (never a parked one). Each gets a brain of its own, never one that held another task, while fewer
// than MaxStarted tasks hold a brain. A task over one of its Caps waits and the next one is tried, so one account's
// tasks never hold back another's. A task whose brain failed MaxAttempts times fails. The tasks it would have started
// had there been more ready brains are counted in wanting (Demand), for the Pool.
func (r *Runtime) dispatchLocked() {
	var ready []*session
	for _, s := range r.brains {
		select {
		case <-s.closed: // going away: not given a task
		default:
			if s.task == nil {
				ready = append(ready, s)
			}
		}
	}
	h := r.holdingLocked()
	maxAttempts := r.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	now := time.Now()
	var reopen time.Time // the earliest a start rate lets a waiting task start
	bound := false
	wanting := 0
	var pending map[string]int // the account starts the wanting tasks would make
	// One task Restore put back per Caps.ResumeEvery: the rest wait their turn (not counted as wanting).
	resumeHeld := now.Before(r.resumeNext)
	for _, t := range slices.Clone(r.order) {
		if h.total >= r.maxStarted() {
			break
		}
		switch {
		case t.lc.State == StateQueued:
		case t.lc.Started() && t.sess == nil && !t.parked:
			if t.failures >= maxAttempts || t.lost >= maxLost {
				if len(ready) > 0 { // ended when a brain could take it, as always; never wanted
					r.endLocked(t, Outcome{State: OutcomeFailed, Done: &Done{Outcome: OutcomeFailed, Error: "the brain stopped too often"}})
				}
				continue
			}
		default:
			continue // it has a brain, it's parked, or it waits for a key holder
		}
		if ok, at := r.underCapsLocked(t, h, now, pending); !ok {
			if !at.IsZero() && (reopen.IsZero() || at.Before(reopen)) {
				reopen = at
			}
			continue
		}
		if t.resume && r.Caps.ResumeEvery > 0 {
			if resumeHeld {
				if r.resumeNext.After(now) && (reopen.IsZero() || r.resumeNext.Before(reopen)) {
					reopen = r.resumeNext
				}
				continue
			}
			resumeHeld = true // this one takes the turn, with a brain now or the next one launched
		}
		if len(ready) == 0 { // it would start now with a brain: one for the Pool to launch
			wanting++
			h.add(t)
			if !t.owner.Unattended {
				if pending == nil {
					pending = map[string]int{}
				}
				pending[t.owner.Account]++
			}
			continue
		}
		if t.lc.State == StateQueued {
			r.moveLocked(t, LifecycleEvent{Kind: EvDispatch})
		}
		t.attempt++
		r.Store.SetAttempt(t.id, t.attempt, t.failures) // best effort, like EndTask
		if !r.sendStartLocked(ready[0], t) {
			if t.resume {
				resumeHeld = now.Before(r.resumeNext) // it took no brain: the turn passes on
			}
			continue // the task ended (its checkpoint unreadable); the brain stays ready
		}
		ready = ready[1:]
		h.add(t)
		r.noteStartLocked(t, now)
		if t.resume {
			t.resume = false
			r.resumeNext = now.Add(r.Caps.ResumeEvery)
		}
		bound = true
	}
	if !reopen.IsZero() {
		r.reopenLocked(reopen)
	}
	if wanting != r.wanting {
		r.wanting, bound = wanting, true
	}
	if bound {
		r.noteLocked()
	}
}

// sendStartLocked binds t to the ready brain s for the rest of s's life and sends start (with the latest
// checkpoint), then steering after the checkpoint, then cancel if the task was cancelled meanwhile.
func (r *Runtime) sendStartLocked(s *session, t *task) bool {
	cp, err := r.Store.Checkpoint(t.id)
	if err != nil {
		r.endLocked(t, Outcome{State: OutcomeFailed, Done: &Done{Outcome: OutcomeFailed, Error: "checkpoint unreadable"}})
		return false
	}
	st := t.start
	st.Attempt, st.Checkpoint = t.attempt, cp
	t.cpSeq, t.applied = 0, 0
	if cp != nil {
		t.cpSeq, t.applied = cp.Seq, cp.SteerApplied
	}
	t.sess, s.task = s, t
	if r.charged == nil {
		r.charged = map[*session]bool{}
	}
	r.charged[s] = true // until its brain is over (freed): the caps charge t's owner for it till then

	r.notePark(t) // a new brain: nothing in flight yet
	r.sendLocked(s, TypeStart, t.id, &st)
	for _, m := range t.steers[min(t.applied, len(t.steers)):] {
		r.sendLocked(s, TypeSteer, t.id, &m)
	}
	t.sent = len(t.steers)
	if t.cancelled != "" {
		r.sendLocked(s, TypeCancel, t.id, &Cancel{Reason: t.cancelled})
	}
	return true
}

func (r *Runtime) sendLocked(s *session, typ, task string, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		s.close()
		return
	}
	s.send(outItem{e: &Envelope{Type: typ, Task: task, Body: b}})
}

// ---- the connection -----------------------------------------------------------------------------------------

// Serve runs one brain connection until it closes, ctx ends, the brain breaks the protocol (the runtime sends
// error and closes) or the one task it serves ends. Tasks outlive the connection: requests in flight finish and
// are journaled, and another brain resumes the task from its checkpoint.
func (r *Runtime) Serve(ctx context.Context, conn net.Conn) error {
	r.reserve()
	got, err := r.serve(ctx, conn)
	r.freed(got.sess) // no sandbox behind it that this runtime stops: over with its connection
	return err
}

// freed ends the caps' charge for brain s (nil: none), now over: its sandbox destroyed and its runner free again
// (Pool), or its connection closed (Serve). Tasks its owner had waiting may start.
func (r *Runtime) freed(s *session) {
	if s == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.charged[s] {
		delete(r.charged, s)
		r.noteLocked()
		r.dispatchLocked()
	}
}

// reserve counts a brain that is about to connect as ready (Brains), before its hello: a connection being served,
// or a launch a Pool started. serve or unreserve takes it back.
func (r *Runtime) reserve() {
	r.init()
	r.mu.Lock()
	r.dialing++
	r.noteLocked()
	r.mu.Unlock()
}

// unreserve takes back a reservation whose connection never came (a launch that failed).
func (r *Runtime) unreserve() {
	r.mu.Lock()
	r.dialing--
	r.noteLocked()
	r.mu.Unlock()
}

// served is how far a connection got: its hello taken, a task given to it; sess is its brain once it said hello.
type served struct {
	hello, task bool
	sess        *session
}

// serve is Serve for a connection reserve counted.
func (r *Runtime) serve(ctx context.Context, conn net.Conn) (served, error) {
	lim := r.limits()
	defer conn.Close()
	reserved := true
	defer func() {
		if reserved {
			r.unreserve()
		}
	}()
	direct := func(pe *Error) error {
		conn.SetWriteDeadline(time.Now().Add(time.Second))
		if b, err := Encode(&Envelope{Type: TypeError, Error: pe}, nil); err == nil {
			WriteFrame(conn, b, MinFrame)
		}
		return pe
	}
	var got served
	conn.SetReadDeadline(time.Now().Add(HandshakeTimeout))
	frame, err := ReadFrame(conn, lim.MaxFrame)
	if err != nil {
		var pe *Error
		if errors.As(err, &pe) {
			return got, direct(r.reject(pe))
		}
		return got, err
	}
	e, body, err := Decode(frame, FromBrain)
	if err == nil && e.Type != TypeHello {
		err = Errf(CodeProtocol, "the first frame must be hello")
	}
	if err != nil {
		return got, direct(r.reject(err))
	}
	r.observe(true, e)
	h := body.(*Hello)
	if !slices.Contains(h.Protocols, Version) {
		return got, direct(Errf(CodeUnsupportedVersion, "this runtime speaks %s", Version))
	}
	got.hello = true
	s := &session{conn: conn, peerMax: h.MaxFrame, out: make(chan outItem, 1024),
		closed: make(chan struct{}), writerDone: make(chan struct{}), inflight: map[string]bool{}, perTask: map[string]int{}}
	got.sess = s
	go r.writer(s)
	stop := context.AfterFunc(ctx, s.close)
	defer stop()
	info := r.Info
	if info.Name == "" {
		info = Info{Name: "tacy-runtime", Version: "dev"}
	}
	w, _ := json.Marshal(&Welcome{Protocol: Version, Runtime: info, Limits: lim})
	s.send(outItem{e: &Envelope{Type: TypeWelcome, Body: w}})

	r.mu.Lock()
	r.dialing--
	reserved = false
	r.brains = append(r.brains, s)
	r.hellos++
	r.noteLocked()
	r.dispatchLocked()
	r.mu.Unlock()

	err = r.readLoop(s, lim)
	r.mu.Lock()
	if err != nil {
		s.heard = true // it broke the protocol, gave up or hung: a brain failure, whatever it sent before
	}
	got.task = s.task != nil
	r.detachLocked(s)
	r.dispatchLocked() // its task, if it didn't end, goes to another brain
	r.mu.Unlock()
	s.close()
	<-s.writerDone
	return got, err
}

// detachLocked removes a brain whose connection is over. Its task, if it hadn't ended, stays started without a
// brain, and another brain resumes it. Losing a brain (its connection closed, it went silent, it broke the
// protocol) after it made its task go on (session.heard) is a brain failure: the attempts cap counts those only
// (docs/27 section 8). One lost before that (it only replayed what the journal answers) counts toward maxLost instead. A runtime restart never gets here, nor a park (the parked
// task let go of its brain before its connection closed).
func (r *Runtime) detachLocked(s *session) {
	if t := s.task; t != nil && t.sess == s {
		t.sess = nil
		r.stopParkLocked(t)
		if s.heard {
			t.failures++
			r.Store.SetAttempt(t.id, t.attempt, t.failures) // best effort
		} else {
			t.lost++
		}
	}
	r.brains = slices.DeleteFunc(r.brains, func(x *session) bool { return x == s })
	r.noteLocked()
}

func (r *Runtime) readLoop(s *session, lim Limits) error {
	idle := time.Duration(lim.IdleTimeoutMs) * time.Millisecond
	for {
		s.conn.SetReadDeadline(time.Now().Add(idle))
		frame, started, err := readFrame(s.conn, lim.MaxFrame)
		if err != nil {
			var ne net.Error
			var pe *Error
			switch {
			case errors.As(err, &pe):
				s.send(outItem{e: &Envelope{Type: TypeError, Error: r.reject(pe)}})
				return pe
			case !started && errors.As(err, &ne) && ne.Timeout():
				if r.hung(s) {
					return errors.New("harness: brain silent with tasks running")
				}
				continue
			}
			return nil // closed
		}
		e, body, err := Decode(frame, FromBrain)
		if err == nil && e.Type == TypeError {
			r.observe(true, e)
			return e.Error // the brain gave up on the connection
		}
		if err == nil {
			r.observe(true, e)
			err = r.handle(s, e, body)
		}
		if err != nil {
			pe := r.reject(err)
			s.send(outItem{e: &Envelope{Type: TypeError, Error: pe}})
			return pe
		}
	}
}

// hung: s's task running and nothing waiting for a result (an approval wait is a request in flight). A ready
// brain, still without a task, may stay silent.
func (r *Runtime) hung(s *session) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := s.task
	return len(s.inflight) == 0 && t != nil && t.sess == s && t.lc.Started()
}

func (r *Runtime) writer(s *session) {
	defer close(s.writerDone)
	defer s.conn.Close()
	write := func(it outItem) bool {
		s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if it.raw != nil {
			_, err := s.conn.Write(it.raw)
			return err == nil
		}
		b, err := json.Marshal(it.e)
		if err != nil {
			return false
		}
		if len(b) > s.peerMax {
			if it.e.Type != TypeResult {
				return false
			}
			it.e = &Envelope{Type: TypeResult, Task: it.e.Task, Re: it.e.Re, Error: Errf(CodeLimit, "result over the brain's max_frame")}
			b, _ = json.Marshal(it.e)
		}
		if WriteFrame(s.conn, b, s.peerMax) != nil {
			return false
		}
		r.observe(false, it.e)
		return true
	}
	for {
		select {
		case it := <-s.out:
			if !write(it) {
				s.close()
				return
			}
		case <-s.closed:
			for { // flush what's queued (an error frame, typically), then close
				select {
				case it := <-s.out:
					if !write(it) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

// taskFor finds the task a request names, which must be running on this connection (handle has checked that it
// is the connection's own task).
func (r *Runtime) taskFor(s *session, id string, allowCancelled bool) (*task, *Error) {
	t := r.tasks[id]
	switch {
	case t == nil:
		return nil, Errf(CodeUnknownTask, "")
	case Terminal(t.lc.State):
		return nil, Errf(CodeTaskClosed, "")
	case t.sess != s:
		return nil, Errf(CodeUnknownTask, "not started on this connection")
	case t.cancelled != "" && !allowCancelled:
		return nil, Errf(CodeCancelled, "")
	}
	return t, nil
}

// foreignText is the answer to a frame naming a task its connection doesn't serve (CodeProtocol): the same whether
// that task exists or not, and without its id.
const foreignText = "a frame for a task this connection doesn't serve"

// handle acts on one valid frame. A returned error is fatal (protocol); request errors go back as results. Every
// frame after hello must name the connection's own task, once it has one: anything else closes the connection.
func (r *Runtime) handle(s *session, e *Envelope, body any) error {
	if _, hello := body.(*Hello); !hello {
		r.mu.Lock()
		own := s.task != nil && e.Task == s.task.id
		if !own {
			r.foreign++
		}
		r.mu.Unlock()
		if !own {
			return Errf(CodeProtocol, foreignText)
		}
	}
	switch b := body.(type) {
	case *Hello:
		return Errf(CodeProtocol, "hello twice")
	case *Status:
		return nil // display-only; a recorder would take it from Observe
	case *Checkpoint:
		r.checkpoint(s, e, b)
	case *Done:
		r.done(s, e, b)
	case *ModelCall, *Action, *Exec:
		r.request(s, e, body)
	default:
		return Errf(CodeProtocol, "%s isn't expected here", e.Type)
	}
	return nil
}

func (r *Runtime) checkpoint(s *session, e *Envelope, cp *Checkpoint) {
	lim := r.limits()
	r.mu.Lock()
	t, pe := r.taskFor(s, e.Task, false)
	switch {
	case pe != nil:
	case cp.Seq != t.cpSeq+1:
		pe = Errf(CodeInvalid, "checkpoint seq must be %d", t.cpSeq+1)
	case cp.SteerApplied < t.applied || cp.SteerApplied > t.sent:
		pe = Errf(CodeInvalid, "steer_applied must be %d to %d", t.applied, t.sent)
	case cp.check(lim.MaxCheckpoint) != nil:
		pe = Errf(CodeLimit, "checkpoint state over %d bytes", lim.MaxCheckpoint)
	default:
		if err := r.Store.SaveCheckpoint(t.id, cp); err != nil {
			pe = Errf(CodeInternal, "checkpoint not stored")
		} else {
			t.cpSeq, t.applied = cp.Seq, cp.SteerApplied
			s.heard = true // the task went on in this brain
		}
	}
	r.mu.Unlock()
	s.reply(e, jsontext.Value(`{}`), pe)
}

func (r *Runtime) done(s *session, e *Envelope, d *Done) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, pe := r.taskFor(s, e.Task, true)
	// The answer is queued before the task's end closes the connection: the writer sends it, then closes.
	s.reply(e, jsontext.Value(`{}`), pe)
	if pe != nil {
		return
	}
	o := Outcome{State: d.Outcome, Done: d}
	if t.cancelled != "" {
		o.State = OutcomeCancelled
	}
	r.endLocked(t, o)
	r.dispatchLocked()
}

// allowed is the runtime's check against the task's start (models, tools, hands) and, for an action, against the
// task's latest model result: it must carry out one of its tool calls, and the only action for that call. id is
// the request's id (a replay of the action that took the call is allowed: the journal answers it).
func allowed(t *task, id string, body any) *Error {
	tools := func(name string) bool {
		return slices.ContainsFunc(t.start.Tools, func(x Tool) bool { return x.Name == name })
	}
	switch b := body.(type) {
	case *ModelCall:
		if !slices.Contains(t.start.Models, b.Model) {
			return Errf(CodeNotAllowed, "model %s isn't allowed for this task", b.Model)
		}
		for _, n := range b.Tools {
			if !tools(n) {
				return Errf(CodeNotAllowed, "tool %s isn't allowed for this task", n)
			}
		}
	case *Action:
		if !tools(b.Name) {
			return Errf(CodeNotAllowed, "action %s isn't allowed for this task", b.Name)
		}
		// Every action carries out a tool call the model asked for in the task's latest model result.
		if b.Call == "" || t.requested[b.Call] != b.Name {
			return Errf(CodeNotRequested, "call must name a %s tool call of the latest model result", b.Name)
		}
		// One action per tool call: runtime-side only, the protocol is unchanged.
		if prev, ok := t.claimed[b.Call]; ok && prev != id {
			return Errf(CodeNotRequested, "tool call %s already has an action", b.Call)
		}
	case *Exec:
		if !t.start.Hands {
			return Errf(CodeNotAllowed, "this task has no hands sandbox")
		}
	}
	return nil
}

func (r *Runtime) request(s *session, e *Envelope, body any) {
	lim := r.limits()
	key := e.Task + "\x00" + e.ID
	r.mu.Lock()
	t, pe := r.taskFor(s, e.Task, false)
	switch {
	case pe != nil:
	case s.inflight[key]:
		pe = Errf(CodeIDInFlight, "")
	case s.perTask[e.Task] >= lim.MaxInflight:
		pe = Errf(CodeLimit, "%d requests in flight", lim.MaxInflight)
	default:
		pe = allowed(t, e.ID, body)
	}
	if pe != nil {
		r.mu.Unlock()
		s.reply(e, nil, pe)
		return
	}
	if a, ok := body.(*Action); ok {
		if t.claimed == nil {
			t.claimed = map[string]string{}
		}
		t.claimed[a.Call] = e.ID // before the next frame is read: a second action for the call is refused
	}
	s.inflight[key] = true
	s.perTask[e.Task]++
	r.notePark(t)
	r.mu.Unlock()
	go func() {
		body, pe := r.run(s, t, e, body, key)
		var calls, claimed map[string]string
		if e.Type == TypeModelCall && pe == nil && body != nil {
			calls = requestedCalls(body)
			claimed = r.claimedAfter(t.id, e.ID, calls)
		}
		r.mu.Lock()
		delete(s.inflight, key)
		s.perTask[e.Task]--
		if calls != nil {
			t.requested, t.claimed = calls, claimed // before the brain sees the result, so its actions find them
		}
		r.notePark(t)
		r.mu.Unlock()
		if body != nil || pe != nil {
			s.reply(e, body, pe) // dropped if the brain is gone: the outcome is journaled for its successor
		}
	}()
}

// claimedAfter is which journaled actions already carry out the tool calls of model call modelID's result: those
// recorded after it whose call is one of calls (call id -> action request id). A replayed model result (a brain
// restart, or a runtime restart) so keeps the actions its calls already have, even from an earlier process. On a
// journal error every call counts as taken (fail closed: no action runs for this result).
func (r *Runtime) claimedAfter(task, modelID string, calls map[string]string) map[string]string {
	claimed := map[string]string{}
	recs, err := r.Store.Journal(task)
	if err != nil {
		for c := range calls {
			claimed[c] = "\x00"
		}
		return claimed
	}
	after := false
	for _, rec := range recs {
		if rec.Kind == TypeModelCall && rec.ID == modelID {
			after = true
			continue
		}
		if !after || rec.Kind != TypeAction {
			continue
		}
		var a Action
		if json.Unmarshal(rec.Req, &a) == nil && calls[a.Call] == a.Name {
			if _, ok := claimed[a.Call]; !ok {
				claimed[a.Call] = rec.ID
			}
		}
	}
	return claimed
}

// requestedCalls is a model result's tool calls, id -> action name (empty, not nil, when it has none).
func requestedCalls(body jsontext.Value) map[string]string {
	var m ModelResult
	calls := map[string]string{}
	if json.Unmarshal(body, &m) == nil {
		for _, c := range m.Message.ToolCalls {
			calls[c.ID] = c.Name
		}
	}
	return calls
}

// run answers one request: from the journal when its id was seen, else by recording it, running it through the
// guard and recording the outcome. Ids are once-only: the guard never sees the same (task, id) twice.
func (r *Runtime) run(s *session, t *task, e *Envelope, body any, key string) (jsontext.Value, *Error) {
	hash := RequestHash(e.Type, e.Body)
	r.mu.Lock()
	rec, fresh, err := r.Store.Begin(t.id, e.ID, e.Type, hash, e.Body)
	// What the guard knows of the task for this request: whether untrusted content had reached the brain when it
	// proposed it (taint is recorded before the brain sees such a result, under this lock).
	info := t.info
	info.Tainted = t.taint != ""
	var c *call
	over, rerun, heldBefore := false, false, ""
	if err == nil && !fresh {
		c = r.calls[key]
		same := c == nil && !rec.Done && rec.Kind == e.Type && rec.Hash == hash
		// Held by an earlier runtime process (checked, waiting for a decision, never started): it waits for the
		// decision again, under this process's call (a held request survives a restart).
		if same && rec.Held != "" {
			heldBefore = rec.Held
		}
		// Recorded by an earlier runtime process that stopped before it finished (pending, nothing running it
		// here): a safe read runs again, under this process's call so a repeat of the id waits for it.
		rerun = same && (heldBefore != "" || r.replaySafe(t, body))
	}
	if err == nil && (fresh || rerun) {
		// It runs for this brain: the task goes on in it (heard). A request still on its way here when the
		// connection ended is counted as lost instead (maxLost bounds those).
		s.heard = true
		c = &call{done: make(chan struct{})}
		r.calls[key] = c
		if e.Type == TypeModelCall {
			t.modelCalls++
			over = t.modelCalls > t.start.Limits.MaxModelCalls
		}
	}
	r.mu.Unlock()
	switch {
	case err != nil:
		return nil, Errf(CodeInternal, "journal unavailable")
	case rerun:
	case !fresh && (rec.Kind != e.Type || rec.Hash != hash):
		return nil, Errf(CodeIDConflict, "id %s was used for another request", e.ID)
	case !fresh && rec.Done:
		return rec.Body, rec.Err
	case !fresh && c != nil:
		select {
		case <-c.done:
			return c.body, c.err
		case <-s.closed:
			return nil, nil
		}
	case !fresh:
		// Recorded by an earlier runtime process that stopped before it finished, and not a safe read: it may or
		// may not have happened, so it isn't run again.
		pe := Errf(CodeInterrupted, "the runtime restarted while this ran")
		r.Store.Finish(t.id, e.ID, nil, pe)
		return nil, pe
	}
	var out jsontext.Value
	var pe *Error
	switch {
	case over:
		pe = Errf(CodeLimit, "model call limit reached")
	default:
		sub := heldBefore
		if fresh {
			if hg, ok := r.Guard.(HoldGuard); ok {
				sub = hg.Hold(&info, e.ID, body)
			}
		}
		var d decision
		if sub != "" {
			d, pe = r.held(t, e.ID, key, sub, fresh)
		}
		switch {
		case pe != nil:
		case sub != "" && !d.allow:
			out, pe = denied(body, d.reason)
		default:
			out, pe = r.guard(t, &info, e.ID, body)
		}
	}
	// Untrusted content is about to reach the brain: the task is tainted first, so whatever the brain proposes after
	// it has seen it is marked. If the taint can't be recorded, the result isn't given.
	if pe == nil && r.untrusted(&info, body, out) {
		if err := r.taint(t, e.ID); err != nil {
			out, pe = nil, Errf(CodeInternal, "taint not recorded")
		}
	}
	if err := r.Store.Finish(t.id, e.ID, out, pe); err != nil {
		out, pe = nil, Errf(CodeInternal, "outcome not recorded")
	}
	c.body, c.err = out, pe
	close(c.done)
	r.mu.Lock()
	delete(r.calls, key)
	r.mu.Unlock()
	return out, pe
}

// held waits for a held request's decision (Release) or the task's cancel. fresh: held just now (recorded in the
// journal and counted in the lifecycle here); else held by an earlier process (already counted by Restore).
func (r *Runtime) held(t *task, id, key, sub string, fresh bool) (decision, *Error) {
	if fresh {
		if err := r.Store.Hold(t.id, id, sub); err != nil {
			return decision{}, Errf(CodeInternal, "journal unavailable")
		}
	}
	h := &hold{decided: make(chan struct{}), sub: sub}
	r.mu.Lock()
	if Terminal(t.lc.State) || t.cancelled != "" {
		r.mu.Unlock()
		return decision{}, Errf(CodeCancelled, "")
	}
	if fresh || !t.restored[id] {
		r.moveLocked(t, LifecycleEvent{Kind: EvHold, Sub: sub})
	}
	delete(t.restored, id)
	if d, ok := r.decided[key]; ok { // decided while no brain had re-sent it
		delete(r.decided, key)
		h.d = d
		close(h.decided)
	}
	r.holds[key] = h
	r.notePark(t) // waiting on a person: parked after ParkAfter if nothing else is in flight
	r.mu.Unlock()
	var pe *Error
	select {
	case <-h.decided:
	case <-t.ctx.Done():
	}
	if t.ctx.Err() != nil { // cancelled (or ended), whatever was decided: it never runs
		pe = Errf(CodeCancelled, "")
	}
	r.mu.Lock()
	delete(r.holds, key)
	r.moveLocked(t, LifecycleEvent{Kind: EvRelease})
	r.unparkLocked(t) // decided (Release un-parked it already) or cancelled: no longer waiting on this person
	r.notePark(t)
	r.mu.Unlock()
	return h.d, pe
}

// denied is a held request's result when a person declined it: the model sees an action's denial as a normal
// outcome; a model call or exec is not_allowed.
func denied(body any, reason string) (jsontext.Value, *Error) {
	if reason == "" {
		reason = "the person declined"
	}
	if _, ok := body.(*Action); ok {
		b, err := json.Marshal(&ActionResult{Status: ActionDenied, Error: capText(reason, MaxErrorText)})
		if err != nil {
			return nil, Errf(CodeInternal, "")
		}
		return b, nil
	}
	return nil, Errf(CodeNotAllowed, "%s", capText(reason, MaxErrorText))
}

// replaySafe: whether the guard declares req safe to run again after an interruption.
func (r *Runtime) replaySafe(t *task, req any) bool {
	g, ok := r.Guard.(ReplayGuard)
	return ok && g.ReplaySafe(&t.info, req)
}

// untrusted: whether a request's successful result carries untrusted content to the brain (TaintGuard): an action
// done or an exec that ran, of a kind the guard names.
func (r *Runtime) untrusted(ti *TaskInfo, body any, out jsontext.Value) bool {
	g, ok := r.Guard.(TaintGuard)
	if !ok || out == nil {
		return false
	}
	if _, isAction := body.(*Action); isAction {
		var a ActionResult
		if json.Unmarshal(out, &a) != nil || a.Status != ActionDone {
			return false
		}
	}
	return g.Untrusted(ti, body)
}

// taint marks the task tainted by request id, once (the first such request is the one on record).
func (r *Runtime) taint(t *task, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.taint != "" {
		return nil
	}
	if err := r.Store.SetTaint(t.id, id); err != nil {
		return err
	}
	t.taint = id
	return nil
}

// guard runs a request through the Guard and encodes its result, checking it as a brain would. ti is the task's
// info for this request (TaskInfo.Tainted as it was when the brain proposed it).
func (r *Runtime) guard(t *task, ti *TaskInfo, id string, body any) (jsontext.Value, *Error) {
	var res validator
	var err error
	ctx := WithRequestID(t.ctx, id)
	switch b := body.(type) {
	case *ModelCall:
		var m *ModelResult
		if m, err = r.Guard.ModelCall(ctx, ti, b); m != nil {
			res = m
		}
	case *Action:
		var a *ActionResult
		if a, err = r.Guard.Action(ctx, ti, id, b); a != nil {
			res = a
		}
	case *Exec:
		var x *ExecResult
		if x, err = r.Guard.Exec(ctx, ti, id, b); x != nil {
			res = x
		}
	}
	if err != nil {
		var pe *Error
		switch {
		case t.ctx.Err() != nil:
			return nil, Errf(CodeCancelled, "")
		case errors.As(err, &pe):
			return nil, pe
		default:
			return nil, Errf(CodeInternal, "")
		}
	}
	if res == nil || res.validate() != nil {
		return nil, Errf(CodeInternal, "bad result from the guard")
	}
	b, err := json.Marshal(res)
	if err != nil {
		return nil, Errf(CodeInternal, "")
	}
	return b, nil
}
