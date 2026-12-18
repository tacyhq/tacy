package guard

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/trigger"
)

// The caps' defaults are the per-task sandbox design §4's: 4 tasks holding a brain and 12 brain starts a minute per user tag, 8 scheduled
// runs across the VM and 2 per space, under the 24 the VM runs at once; restored tasks resumed 1.6 s apart (go-live
// review M2, TestResumeSpacingFitsKeyRate).
func TestCapsDefaults(t *testing.T) {
	l := DefaultLimits
	if c := l.Caps(); c != (harness.Caps{Account: 4, AccountStarts: 12, Unattended: 8, UnattendedSpace: 2, ResumeEvery: 1600 * time.Millisecond}) ||
		l.MaxRuns != 24 {
		t.Fatalf("caps %+v under %d runs", c, l.MaxRuns)
	}
}

// The caps across the doors, with the options each door really writes (Host.Start for POST /tasks and /run,
// StartTriggered for a schedule's run): one user tag's /tasks and /run tasks share its cap, another tag's start
// beside them, and scheduled runs count as unattended whoever sponsored them, under their own cap. Over a cap a task
// waits queued; nothing is refused.
func TestCapsAcrossDoors(t *testing.T) {
	fm := &fakeModel{responses: []string{textSSE("ok")}}
	srv := httptest.NewServer(fm)
	defer srv.Close()
	g := New(Config{Up: &plainUpstream{url: srv.URL, http: srv.Client()}, Search: &fakeSearch{}, CacheSecret: "boot-secret",
		Fetcher: &http.Client{Transport: stubWeb{}}})
	var mu sync.Mutex
	owners := map[string]harness.Owner{}
	rt := &harness.Runtime{Guard: g, Store: harness.NewMemStore(), MaxStarted: 10,
		Caps: harness.Caps{Account: 1, Unattended: 1, UnattendedSpace: 1},
		OwnerOf: func(s *harness.Start, opts jsontext.Value) harness.Owner {
			o := TaskOwner(s, opts)
			var to TaskOptions
			json.Unmarshal(opts, &to)
			mu.Lock()
			owners[to.Via+"/"+to.User+"/"+s.Space] = o
			mu.Unlock()
			return o
		}}
	h := &Host{RT: rt, GW: g, IDKey: []byte("agentd id key")}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := func(tag, via string) string {
		t.Helper()
		id, _, err := h.Start(ctx, StartRequest{User: tag, Via: via,
			Req: &proto.RunRequest{Space: testSpace, Permissions: AllowAll(), Messages: user("hi")}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	fire := func(task, agent, space string) string {
		t.Helper()
		f := trigger.Fire{Task: task, Def: &trigger.Definition{Agent: agent, Space: space, Models: []string{defaultModel},
			Instructions: "digest", Sponsor: "i_sponsor"},
			Trigger: trigger.Trigger{ID: "tr_" + agent, Kind: trigger.Schedule, Daily: "08:00", Zone: "UTC"}, At: time.Now()}
		if _, err := h.StartTriggered(ctx, f, "f_chat"); err != nil {
			t.Fatal(err)
		}
		return task
	}
	u1Tasks := start("u1", ViaTasks)
	u1Run := start("u1", ViaRun)
	u2Tasks := start("u2", ViaTasks)
	s1 := fire("tk_sched1", "a_one", testSpace)
	s2 := fire("tk_sched2", "a_two", "s_other")
	mu.Lock()
	want := map[string]harness.Owner{"tasks/u1/" + testSpace: {Account: "u1"}, "run/u1/" + testSpace: {Account: "u1"},
		"tasks/u2/" + testSpace: {Account: "u2"}, "trigger/i_sponsor/" + testSpace: {Unattended: true},
		"trigger/i_sponsor/s_other": {Unattended: true}}
	for k, o := range want {
		if owners[k] != o {
			t.Errorf("%s: owner %+v, want %+v", k, owners[k], o)
		}
	}
	mu.Unlock()
	// Five brains connect: u1's /tasks task, u2's and the first scheduled run start; u1's /run task waits behind its
	// tag's cap, the second scheduled run behind the unattended cap.
	got := make(chan string, 8)
	for range 5 {
		rc, bc := net.Pipe()
		go rt.Serve(ctx, rc)
		c, err := harness.Connect(bc, harness.Hello{Brain: harness.Info{Name: "test", Version: "1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go func() {
			if tk, err := c.Accept(ctx); err == nil {
				got <- tk.ID
			}
		}()
	}
	startedIDs := map[string]bool{}
	for range 3 {
		select {
		case id := <-got:
			startedIDs[id] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("started %v, want three", startedIDs)
		}
	}
	select {
	case id := <-got:
		t.Fatalf("%s started over its cap", id)
	case <-time.After(150 * time.Millisecond):
	}
	if !startedIDs[u1Tasks] || !startedIDs[u2Tasks] || !startedIDs[s1] {
		t.Fatalf("started %v", startedIDs)
	}
	for _, id := range []string{u1Run, s2} {
		if st, err := rt.Status(id); err != nil || st.State != harness.StateQueued {
			t.Fatalf("%s: %+v %v, want queued", id, st, err)
		}
	}
}
