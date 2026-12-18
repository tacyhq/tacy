package guard

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/trigger"
)

// Cross-user isolation: scheduled runs of different people never share one prompt-cache scope.
//
// Tinfoil's prompt cache is scoped by user_cache_secret. A chat run sends the person's own secret (cache_secret,
// account.promptCacheSecret); a scheduled run carries none, so without cachescope.go it would fall back to
// gatewayd's one per-boot secret, and prompts (and the reader's page and mail text) of different people would share
// one cache: a timing side channel (a prefix someone else sent is answered faster) that per-person scopes close.
func TestIsolationAuditScheduledCacheScope(t *testing.T) {
	fm := &fakeModel{responses: []string{textSSE("a"), textSSE("b")}}
	srv := httptest.NewServer(fm)
	t.Cleanup(srv.Close)
	g := New(Config{Up: &plainUpstream{url: srv.URL, http: srv.Client()}, CacheSecret: "boot-secret",
		Now: func() time.Time { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }})
	now := time.Now().UTC()
	call := func(task, space, sponsor string) {
		d := trigger.Definition{Firm: "f_chat", Space: space, Agent: "a_" + task, Version: 1, Sponsor: sponsor,
			Instructions: "Summarize my mail from my bank.", Models: []string{"deepseek-v4-1-flash"}, Tools: []string{"web.fetch"},
			Triggers: []trigger.Trigger{{ID: "tr_" + task, Kind: trigger.Schedule, Daily: "08:00", Zone: "UTC"}}}
		start, opts, err := TriggeredStart(trigger.Fire{Def: &d, Trigger: d.Triggers[0], At: now, Task: task}, "f_chat", now, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(opts)
		ti := &harness.TaskInfo{ID: task, Start: &start, Options: raw}
		if _, err := g.ModelCall(context.Background(), ti, &harness.ModelCall{Model: "deepseek-v4-1-flash",
			Messages: []harness.Message{{Role: "user", Content: d.Instructions}}}); err != nil {
			t.Fatal(err)
		}
	}
	call("tk_a", "s_usera", "i_usera") // user A's scheduled run
	call("tk_b", "s_userb", "i_userb") // user B's
	a, b := fm.request(0)["user_cache_secret"], fm.request(1)["user_cache_secret"]
	if a == b {
		t.Errorf("two people's scheduled runs share one prompt-cache scope (%v)", a)
	}
}
