package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tacyhq/tacy/guard"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/runauth"
)

// postTask sends req as is (no where and who added) to POST /tasks under a once-only key and returns the status and
// the decoded answer.
func postTask(s *server, req proto.RunRequest, user string) (int, map[string]any) {
	body, _ := json.Marshal(taskStartRequest{RunRequest: req, Key: "k-" + randomHex(8)})
	r := httptest.NewRequest("POST", "/tasks", bytes.NewReader(body))
	r.Header.Set(ModelHeader, proto.DefaultModel)
	w := httptest.NewRecorder()
	s.taskStart(w, r.WithContext(withUser(r.Context(), user)))
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// go-live review v0.24.0 L5: the new-space cap and a new space without the relay's tag are answered the same at every
// door that can start a space: POST /run, POST /tasks and the schedule calls each say 429 too_many_spaces and 400
// tag_required, the code alone in "error" (its reason in "detail"), so a client reads one answer whatever the door.
// Before, /run and /tasks answered the cap 400 with the whole reason as the error.
func TestPinRefusalsSameAtEveryDoor(t *testing.T) {
	e := newSchedEnv(t)
	tag := "ee" + strings.Repeat("0", 30)
	e.tag = tag
	for i := range runauth.MaxNewPins {
		a, _ := runauth.NewAsker()
		if code, out := e.call(e.s.scheduleList, e.where(a, runauth.ListLabel)); code != 200 {
			t.Fatalf("new space %d: %d %v", i+1, code, out)
		}
	}
	over, _ := runauth.NewAsker()
	req := func() proto.RunRequest {
		r := proto.RunRequest{Model: proto.DefaultModel, RunSecret: permSecret, Permissions: guard.AllowAll(), Messages: user1("hi")}
		if err := over.Authorize(&r, e.vm()); err != nil {
			t.Fatal(err)
		}
		return r
	}
	run := func(user string) (int, map[string]any) {
		code, body := postRun(e.s, req(), user)
		var out map[string]any
		json.Unmarshal([]byte(body), &out)
		return code, out
	}
	for _, c := range []struct {
		name, user string
		code       int
		err        string
	}{
		{"past the cap", tag, 429, "too_many_spaces"},
		{"no relay tag", "", 400, "tag_required"},
	} {
		doors := map[string]func() (int, map[string]any){
			"schedules/list": func() (int, map[string]any) {
				return e.callAs(c.user, e.s.scheduleList, e.where(over, runauth.ListLabel))
			},
			"run":   func() (int, map[string]any) { return run(c.user) },
			"tasks": func() (int, map[string]any) { return postTask(e.s, req(), c.user) },
		}
		for name, door := range doors {
			code, out := door()
			if code != c.code || errOf(out) != c.err {
				t.Errorf("%s, %s: %d %v, want %d %s", c.name, name, code, out, c.code, c.err)
			}
			if d, _ := out["detail"].(string); !strings.HasPrefix(d, c.err+":") {
				t.Errorf("%s, %s: detail %q", c.name, name, d)
			}
		}
	}
	// Another refusal at /run and /tasks keeps its 400 with the reason (a space id another key signed for).
	stranger, _ := runauth.NewTaggedAsker()
	bad := &runauth.Asker{Space: stranger.Space, Seal: over.Seal, Identity: over.Identity, Key: over.Key}
	r := proto.RunRequest{Model: proto.DefaultModel, RunSecret: permSecret, Permissions: guard.AllowAll(), Messages: user1("hi")}
	if err := bad.Authorize(&r, e.vm()); err != nil {
		t.Fatal(err)
	}
	if code, out := postTask(e.s, r, tag); code != 400 || !strings.HasPrefix(errOf(out), "space_id_mismatch") {
		t.Fatalf("a stranger's tagged id at /tasks: %d %v", code, out)
	}
}
