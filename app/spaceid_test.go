package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tacyhq/tacy/guard"
	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/identity"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/queue"
	"github.com/tacyhq/tacy/runauth"
	"github.com/tacyhq/tacy/sealstate"
	"github.com/tacyhq/tacy/trigger"
	"github.com/tacyhq/tacy/vault"
)

// Space ids that commit to their owner (the per-task sandbox design §5) and the new-pin cap (§4), through agentd's own doors.

// spoofOf is b asking in owner's space with b's own seal key and identity.
func spoofOf(owner, b *runauth.Asker) *runauth.Asker {
	return &runauth.Asker{Space: owner.Space, Seal: b.Seal, Identity: b.Identity, Key: b.Key}
}

// doors are every signed call on the shared VM's front door, as the person's browser sends them, for asker a: the
// answer's HTTP status and error code (a run, search or pictures request has no status of its own here: 403 when
// Verify refused it for its space id, 200 when it passed).
func (e *schedEnv) doors(a *runauth.Asker) map[string]func() (int, string) {
	rg := e.s.agent.(*recGateway)
	verified := func(err error) (int, string) {
		switch {
		case errors.Is(err, runauth.ErrSpaceIDMismatch):
			return 403, "space_id_mismatch"
		case err != nil:
			return 400, err.Error()
		}
		return 200, ""
	}
	call := func(h func() (int, map[string]any)) func() (int, string) {
		return func() (int, string) { code, out := h(); return code, errOf(out) }
	}
	later := func(d *trigger.Definition) { d.Triggers[0].Daily = time.Now().UTC().Add(3 * time.Hour).Format("15:04") }
	box := vault.Sealed{Enc: make([]byte, 32), CT: make([]byte, 64)}
	return map[string]func() (int, string){
		"run": func() (int, string) {
			r := proto.RunRequest{Model: proto.DefaultModel, Permissions: guard.AllowAll(), Messages: user1("hi")}
			if err := a.Authorize(&r, e.vm()); err != nil {
				e.t.Fatal(err)
			}
			return verified(rg.Verify(&r, randomHex(16)))
		},
		"search": func() (int, string) {
			r := proto.SearchRequest{Query: "q", Decision: proto.SearchOnce}
			if err := a.AuthorizeSearch(&r, e.vm()); err != nil {
				e.t.Fatal(err)
			}
			return verified(rg.VerifySearch(&r, randomHex(16)))
		},
		"pictures": func() (int, string) {
			r := proto.PicturesRequest{Ticket: "t"}
			if err := a.AuthorizePictures(&r, e.vm()); err != nil {
				e.t.Fatal(err)
			}
			return verified(rg.VerifyPictures(&r, randomHex(16)))
		},
		"install": call(func() (int, map[string]any) { return e.install(a, e.sign(e.daily(a, later), a.Key)) }),
		"list":    call(func() (int, map[string]any) { return e.call(e.s.scheduleList, e.where(a, runauth.ListLabel)) }),
		"stop": call(func() (int, map[string]any) {
			return e.call(e.s.scheduleStop, agentRequest{Where: e.where(a, runauth.StopLabel, "a_x"), Agent: "a_x"})
		}),
		"remove": call(func() (int, map[string]any) {
			return e.call(e.s.scheduleRemove, agentRequest{Where: e.where(a, runauth.RemoveLabel, "a_x"), Agent: "a_x"})
		}),
		"results": call(func() (int, map[string]any) {
			return e.call(e.s.scheduleResults, resultsRequest{Where: e.where(a, runauth.ResultsLabel, "0")})
		}),
		"result": call(func() (int, map[string]any) {
			return e.call(e.s.scheduleResult, taskRequest{Where: e.where(a, runauth.ResultLabel, "t_x"), Task: "t_x"})
		}),
		"results/delete": call(func() (int, map[string]any) {
			task := harness.NewTaskID()
			return e.call(e.s.scheduleResultsDelete, tasksRequest{Where: e.where(a, runauth.ResultsDeleteLabel, task), Tasks: []string{task}})
		}),
		"notify/set": call(func() (int, map[string]any) {
			return e.call(e.s.notifySet, notifySetRequest{Where: e.where(a, runauth.NotifyLabel, "on"), On: true})
		}),
		"connections/list": call(func() (int, map[string]any) {
			return e.call(e.s.connList, e.where(a, runauth.ConnListLabel))
		}),
		"connections/test": call(func() (int, map[string]any) {
			return e.call(e.s.connTest, connPutRequest{Where: e.where(a, runauth.ConnTestLabel, vault.ConnEmail, BoxDigest(box)),
				Connection: vault.ConnEmail, Sealed: box})
		}),
		"connections/remove": call(func() (int, map[string]any) {
			return e.call(e.s.connRemove, connRemoveRequest{Where: e.where(a, runauth.ConnRemoveLabel, vault.ConnEmail), Connection: vault.ConnEmail})
		}),
		"reseal": call(func() (int, map[string]any) {
			next, _ := ecdh.X25519().GenerateKey(rand.Reader)
			w, oldSeal, oldProof, err := a.Reseal(next, e.vm())
			if err != nil {
				e.t.Fatal(err)
			}
			return e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof})
		}),
	}
}

// the per-task sandbox design §5: someone who knows a tagged space id, with a seal key and identity of their own, is refused at every
// door on the shared VM (space_id_mismatch) before any pin is read or made, so the owner's first use, whenever it
// comes, pins the owner's key.
func TestTaggedSpaceEveryDoor(t *testing.T) {
	e := newSchedEnv(t)
	owner, _ := runauth.NewTaggedAsker()
	b, _ := runauth.NewAsker()
	for name, door := range e.doors(spoofOf(owner, b)) {
		if code, ec := door(); code != 403 || ec != "space_id_mismatch" {
			t.Errorf("%s by another identity in the owner's tagged space: %d %q", name, code, ec)
		}
	}
	// Nothing was pinned or recorded for the space: the owner's own calls go through every door (a refusal other
	// than the id's, such as a schedule that doesn't exist, is the door's own; the owner's reseal, which moves the
	// pin, is TestSpaceIDRotation's).
	for name, door := range e.doors(owner) {
		if name == "reseal" {
			continue
		}
		if code, ec := door(); code == 403 && (ec == "space_id_mismatch" || ec == "seal_mismatch") {
			t.Errorf("%s by the owner: %d %q", name, code, ec)
		}
	}
	if code, out := e.call(e.s.scheduleList, e.where(owner, runauth.ListLabel)); code != 200 {
		t.Fatalf("the owner's list: %d %v", code, out)
	}
}

// review 1 M1, the reseal door: a reseal naming someone's tagged id is refused outright; a reseal naming an old
// (untagged) id nobody pinned yet answers as before but pins nothing (the per-task sandbox design §4), so the owner's first use still pins
// the owner's key and the stranger's key is refused afterwards.
func TestSpaceIDResealDoor(t *testing.T) {
	e := newSchedEnv(t)
	b, _ := runauth.NewAsker()
	// reseal moves a's space to a new seal key of a's own, then a goes on with that key.
	reseal := func(a *runauth.Asker) (int, map[string]any) {
		next, _ := ecdh.X25519().GenerateKey(rand.Reader)
		w, oldSeal, oldProof, err := a.Reseal(next, e.vm())
		if err != nil {
			t.Fatal(err)
		}
		a.Seal = next
		return e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof})
	}
	// A tagged id.
	owner, _ := runauth.NewTaggedAsker()
	squat := spoofOf(owner, b)
	if code, out := reseal(squat); code != 403 || errOf(out) != "space_id_mismatch" {
		t.Fatalf("a stranger's reseal of a tagged id: %d %v", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(owner, runauth.ListLabel)); code != 200 {
		t.Fatalf("the owner after it: %d %v", code, out)
	}
	// An old id (e.me: random, untagged), never used here.
	squat = spoofOf(e.me, b)
	if code, out := reseal(squat); code != 200 {
		t.Fatalf("a reseal of an unpinned old id answers as before: %d %v", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(e.me, runauth.ListLabel)); code != 200 {
		t.Fatalf("the owner's first use after a stranger's reseal: %d %v (the reseal pinned the stranger's key)", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(squat, runauth.ListLabel)); code != 403 || errOf(out) != "seal_mismatch" {
		t.Fatalf("the stranger's moved-to key after the owner's first use: %d %v", code, out)
	}
}

// A reseal of a space without a pin pins nothing (the per-task sandbox design §4, review 2 M3): it answers {space, seal} as before, the
// next call pins on first use and is counted against the relay's tag (a tag at its cap is refused there), and once
// pinned the key it moved from is refused.
func TestResealNoPin(t *testing.T) {
	e := newSchedEnv(t)
	e.tag = "aa" + strings.Repeat("0", 30)
	next, _ := ecdh.X25519().GenerateKey(rand.Reader)
	w, oldSeal, oldProof, err := e.me.Reseal(next, e.vm())
	if err != nil {
		t.Fatal(err)
	}
	code, out := e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof})
	if code != 200 || out["space"] != e.me.Space || out["seal"] != runauth.SealString(next.PublicKey()) {
		t.Fatalf("reseal: %d %v", code, out)
	}
	moved := &runauth.Asker{Space: e.me.Space, Seal: next, Identity: e.me.Identity, Key: e.me.Key}
	// The tag's new spaces used up elsewhere: the first call after the reseal is a new pin, so it is refused.
	for range runauth.MaxNewPins {
		other, _ := runauth.NewAsker()
		if code, out := e.call(e.s.scheduleList, e.where(other, runauth.ListLabel)); code != 200 {
			t.Fatalf("another new space: %d %v", code, out)
		}
	}
	if code, out := e.call(e.s.scheduleList, e.where(moved, runauth.ListLabel)); code != 429 || errOf(out) != "too_many_spaces" {
		t.Fatalf("the first call after a reseal of an unpinned space, the tag's new spaces used up: %d %v", code, out)
	}
	e.tag = "bb" + strings.Repeat("0", 30)
	if code, out := e.call(e.s.scheduleList, e.where(moved, runauth.ListLabel)); code != 200 {
		t.Fatalf("with a tag that has room: %d %v", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(e.me, runauth.ListLabel)); code != 403 || errOf(out) != "seal_mismatch" {
		t.Fatalf("the old key once the new one is pinned: %d %v", code, out)
	}
}

// the per-task sandbox design §4: a relay tag (one account, one UTC day) starts at most 3 new spaces on the VM, through any door; a call
// that would start one without a tag is refused; spaces already pinned work with or without a tag, at the cap or not;
// another account's tag isn't affected.
func TestPinCapPerTag(t *testing.T) {
	e := newSchedEnv(t)
	rg := e.s.agent.(*recGateway)
	tag := "cc" + strings.Repeat("0", 30)
	e.tag = tag
	var mine []*runauth.Asker
	for i := range runauth.MaxNewPins {
		a, _ := runauth.NewAsker()
		mine = append(mine, a)
		if i == 0 { // one through a run, the others through calls
			r := proto.RunRequest{Model: proto.DefaultModel, Permissions: guard.AllowAll(), Messages: user1("hi")}
			if err := a.Authorize(&r, e.vm()); err != nil {
				t.Fatal(err)
			}
			if err := rg.Verify(&r, tag); err != nil {
				t.Fatalf("a run in a new space: %v", err)
			}
			continue
		}
		if code, out := e.call(e.s.scheduleList, e.where(a, runauth.ListLabel)); code != 200 {
			t.Fatalf("new space %d: %d %v", i+1, code, out)
		}
	}
	fourth, _ := runauth.NewTaggedAsker()
	if code, out := e.call(e.s.scheduleList, e.where(fourth, runauth.ListLabel)); code != 429 || errOf(out) != "too_many_spaces" {
		t.Fatalf("a fourth new space: %d %v", code, out)
	}
	r := proto.RunRequest{Model: proto.DefaultModel, Permissions: guard.AllowAll(), Messages: user1("hi")}
	if err := fourth.Authorize(&r, e.vm()); err != nil {
		t.Fatal(err)
	}
	if err := rg.Verify(&r, tag); err == nil || !strings.Contains(err.Error(), "too_many_spaces") {
		t.Fatalf("a run in a fourth new space: %v", err)
	}
	// Pinned spaces go on, with the tag or with none.
	for _, tg := range []string{tag, ""} {
		if code, out := e.callAs(tg, e.s.scheduleList, e.where(mine[1], runauth.ListLabel)); code != 200 {
			t.Fatalf("a pinned space with tag %q: %d %v", tg, code, out)
		}
	}
	// No tag: no new space, through a call or a run.
	if code, out := e.callAs("", e.s.scheduleList, e.where(fourth, runauth.ListLabel)); code != 400 || errOf(out) != "tag_required" {
		t.Fatalf("a new space without a tag: %d %v", code, out)
	}
	if err := fourth.Authorize(&r, e.vm()); err != nil {
		t.Fatal(err)
	}
	if err := rg.Verify(&r, ""); err == nil || !strings.Contains(err.Error(), "tag_required") {
		t.Fatalf("a run in a new space without a tag: %v", err)
	}
	// Another account.
	if code, out := e.callAs("dd"+strings.Repeat("0", 30), e.s.scheduleList, e.where(fourth, runauth.ListLabel)); code != 200 {
		t.Fatalf("another account's new space: %d %v", code, out)
	}
}

// Ids made before tagged ids (every client before generation 4, and generation 4 while the Worker's setting is off)
// keep today's first-use rule (the per-task sandbox design §5, accepted): the first seal key proven for one is pinned, whoever's identity
// proves it; another key is refused; several identities holding the space's seal key are all served; the holder's
// reseal moves the pin.
func TestSpaceIDOldFirstUse(t *testing.T) {
	e := newSchedEnv(t)
	if runauth.TaggedSpace(e.me.Space) {
		t.Fatal("e.me's id is tagged")
	}
	if code, out := e.call(e.s.scheduleList, e.where(e.me, runauth.ListLabel)); code != 200 {
		t.Fatalf("first use: %d %v", code, out)
	}
	other, _ := runauth.NewAsker()
	sameSeal := &runauth.Asker{Space: e.me.Space, Seal: e.me.Seal, Identity: other.Identity, Key: other.Key}
	if code, out := e.call(e.s.scheduleList, e.where(sameSeal, runauth.ListLabel)); code != 200 {
		t.Fatalf("another identity with the pinned seal key: %d %v", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(spoofOf(e.me, other), runauth.ListLabel)); code != 403 || errOf(out) != "seal_mismatch" {
		t.Fatalf("another seal key: %d %v", code, out)
	}
	next, _ := ecdh.X25519().GenerateKey(rand.Reader)
	w, oldSeal, oldProof, _ := e.me.Reseal(next, e.vm())
	if code, out := e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof}); code != 200 {
		t.Fatalf("the holder's reseal: %d %v", code, out)
	}
	moved := &runauth.Asker{Space: e.me.Space, Seal: next, Identity: e.me.Identity, Key: e.me.Key}
	if code, out := e.call(e.s.scheduleList, e.where(moved, runauth.ListLabel)); code != 200 {
		t.Fatalf("the new key: %d %v", code, out)
	}
}

// A data key rotation gives the space a new seal key, never a new identity (keysv2's rotation): a tagged space moves its pin
// with the reseal as an old one does, its schedules are installed again under the new key, and every door takes the
// new key while the id still commits to the same identity. A rotation before the space's first use here pins nothing
// until its next call.
func TestSpaceIDRotation(t *testing.T) {
	e := newSchedEnv(t)
	me, _ := runauth.NewTaggedAsker()
	later := func(d *trigger.Definition) { d.Triggers[0].Daily = time.Now().UTC().Add(3 * time.Hour).Format("15:04") }
	d := e.daily(me, later)
	if code, out := e.install(me, e.sign(d, me.Key)); code != 200 {
		t.Fatalf("install: %d %v", code, out)
	}
	next, _ := ecdh.X25519().GenerateKey(rand.Reader)
	w, oldSeal, oldProof, err := me.Reseal(next, e.vm())
	if err != nil {
		t.Fatal(err)
	}
	if code, out := e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof}); code != 200 {
		t.Fatalf("the rotation's reseal: %d %v", code, out)
	}
	moved := &runauth.Asker{Space: me.Space, Seal: next, Identity: me.Identity, Key: me.Key}
	if id, _ := runauth.SpaceIDFor(runauth.EdString(moved.Key.Public().(ed25519.PublicKey))); id != me.Space {
		t.Fatal("the id no longer commits to the identity")
	}
	d.Version, d.Seal, d.IssuedAt = 2, moved.SealString(), time.Now().UTC().Add(-time.Second)
	if code, out := e.install(moved, e.sign(d, moved.Key)); code != 200 {
		t.Fatalf("installed again under the new key: %d %v", code, out)
	}
	for name, door := range e.doors(moved) {
		if name == "reseal" { // moves the pin on: the rest would then be another key's
			continue
		}
		if code, ec := door(); code == 403 && (ec == "space_id_mismatch" || ec == "seal_mismatch") {
			t.Errorf("%s with the new key: %d %q", name, code, ec)
		}
	}
	if code, out := e.call(e.s.scheduleList, e.where(me, runauth.ListLabel)); code != 403 || errOf(out) != "seal_mismatch" {
		t.Fatalf("the old key after the rotation: %d %v", code, out)
	}
	// Rotated before its first use on this VM: the reseal pins nothing, the next call pins the new key.
	fresh, _ := runauth.NewTaggedAsker()
	w, oldSeal, oldProof, _ = fresh.Reseal(next, e.vm())
	if code, out := e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof}); code != 200 {
		t.Fatalf("a reseal before first use: %d %v", code, out)
	}
	freshMoved := &runauth.Asker{Space: fresh.Space, Seal: next, Identity: fresh.Identity, Key: fresh.Key}
	if code, out := e.call(e.s.scheduleList, e.where(freshMoved, runauth.ListLabel)); code != 200 {
		t.Fatalf("the first call after it: %d %v", code, out)
	}
}

// sideEnv is a schedEnv whose holders, results, schedules and pins are the side store side, as agentd wires its
// sealed state (main.go), with the schedules loaded from it.
func sideEnv(t *testing.T, side *queue.Side) *schedEnv {
	e := newSchedEnv(t)
	s := e.s
	dir := &trigger.HolderDirectory{Firm: "f_chat", Store: side, Check: runauth.CheckHolderKey}
	s.dir, s.holders, s.results, s.memory = dir, side, side, side
	s.triggers = trigger.New(trigger.Config{Firm: "f_chat", Dir: dir, Store: side, IDKey: []byte("agentd id key"), Trusted: s.safety.OperatorTime,
		Collect: side})
	if _, err := s.triggers.Load(); err != nil {
		t.Fatal(err)
	}
	s.agent.(*recGateway).pins = side
	return e
}

// the per-task sandbox design §5 end to end through agentd's sealed state: on a release before the check (simulated: the check off, as on
// v0.23.x, and the pins it made left unmarked), b squats a's tagged space by a schedule install and c by a connection
// test. At the next load of this release the cleanup finds both before anything reads the state. Reporting only (the
// first release, dropSquatsAtLoad off: code review M1) it changes nothing and GET /load shows the counts; b and c are
// still refused every call under a's id, and a meets b's pin. Dropping, both are gone: b's schedule is no longer
// installed or listed, neither can sign as a holder of a's space, and a's first call pins a's key.
func TestSpaceIDSquatDroppedAtLoadEndToEnd(t *testing.T) {
	if dropSquatsAtLoad {
		t.Fatal("the cleanup removes at load: code review M1 asks this release only to report (GET /load)")
	}
	for _, drop := range []bool{false, true} {
		t.Run(map[bool]string{false: "report", true: "drop"}[drop], func(t *testing.T) { squatEndToEnd(t, drop) })
	}
}

func squatEndToEnd(t *testing.T, drop bool) {
	side, err := queue.OpenSideMemory(nil)
	if err != nil {
		t.Fatal(err)
	}
	e := sideEnv(t, side)
	a, _ := runauth.NewTaggedAsker()
	b, _ := runauth.NewAsker()
	c, _ := runauth.NewAsker()
	runauth.SetFirmVM(true) // v0.23.x: no tagged-id check
	later := func(d *trigger.Definition) { d.Triggers[0].Daily = time.Now().UTC().Add(3 * time.Hour).Format("15:04") }
	squat := spoofOf(a, b)
	d := e.daily(squat, later)
	if code, out := e.install(squat, e.sign(d, squat.Key)); code != 200 {
		runauth.SetFirmVM(false)
		t.Fatalf("v0.23.x: b's install under a's id: %d %v", code, out)
	}
	box := vault.Sealed{Enc: make([]byte, 32), CT: make([]byte, 64)}
	cs := &runauth.Asker{Space: a.Space, Seal: b.Seal, Identity: c.Identity, Key: c.Key} // b's pinned seal, c's identity
	e.call(e.s.connTest, connPutRequest{Where: e.where(cs, runauth.ConnTestLabel, vault.ConnEmail, BoxDigest(box)), Connection: vault.ConnEmail, Sealed: box})
	runauth.SetFirmVM(false)
	if h, _ := side.Holder(a.Space, c.Identity); h == nil {
		t.Fatal("v0.23.x: c's connection test recorded no holder")
	}
	snap, err := side.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// What v0.23.x writes: its pins unmarked.
	db, err := sealstate.OpenMemoryDB(snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE space_seals SET checked = 0`); err != nil {
		t.Fatal(err)
	}
	if snap, err = sealstate.SnapshotDB(db); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// The next load of this release.
	side, err = queue.OpenSideMemory(snap)
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	n, err := dropSpaceSquats(sealedSide{Side: side}, drop, func(f string, args ...any) { logged = append(logged, f) })
	if err != nil {
		t.Fatal(err)
	}
	if want := (queue.SpaceSquats{Holders: 2, Schedules: 1, Pins: 1, Dropped: drop}); n == nil || *n != want || len(logged) != 1 {
		t.Fatalf("found %+v, want %+v; logged %q", n, want, logged)
	}
	// GET /load reports it: what was found, and what was removed.
	l := (&server{squats: n}).loadNow(time.Now())
	if l.SquatHolders != 2 || l.SquatSchedules != 1 || l.SquatPins != 1 || l.SquatsDropped != map[bool]int{false: 0, true: 4}[drop] {
		t.Fatalf("GET /load: %+v", l)
	}
	e = sideEnv(t, side)
	if code, out := e.call(e.s.scheduleList, e.where(squat, runauth.ListLabel)); code != 403 || errOf(out) != "space_id_mismatch" {
		t.Fatalf("b afterwards: %d %v", code, out)
	}
	if !drop { // found, left as it was: the owner meets b's pin until the cleanup removes it
		// b's schedule is kept in the store, active, but neither loaded nor fired: the directory answers b's holder
		// record under a's tagged id as none (go-live review v0.24.0 M1).
		stored, err := side.Definitions()
		if err != nil || len(stored) != 1 || stored[0].State != trigger.StateActive {
			t.Fatalf("a report changed b's stored schedule: %+v %v", stored, err)
		}
		if e.s.triggers.Get(d.Agent) != nil {
			t.Fatal("b's schedule under a's tagged id loaded")
		}
		if _, err := e.s.dir.Key("f_chat", a.Space, b.Identity); !errors.Is(err, identity.ErrNotHolder) {
			t.Fatalf("b's holder record under a's id: %v", err)
		}
		if h, _ := side.Holder(a.Space, c.Identity); h == nil {
			t.Fatal("a report removed c's holder record")
		}
		if code, out := e.call(e.s.scheduleList, e.where(a, runauth.ListLabel)); code != 403 || errOf(out) != "seal_mismatch" {
			t.Fatalf("a's call while the squat is only reported: %d %v", code, out)
		}
		return
	}
	if e.s.triggers.Get(d.Agent) != nil {
		t.Fatal("b's schedule is still installed")
	}
	for _, id := range []string{b.Identity, c.Identity} {
		if h, _ := side.Holder(a.Space, id); h != nil {
			t.Fatalf("%s still holds a's space", id)
		}
	}
	if code, out := e.call(e.s.scheduleList, e.where(a, runauth.ListLabel)); code != 200 || len(out["schedules"].([]any)) != 0 {
		t.Fatalf("a's first call: %d %v", code, out)
	}
}

// go-live review L6: the hand-off's collected results are checked against a holder record's key, not through a
// signed call's check, so they apply the tagged-id rule themselves. A holder record that a release before the check
// left under someone's tagged id (c's connection test under a's id, simulated with the check off as on v0.23.x)
// signs nothing for that space here; the owner of a tagged space, and a holder of an old (untagged) id, still do.
func TestCollectedTaggedSpaceHolder(t *testing.T) {
	side, err := queue.OpenSideMemory(nil)
	if err != nil {
		t.Fatal(err)
	}
	e := sideEnv(t, side)
	a, _ := runauth.NewTaggedAsker()
	c, _ := runauth.NewAsker()
	d, _ := runauth.NewTaggedAsker()
	box := vault.Sealed{Enc: make([]byte, 32), CT: make([]byte, 64)}
	connTest := func(as *runauth.Asker) {
		e.call(e.s.connTest, connPutRequest{Where: e.where(as, runauth.ConnTestLabel, vault.ConnEmail, BoxDigest(box)), Connection: vault.ConnEmail, Sealed: box})
	}
	squat := &runauth.Asker{Space: a.Space, Seal: c.Seal, Identity: c.Identity, Key: c.Key}
	runauth.SetFirmVM(true) // v0.23.x: no tagged-id check
	connTest(squat)
	runauth.SetFirmVM(false)
	connTest(d) // a tagged space's owner
	connTest(c) // an old (untagged) id's holder
	for _, h := range []struct{ space, id string }{{a.Space, c.Identity}, {d.Space, d.Identity}, {c.Space, c.Identity}} {
		if r, _ := side.Holder(h.space, h.id); r == nil {
			t.Fatalf("no holder record for %s in %s", h.id, h.space)
		}
	}
	const task = "tk_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	ok, refused, err := e.s.verifyCollected([]collectedResult{collectedBy(squat, a.Space, task), collectedBy(d, d.Space, task),
		collectedBy(c, c.Space, task)})
	if err != nil || refused != 1 || len(ok) != 2 || ok[0].Space != d.Space || ok[1].Space != c.Space {
		t.Fatalf("kept %v, refused %d, %v; want d's and c's own, the squat's refused", ok, refused, err)
	}
}
