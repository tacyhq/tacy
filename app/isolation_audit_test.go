package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/tacyhq/tacy/agentclient"
	"github.com/tacyhq/tacy/guard"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/runauth"
)

// Cross-user isolation: attacks on another person's task that must fail (a release gate test). User B knows user A's task id (a log, a guess, a shared screenshot) and tries every
// task call: with B's own tag and a secret B made up, and with A's tag (what a relay that mixed tags up would send)
// but without A's run secret. Every one answers as for an unknown task; A's own calls still work. A once-only key
// that B reuses names B's own task, never A's.
func TestIsolationAuditTaskCallsCrossUser(t *testing.T) {
	const userA, userB = "aaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbb"
	p := bootTasks(t, filepath.Join(t.TempDir(), "queue.db"), newStepModel(t, pText("A's private answer.")), &fakeSearch{}, false)
	a := p.conn(t, userA)
	tk, err := a.StartTask(context.Background(), proto.RunRequest{Permissions: guard.AllowAll(), Messages: user1("A's question")}, "key-1")
	if err != nil {
		t.Fatal(err)
	}
	waitTask(t, a, tk.Task, func(s *agentclient.Task) bool { return s.Outcome != "" })

	bAsker, _ := runauth.NewAsker()
	// B, as B, with a secret B made up for A's task id.
	b := p.conn(t, userB)
	b.Asker = bAsker
	b.SetTaskSecret(tk.Task, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	// B's request carrying A's tag (only the relay sets it; this is the relay mixing tags up), still without A's secret.
	bAsA := p.conn(t, userA)
	bAsA.Asker = bAsker
	bAsA.SetTaskSecret(tk.Task, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	for name, c := range map[string]*agentclient.Conn{"B as B": b, "B with A's tag": bAsA} {
		if st, err := c.TaskStatus(context.Background(), tk.Task); err == nil {
			t.Errorf("%s: status of A's task answered: %+v", name, st)
		}
		if _, err := c.CancelTask(context.Background(), tk.Task); err == nil {
			t.Errorf("%s: cancel of A's task answered", name)
		}
		if deleted, _, _ := c.DeleteTask(context.Background(), tk.Task); deleted {
			t.Errorf("%s: deleted A's task", name)
		}
		var got []proto.Event
		if err := c.FollowTask(context.Background(), tk.Task, 0, func(_ int, e proto.Event) { got = append(got, e) }); err == nil || len(got) > 0 {
			t.Errorf("%s: followed A's task: %d events, %v", name, len(got), err)
		}
	}
	// Control: the same connection with A's tag and A's real secret is answered, so the refusals above are the MAC's
	// and the tag's doing, not a broken request.
	bAsA.SetTaskSecret(tk.Task, a.TaskSecret(tk.Task))
	if _, err := bAsA.TaskStatus(context.Background(), tk.Task); err != nil {
		t.Fatalf("control: status with A's tag and secret: %v", err)
	}
	// B reusing A's once-only key starts B's own task.
	tb, err := b.StartTask(context.Background(), proto.RunRequest{Permissions: guard.AllowAll(), Messages: user1("B's question")}, "key-1")
	if err != nil {
		t.Fatal(err)
	}
	if tb.Task == tk.Task || tb.Existing {
		t.Fatalf("B's start with A's key named A's task: %+v", tb)
	}
	// A still sees all of it.
	if evs := followAll(t, a, tk.Task, 0); len(evs) == 0 {
		t.Fatal("A lost its own task")
	}
}

// Cross-user isolation (the audit's finding, closed by the per-task sandbox design §5): a personal space's seal key is pinned on first use
// (runauth.CheckPin), so before space ids committed to their owner, user B who learned user A's space id before A's
// first agent call pinned it to B's own key: A was locked out of agents, and B could install schedules under A's id,
// whose results the relay files in A's inbox and whose runs notify A's devices. A space id made since commits to its
// owner's identity key (runauth.SpaceIDFor), and the shared VM refuses every other identity's call naming it
// (space_id_mismatch) before any pin: B's first call, B's install and B's reseal are refused, and A's first call pins
// A's key. Release gate (no skip); every door: TestTaggedSpaceEveryDoor. Ids made before keep first use (accepted,
// TestSpaceIDOldFirstUse).
func TestIsolationAuditSpaceIDSquat(t *testing.T) {
	e := newSchedEnv(t)
	a, _ := runauth.NewTaggedAsker() // user A, who hasn't used agents yet on this VM
	b, _ := runauth.NewAsker()
	squat := &runauth.Asker{Space: a.Space, Seal: b.Seal, Identity: b.Identity, Key: b.Key} // A's space id, B's keys
	if code, out := e.call(e.s.scheduleList, e.where(squat, runauth.ListLabel)); code != 403 || errOf(out) != "space_id_mismatch" {
		t.Fatalf("B's first call under A's space id: %d %v", code, out)
	}
	if code, out := e.install(squat, e.sign(e.daily(squat, nil), squat.Key)); code != 403 || errOf(out) != "space_id_mismatch" {
		t.Errorf("B's install under A's space id (its results would go to A's inbox, its notices to A's devices): %d %v", code, out)
	}
	next, _ := ecdh.X25519().GenerateKey(rand.Reader)
	w, oldSeal, oldProof, _ := squat.Reseal(next, e.vm())
	if code, out := e.call(e.s.spaceReseal, resealRequest{Where: w, OldSeal: oldSeal, OldProof: oldProof}); code != 403 || errOf(out) != "space_id_mismatch" {
		t.Errorf("B's reseal of A's space id: %d %v", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(a, runauth.ListLabel)); code != 200 {
		t.Errorf("A is locked out of A's own space: %d %v", code, out)
	}
	if code, out := e.install(a, e.sign(e.daily(a, nil), a.Key)); code != 200 {
		t.Errorf("A's install in A's own space: %d %v", code, out)
	}
	if code, out := e.call(e.s.scheduleList, e.where(squat, runauth.ListLabel)); code != 403 || errOf(out) != "space_id_mismatch" {
		t.Errorf("B after A's first use: %d %v", code, out)
	}
}
