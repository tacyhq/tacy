package queue

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/tacyhq/tacy/runauth"
	"github.com/tacyhq/tacy/trigger"
)

// The side file as a PinStore: the per-task sandbox design §4's new-pin cap per relay tag and the reseal that pins nothing.
func TestSidePinStore(t *testing.T) {
	runauth.RunPinStoreTests(t, func() runauth.PinStore { return openSide(t, filepath.Join(t.TempDir(), "side.db")) })
}

// The new-pin counts survive a restart (they are in the sealed state), and days before today go as pins are made.
func TestSidePinCountsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "side.db")
	s := openSide(t, path)
	day := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for i := range runauth.MaxNewPins {
		if _, err := s.PinSeal(fmt.Sprintf("s_%d", i), "x25519:k", "t1", day.Add(-24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PinSeal(fmt.Sprintf("s_%d%d", i, i), "x25519:k", "t1", day); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s = openSide(t, path)
	if _, err := s.PinSeal("s_x", "x25519:k", "t1", day); err == nil {
		t.Fatal("the day's count was lost at a restart")
	}
	var days int
	s.db.QueryRow(`SELECT count(DISTINCT day) FROM new_pins`).Scan(&days)
	if days != 1 {
		t.Fatalf("%d days of counts kept", days)
	}
	var marked, all int
	s.db.QueryRow(`SELECT count(*), coalesce(sum(checked), 0) FROM space_seals`).Scan(&all, &marked)
	if all != 2*runauth.MaxNewPins || marked != all {
		t.Fatalf("%d pins, %d marked: every pin this release makes is marked", all, marked)
	}
}

// A day's new-pin counts (relay tags) go at the first load after that UTC day, though no pin is made then (go-live
// review L5); today's stay.
func TestSidePinCountsGoAtLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "side.db")
	s := openSide(t, path)
	now := time.Now()
	if _, err := s.PinSeal("s_old", "x25519:k", "t-yesterday", now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Today's count, written as is (a pin made now would delete yesterday's itself).
	if _, err := s.db.Exec(`INSERT INTO new_pins (tag, day, n) VALUES ('t-today', ?, 1)`, runauth.PinDay(now)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openSide(t, path)
	var tags []string
	rows, err := s.db.Query(`SELECT tag FROM new_pins`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tag string
		rows.Scan(&tag)
		tags = append(tags, tag)
	}
	rows.Close()
	if len(tags) != 1 || tags[0] != "t-today" {
		t.Fatalf("new-pin counts after a load: %v, want only today's", tags)
	}
}

// person is a fake owner: an identity key and the tagged space id it makes.
type person struct {
	id, key, seal, space string
}

func newPerson(t *testing.T, n int) person {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := runauth.EdString(pub)
	space, err := runauth.SpaceIDFor(key)
	if err != nil {
		t.Fatal(err)
	}
	return person{id: runauth.NewID("i"), key: key, seal: fmt.Sprintf("x25519:seal-%d", n), space: space}
}

// v023Side writes a side file as v0.23.x leaves it (schema 2 and every extra up to the collect table; not this
// release's marked-pin column or new-pin counts), with stmts run on it as v0.23.x runs them (naming its columns).
func v023Side(t *testing.T, path string, stmts ...string) {
	t.Helper()
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	for v, m := range sideMigrations[:2] {
		if _, err := old.Exec(m); err != nil {
			t.Fatal(err)
		}
		old.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v+1))
	}
	for _, x := range sideExtras[:len(sideExtras)-2] {
		if _, err := old.Exec(x.change); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range stmts {
		if _, err := old.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// envOf is a stored definition envelope naming space and author (what DropSpaceSquats reads of it).
func envOf(space, author string) string {
	payload, _ := json.Marshal(map[string]any{"space": space, "author": author, "sponsor": author, "agent": "a_x"})
	env, _ := json.Marshal(map[string]any{"kind": "agent", "payload": base64.StdEncoding.EncodeToString(payload), "sigs": []any{}})
	return string(env)
}

// the per-task sandbox design §5, review 1 M1 and review 2 L2: what someone other than the owner left under a tagged id on v0.23.x (gcp-b,
// the warm standby, after a rollback), through a schedule's install or a connection test, is dropped at load (with
// drop on), before the pins are seeded; the owner's own records stay, an unmarked pin under a tagged id whose owner
// has a holder record stays and is marked (code review L1), and one without goes. Ids without the tag are left as they
// were (first use, accepted). The file still opens on v0.23.x afterwards, and a pin it makes under a tagged id is
// dropped at the next load.
func TestSpaceIDSquatDroppedAtLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "side.db")
	a1, a2, a3, a4, a6, b := newPerson(t, 1), newPerson(t, 2), newPerson(t, 3), newPerson(t, 4), newPerson(t, 6), newPerson(t, 9)
	old := runauth.NewID("s") // an id made before tagged ids, squatted by b: first use, untouched
	holder := func(space string, p person, at int) string {
		return fmt.Sprintf(`INSERT INTO holders (space, identity, key, seal, at) VALUES ('%s', '%s', '%s', '%s', %d)`, space, p.id, p.key, p.seal, at)
	}
	pin := func(space, seal string) string {
		return fmt.Sprintf(`INSERT INTO space_seals (space, seal, at) VALUES ('%s', '%s', 1000)`, space, seal)
	}
	def := func(agent, space string, p person) []string {
		return []string{
			fmt.Sprintf(`INSERT INTO definitions (agent, version, env, state) VALUES ('%s', 1, '%s', 'active')`, agent, envOf(space, p.id)),
			fmt.Sprintf(`INSERT INTO results (task, space, seal, agent, version, trigger, day, scheduled_at, started_at, ended_at, state, code, enc, ct)
				VALUES ('t_%s', '%s', '%s', '%s', 1, 'tr', '2026-12-01', 1, 1, 1, 'succeeded', '', x'00', x'00')`, agent, space, p.seal, agent),
			fmt.Sprintf(`INSERT INTO memory (task, space, agent, day, ended_at, quiet, body) VALUES ('t_%s', '%s', '%s', '2026-12-01', 1, 0, x'7b7d')`,
				agent, space, agent),
			fmt.Sprintf(`INSERT INTO collect (agent, missed) VALUES ('%s', 1)`, agent),
		}
	}
	stmts := []string{
		// 1. b's schedule in a1's tagged space: b's holder record, b's schedule with a result, memory and a count, b's pin.
		holder(a1.space, b, 1000), pin(a1.space, b.seal),
		// 2. b's connection test in a2's space: a holder record and a pin, no schedule (review 2 L2).
		holder(a2.space, b, 1000), pin(a2.space, b.seal),
		// 3. a3's own schedule, installed on v0.23.x: its pin unmarked.
		holder(a3.space, a3, 2000), pin(a3.space, a3.seal),
		// 4. a4 ran (no holder record) on v0.23.x: its pin unmarked.
		pin(a4.space, a4.seal),
		// 5. b squatted an id from before tagged ids.
		holder(old, b, 1000), pin(old, b.seal),
	}
	stmts = append(stmts, def("a_b1", a1.space, b)...)
	stmts = append(stmts, def("a_a3", a3.space, a3)...)
	stmts = append(stmts, def("a_old", old, b)...)
	v023Side(t, path, stmts...)

	s := openSide(t, path)
	// 6. a6's space, pinned by this release before the load: marked, kept.
	if _, err := s.PinSeal(a6.space, a6.seal, "t6", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Before the cleanup nothing tagged was seeded (seedPins at open leaves tagged ids to it).
	want := SpaceSquats{Holders: 2, Schedules: 1, Pins: 3, Kept: 1}
	// Report only first (the first release's mode): the same counts, nothing changed.
	before := sideDump(t, s)
	got, err := s.DropSpaceSquats(false)
	if err != nil {
		t.Fatal(err)
	}
	if got != want || got.Found() != 6 {
		t.Fatalf("reported %+v, want %+v", got, want)
	}
	if after := sideDump(t, s); after != before {
		t.Fatalf("a report changed the side store:\n%s\nthen\n%s", before, after)
	}
	want.Dropped = true
	got, err = s.DropSpaceSquats(true)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("dropped %+v, want %+v", got, want)
	}
	count := func(q string, args ...any) int {
		var n int
		if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pinOf := func(space string) string {
		var seal string
		s.db.QueryRow(`SELECT seal FROM space_seals WHERE space = ?`, space).Scan(&seal)
		return seal
	}
	for _, c := range []struct {
		what string
		n    int
		want int
	}{
		{"b's holder records under tagged ids", count(`SELECT count(*) FROM holders WHERE identity = ? AND space IN (?, ?)`, b.id, a1.space, a2.space), 0},
		{"a3's holder record", count(`SELECT count(*) FROM holders WHERE identity = ?`, a3.id), 1},
		{"b's schedule's results, memory and count", count(`SELECT (SELECT count(*) FROM results WHERE agent = 'a_b1') + (SELECT count(*) FROM memory WHERE agent = 'a_b1') + (SELECT count(*) FROM collect WHERE agent = 'a_b1')`), 0},
		{"a3's schedule's results, memory and count", count(`SELECT (SELECT count(*) FROM results WHERE agent = 'a_a3') + (SELECT count(*) FROM memory WHERE agent = 'a_a3') + (SELECT count(*) FROM collect WHERE agent = 'a_a3')`), 3},
		{"the old id's squat (first use, accepted)", count(`SELECT (SELECT count(*) FROM holders WHERE space = ?) + (SELECT count(*) FROM results WHERE agent = 'a_old')`, old), 2},
	} {
		if c.n != c.want {
			t.Errorf("%s: %d, want %d", c.what, c.n, c.want)
		}
	}
	var state string
	var env []byte
	var version int
	s.db.QueryRow(`SELECT version, env, state FROM definitions WHERE agent = 'a_b1'`).Scan(&version, &env, &state)
	if state != trigger.StateRemoved || len(env) != 0 || version != 1 {
		t.Errorf("b's schedule: version %d, state %q, %d bytes of envelope (want removed, its floor kept)", version, state, len(env))
	}
	if defs, _ := s.Definitions(); len(defs) != 2 {
		t.Errorf("definitions left: %d (a3's and the old id's)", len(defs))
	}
	for space, want := range map[string]string{a1.space: "", a2.space: "", a3.space: a3.seal, a4.space: "", a6.space: a6.seal, old: b.seal} {
		if p := pinOf(space); p != want {
			t.Errorf("pin of %s: %q, want %q", space, p, want)
		}
	}
	if n := count(`SELECT count(*) FROM space_seals WHERE checked = 1 AND space IN (?, ?)`, a3.space, a6.space); n != 2 {
		t.Errorf("the kept and this release's pins: %d marked", n)
	}
	// The owners' next calls pin their own keys (counted); b's records are gone, so seeding can't bring b back.
	for _, p := range []person{a1, a2, a4} {
		if got, err := s.PinSeal(p.space, p.seal, "t-"+p.id, time.Now()); err != nil || got != p.seal {
			t.Errorf("the owner's first call: %q %v", got, err)
		}
	}
	// Again at the next load: nothing left to drop.
	s.Close()
	s = openSide(t, path)
	if got, err := s.DropSpaceSquats(true); err != nil || got != (SpaceSquats{Dropped: true}) {
		t.Fatalf("a second load: %+v %v", got, err)
	}
	s.Close()

	// A rollback to v0.23.x: schema 2, its own inserts and reads as it names them; a squat it lets in under a tagged id
	// (an unmarked pin) is dropped at the next load of this release.
	c := newPerson(t, 7)
	v023Side2 := func(stmts ...string) {
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var v int
		db.QueryRow(`PRAGMA user_version`).Scan(&v)
		if v != 2 {
			t.Fatalf("schema %d: v0.23.x would refuse the file", v)
		}
		for _, q := range stmts {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("v0.23.x's %s: %v", q, err)
			}
		}
		var seal string
		if err := db.QueryRow(`SELECT seal FROM space_seals WHERE space = ?`, a3.space).Scan(&seal); err != nil || seal != a3.seal {
			t.Fatalf("v0.23.x reads a3's pin: %q %v", seal, err)
		}
	}
	v023Side2(pin(c.space, b.seal), holder(c.space, b, 3000))
	s = openSide(t, path)
	if got, err := s.DropSpaceSquats(true); err != nil || got.Pins != 1 || got.Holders != 1 || got.Seeded != 0 || got.Kept != 0 {
		t.Fatalf("after a rollback's squat: %+v %v", got, err)
	}
	if p := pinOf(c.space); p != "" {
		t.Fatalf("the squat's pin stayed: %q", p)
	}
}

// review 2 L2: a squat by holder record alone (b's connection test, no schedule, and the pin it made dropped): at load
// the record goes before the pins are seeded, so seeding doesn't pin b's key again, and b's record no longer names b
// as a holder of the space (what a forget or a collected delete is checked against).
func TestSpaceIDSquatByHolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "side.db")
	a, b := newPerson(t, 1), newPerson(t, 2)
	v023Side(t, path, fmt.Sprintf(`INSERT INTO holders (space, identity, key, seal, at) VALUES ('%s', '%s', '%s', '%s', 1000)`,
		a.space, b.id, b.key, b.seal))
	s := openSide(t, path)
	var n int
	s.db.QueryRow(`SELECT count(*) FROM space_seals`).Scan(&n)
	if n != 0 {
		t.Fatalf("seeded a tagged id at open, before its holders were checked: %d", n)
	}
	got, err := s.DropSpaceSquats(true)
	if err != nil || got != (SpaceSquats{Holders: 1, Dropped: true}) {
		t.Fatalf("%+v %v", got, err)
	}
	if h, err := s.Holder(a.space, b.id); err != nil || h != nil {
		t.Fatalf("b still holds a's space: %+v %v", h, err)
	}
	if p, err := s.PinSeal(a.space, a.seal, "ta", time.Now()); err != nil || p != a.seal {
		t.Fatalf("a's first call: %q %v", p, err)
	}
}

// sideDump is every row of the tables the cleanup touches, in order: two dumps are equal exactly when nothing changed.
func sideDump(t *testing.T, s *Side) string {
	t.Helper()
	var out string
	for _, q := range []string{
		`SELECT space || '|' || identity || '|' || key || '|' || seal || '|' || at FROM holders ORDER BY space, identity`,
		`SELECT space || '|' || seal || '|' || at || '|' || checked FROM space_seals ORDER BY space`,
		`SELECT agent || '|' || version || '|' || state || '|' || hex(env) FROM definitions ORDER BY agent`,
		`SELECT task || '|' || agent FROM results ORDER BY task`,
		`SELECT task || '|' || agent FROM memory ORDER BY task`,
		`SELECT agent || '|' || missed FROM collect ORDER BY agent`,
	} {
		rows, err := s.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			out += line + "\n"
		}
		rows.Close()
		out += "--\n"
	}
	return out
}

// code review L1, confirmed by running: on v0.23.x (a rollback, tagged ids on) a new tagged account's first call pins
// its seal key unmarked, it installs a schedule (a holder record with that key), then rotates its data key (the pin
// moves, still unmarked; the holder record keeps the old key). At the next load the pin must stay: dropping it and
// seeding from the holder record would pin the old key, and every call with the new one would be refused for good.
func TestSpaceIDRotatedOnRollbackKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "side.db")
	a := newPerson(t, 1)
	seal2 := "x25519:seal-rotated"
	v023Side(t, path,
		fmt.Sprintf(`INSERT INTO space_seals (space, seal, at) VALUES ('%s', '%s', 1000)`, a.space, a.seal),
		fmt.Sprintf(`INSERT INTO holders (space, identity, key, seal, at) VALUES ('%s', '%s', '%s', '%s', 2000)`, a.space, a.id, a.key, a.seal),
		// v0.23.x's reseal: the pin moves; checked keeps its default, the holder record its seal.
		fmt.Sprintf(`UPDATE space_seals SET seal = '%s', at = 3000 WHERE space = '%s'`, seal2, a.space))
	s := openSide(t, path)
	for _, drop := range []bool{false, true} {
		got, err := s.DropSpaceSquats(drop)
		if err != nil || got != (SpaceSquats{Kept: 1, Dropped: drop}) {
			t.Fatalf("drop %v: %+v %v", drop, got, err)
		}
	}
	if p, err := s.PinSeal(a.space, seal2, "ta", time.Now()); err != nil || p != seal2 {
		t.Fatalf("the owner's call with the rotated key meets pin %q (%v): locked out", p, err)
	}
	var checked int
	s.db.QueryRow(`SELECT checked FROM space_seals WHERE space = ?`, a.space).Scan(&checked)
	if checked != 1 {
		t.Fatal("the kept pin isn't marked")
	}
}
