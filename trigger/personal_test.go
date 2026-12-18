package trigger

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/tacyhq/tacy/identity"
)

// go-live review v0.24.0 M1: a HolderDirectory whose Check refuses a holder's key (agentd: a tagged space id that
// isn't made from it) answers that holder as none. A definition it signed then stops firing at the next tick and
// doesn't load after a restart, while the store keeps it as it was (active, not removed): deleting is the cleanup at
// load's decision. Accepted again, it loads and fires as before.
func TestHolderDirectoryCheckSkipsRefusedHolder(t *testing.T) {
	w := newWorld(t)
	holders := &MemHolders{}
	for _, h := range []struct {
		id string
		k  ed25519.PrivateKey
	}{{w.author, w.authorK}, {w.sponsor, w.sponsorK}} {
		if err := holders.PutHolder(Holder{Space: w.space, Identity: h.id, Key: identity.KeyString(h.k.Public().(ed25519.PublicKey)),
			Seal: testSeal, At: w.now}); err != nil {
			t.Fatal(err)
		}
	}
	refuse := false
	var asked []string
	dir := &HolderDirectory{Firm: firm, Store: holders, Check: func(space string, key []byte) error {
		asked = append(asked, space)
		if refuse && space == w.space {
			return errors.New("not this space's key")
		}
		return nil
	}}
	engine := func() *Engine {
		return New(Config{Firm: firm, Dir: dir, Store: w.store, IDKey: []byte("id key"), Now: w.clock,
			Trusted: func() (time.Time, bool) { w.mu.Lock(); defer w.mu.Unlock(); return w.trusted, w.fresh }})
	}
	w.e = engine()
	if _, err := w.install(w.def(1), w.authorK, w.sponsorK); err != nil {
		t.Fatal(err)
	}
	if len(asked) == 0 {
		t.Fatal("Check wasn't asked")
	}
	if f := w.tick(time.Date(2026, 10, 18, 13, 0, 30, 0, time.UTC)); len(f) != 1 {
		t.Fatalf("accepted: %d fires", len(f))
	}

	refuse = true
	if _, err := dir.Key(firm, w.space, w.author); !errors.Is(err, identity.ErrNotHolder) {
		t.Fatalf("a refused holder's key: %v", err)
	}
	if f := w.tick(time.Date(2026, 10, 18, 14, 0, 30, 0, time.UTC)); len(f) != 0 {
		t.Fatalf("a refused holder's schedule fired: %+v", f)
	}
	stored := func() []Stored {
		s, err := w.store.Definitions()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := stored(); len(s) != 1 || s[0].State != StateActive {
		t.Fatalf("the store after a skipped tick: %+v", s)
	}
	w.e = engine() // a restart
	if n, err := w.e.Load(); err != nil || n != 0 || w.e.Get(w.agent) != nil {
		t.Fatalf("a refused holder's definition loaded: %d %v", n, err)
	}
	if f := w.tick(time.Date(2026, 10, 18, 15, 0, 30, 0, time.UTC)); len(f) != 0 {
		t.Fatalf("fired after the restart: %+v", f)
	}
	if s := stored(); len(s) != 1 || s[0].State != StateActive {
		t.Fatalf("the store after the restart: %+v", s)
	}

	refuse = false // nothing was deleted: accepted again, it loads and fires
	w.e = engine()
	if n, err := w.e.Load(); err != nil || n != 1 {
		t.Fatalf("accepted again: %d %v", n, err)
	}
	if f := w.tick(time.Date(2026, 10, 18, 16, 0, 30, 0, time.UTC)); len(f) != 1 {
		t.Fatalf("accepted again: %d fires", len(f))
	}
}
