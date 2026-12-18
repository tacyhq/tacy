package runauth

import (
	"errors"
	"testing"
	"time"
)

// RunPinStoreTests checks a PinStore (MemPins here, the queue's side file in package queue; open makes an empty one):
// the per-task sandbox design §4's new-pin cap per relay tag, and the reseal that pins nothing.
func RunPinStoreTests(t *testing.T, open func() PinStore) {
	t.Run("ResealNoPin", func(t *testing.T) {
		p := open()
		now := time.Now()
		// A space without a pin: the reseal answers (nil) and pins nothing, so it counts nothing either.
		if err := p.RepinSeal("s_none", "x25519:old", "x25519:new", now); err != nil {
			t.Fatal(err)
		}
		if got, err := p.PinSeal("s_none", "x25519:first", "t1", now); err != nil || got != "x25519:first" {
			t.Fatalf("the next call after a reseal of an unpinned space: %q %v (want its own key pinned)", got, err)
		}
		// A pinned space moves only from its pin.
		if err := p.RepinSeal("s_none", "x25519:other", "x25519:new", now); !errors.Is(err, ErrSealPinned) {
			t.Fatalf("a reseal from a key that isn't pinned: %v", err)
		}
		if err := p.RepinSeal("s_none", "x25519:first", "x25519:new", now); err != nil {
			t.Fatal(err)
		}
		if got, _ := p.PinSeal("s_none", "x25519:first", "", now); got != "x25519:new" {
			t.Fatalf("after the move: %q", got)
		}
	})
	t.Run("CapPerTag", func(t *testing.T) {
		p := open()
		day := time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC)
		for i := range MaxNewPins {
			if _, err := p.PinSeal("s_a"+string(rune('0'+i)), "x25519:k", "t1", day); err != nil {
				t.Fatalf("new space %d: %v", i+1, err)
			}
		}
		if _, err := p.PinSeal("s_a9", "x25519:k", "t1", day); !errors.Is(err, ErrPinCap) {
			t.Fatalf("a fourth new space for one tag: %v", err)
		}
		// Refused, it isn't pinned: another tag's call pins it with its own key.
		if got, err := p.PinSeal("s_a9", "x25519:mine", "t2", day); err != nil || got != "x25519:mine" {
			t.Fatalf("another tag: %q %v", got, err)
		}
		// Spaces already pinned are used with or without a tag, the cap reached or not.
		for _, tag := range []string{"t1", ""} {
			if got, err := p.PinSeal("s_a0", "x25519:k", tag, day); err != nil || got != "x25519:k" {
				t.Fatalf("a pinned space with tag %q: %q %v", tag, got, err)
			}
		}
		// No tag: no new space.
		if _, err := p.PinSeal("s_b", "x25519:k", "", day); !errors.Is(err, ErrPinTag) {
			t.Fatalf("a new space without a tag: %v", err)
		}
		// The next UTC day the same tag (the relay's tag changes with the day anyway) starts again.
		if _, err := p.PinSeal("s_c", "x25519:k", "t1", day.Add(2*time.Hour)); err != nil {
			t.Fatalf("the next day: %v", err)
		}
	})
}
