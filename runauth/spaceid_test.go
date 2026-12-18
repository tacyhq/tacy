package runauth

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tacyhq/tacy/proto"
)

// The chat's golden vectors for tagged space ids (the chat app's test/golden/v2-space-id.json, made with node:crypto
// and BigInt alone; copied here): each identity key makes its id, which reads as tagged; a tag-prefixed id no vector's
// key makes, and ids without the tag, are told apart.
func TestSpaceIDVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/v2-space-id.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Constants struct {
			Labels struct {
				SpaceID string `json:"spaceId"`
			} `json:"labels"`
			Tag string `json:"tag"`
		} `json:"constants"`
		Vectors []struct {
			Seed        string `json:"seed"`
			IdentityKey string `json:"identity_key"`
			Space       string `json:"space"`
		} `json:"vectors"`
		Other    string   `json:"other"`
		Untagged []string `json:"untagged"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Constants.Labels.SpaceID != SpaceIDLabel || v.Constants.Tag != SpaceIDTag || len(v.Vectors) < 2 {
		t.Fatalf("constants %+v", v.Constants)
	}
	for _, x := range v.Vectors {
		if got := EdString(edkey(x.Seed).Public().(ed25519.PublicKey)); got != x.IdentityKey {
			t.Fatalf("seed %s: key %s, vectors %s", x.Seed, got, x.IdentityKey)
		}
		id, err := SpaceIDFor(x.IdentityKey)
		if err != nil || id != x.Space || !TaggedSpace(id) || !IsID(id, "s") {
			t.Fatalf("%s: %q %v, want %s", x.IdentityKey, id, err, x.Space)
		}
		if id == v.Other {
			t.Fatal("the other id is a vector's")
		}
	}
	if !TaggedSpace(v.Other) {
		t.Fatalf("%s isn't tagged", v.Other)
	}
	for _, id := range v.Untagged {
		if !IsID(id, "s") || TaggedSpace(id) {
			t.Fatalf("%s: canonical %v, tagged %v", id, IsID(id, "s"), TaggedSpace(id))
		}
	}
	for _, bad := range []string{"", "ed25519:", "x25519:" + v.Vectors[0].IdentityKey[8:], v.Vectors[0].IdentityKey + "="} {
		if _, err := SpaceIDFor(bad); err == nil {
			t.Fatalf("SpaceIDFor(%q) took it", bad)
		}
	}
}

// Random space ids never begin with the tag (NewID draws again; about 6 of 200,000 draws would), and neither do the
// tools' derived ones; a tagged asker's id is its identity's.
func TestRandomSpaceIDsUntagged(t *testing.T) {
	for range 200_000 {
		if id := NewID("s"); TaggedSpace(id) || !IsID(id, "s") {
			t.Fatalf("NewID: %s", id)
		}
	}
	for range 2000 {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		if id := SpaceFor(k.PublicKey()); TaggedSpace(id) || !IsID(id, "s") {
			t.Fatalf("SpaceFor: %s", id)
		}
	}
	a, err := NewTaggedAsker()
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := SpaceIDFor(EdString(a.Key.Public().(ed25519.PublicKey))); id != a.Space || !TaggedSpace(a.Space) {
		t.Fatalf("tagged asker %s, its key makes %s", a.Space, id)
	}
}

// squatter is b asking in owner's space with b's own seal key and identity (b proves *a* seal key for the id: any key
// can make a space proof).
func squatter(owner, b *Asker) *Asker {
	return &Asker{Space: owner.Space, Seal: b.Seal, Identity: b.Identity, Key: b.Key}
}

// the per-task sandbox design §5: on the shared VM, a tagged space id that isn't the signer's own is refused by every check a signed
// request goes through, before any pin is read or made: a run, a search, pictures, every schedule, notification and
// connection call, and the reseal (review 1 M1's door). The owner passes each; an untagged id passes for anyone (the
// first-use pin decides, CheckPin).
func TestTaggedSpaceEveryCall(t *testing.T) {
	vm, _ := ecdh.X25519().GenerateKey(rand.Reader)
	vmPub := vm.PublicKey().Bytes()
	now := time.Now()
	owner, _ := NewTaggedAsker()
	b, _ := NewAsker()
	old, _ := NewAsker() // an id made before tagged ids
	for name, check := range everyCheck(t, vm, vmPub, now) {
		if _, err := check(owner); err != nil {
			t.Errorf("%s: the owner: %v", name, err)
		}
		if _, err := check(squatter(owner, b)); !errors.Is(err, ErrSpaceIDMismatch) {
			t.Errorf("%s: another identity in the owner's tagged space: %v", name, err)
		}
		if who, err := check(squatter(old, b)); err != nil || who.Space != old.Space {
			t.Errorf("%s: an untagged id: %+v %v", name, who, err)
		}
	}
	// The refusal says why (the doors answer space_id_mismatch).
	if !strings.HasPrefix(ErrSpaceIDMismatch.Error(), "space_id_mismatch") {
		t.Fatal(ErrSpaceIDMismatch)
	}
}

// On a firm's VM (agentd without -personal-spaces) tagged ids aren't checked: firm space ids are random, and a firm
// space's policy and the firm's key log decide there.
func TestTaggedSpaceFirmVM(t *testing.T) {
	SetFirmVM(true)
	t.Cleanup(func() { SetFirmVM(false) })
	vm, _ := ecdh.X25519().GenerateKey(rand.Reader)
	owner, _ := NewTaggedAsker()
	b, _ := NewAsker()
	for name, check := range everyCheck(t, vm, vm.PublicKey().Bytes(), time.Now()) {
		if who, err := check(squatter(owner, b)); err != nil || who.Identity != b.Identity {
			t.Errorf("%s on a firm's VM: %+v %v", name, who, err)
		}
	}
}

// everyCheck is each runauth check a signed request reaches agentd through, as a function of the asker.
func everyCheck(t *testing.T, vm *ecdh.PrivateKey, vmPub []byte, now time.Time) map[string]func(*Asker) (Who, error) {
	t.Helper()
	checks := map[string]func(*Asker) (Who, error){
		"run": func(a *Asker) (Who, error) {
			r := proto.RunRequest{Messages: []proto.Message{{Role: "user", Content: "hi"}}}
			if err := a.Authorize(&r, vmPub); err != nil {
				t.Fatal(err)
			}
			return Check(vm, &r, now)
		},
		"search": func(a *Asker) (Who, error) {
			r := proto.SearchRequest{Query: "q", Decision: proto.SearchOnce}
			if err := a.AuthorizeSearch(&r, vmPub); err != nil {
				t.Fatal(err)
			}
			return CheckSearch(vm, &r, now)
		},
		"pictures": func(a *Asker) (Who, error) {
			r := proto.PicturesRequest{Ticket: "t"}
			if err := a.AuthorizePictures(&r, vmPub); err != nil {
				t.Fatal(err)
			}
			return CheckPictures(vm, &r, now)
		},
		"reseal": func(a *Asker) (Who, error) {
			next, _ := ecdh.X25519().GenerateKey(rand.Reader)
			w, oldSeal, oldProof, err := a.Reseal(next, vmPub)
			if err != nil {
				t.Fatal(err)
			}
			return CheckReseal(vm, &w, oldSeal, oldProof, now)
		},
	}
	for _, label := range []string{InstallLabel, ListLabel, StopLabel, RemoveLabel, ResultsLabel, ResultLabel, ResultsDeleteLabel,
		NotifyLabel, ConnListLabel, ConnPutLabel, ConnTestLabel, ConnRemoveLabel} {
		checks[label] = func(a *Asker) (Who, error) {
			w, err := a.Call(label, vmPub, "item")
			if err != nil {
				t.Fatal(err)
			}
			return CheckCall(vm, label, &w, now, "item")
		}
	}
	return checks
}

func TestMemPinsContract(t *testing.T) {
	RunPinStoreTests(t, func() PinStore { return &MemPins{} })
}
