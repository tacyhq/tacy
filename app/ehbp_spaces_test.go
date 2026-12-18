package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	jsonv2 "encoding/json/v2"

	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpproto "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"

	"github.com/tacyhq/tacy/agentclient"
	"github.com/tacyhq/tacy/runauth"
)

// EHBP v0.7.1's two fixes (ehbp_test.go) at the signed doors the per-task sandbox design changed: a call's first use of a space is now
// counted against the relay's tag (runauth.CheckPin, §4: 3 new spaces a tag a day) and a tagged space id is checked
// against its signer (§5). The routes are registered as main registers them (scheduleRoutes, notifyRoutes,
// connectionRoutes: the task guard, EHBP's middleware, the handler), behind the relay's envelope.
//   - A frame announcing more than it carries is refused before allocation, and a request with no authenticated
//     payload gets the middleware's refusal (plaintext), not a handler's (encrypted, like every handler's answer).
//   - A whole call in a new space followed by a forged frame is refused by the handler's read of the body, before
//     anything is pinned or counted: a person can't spend an account's new spaces, or pin one, with a call whose
//     body fails to authenticate within what the handler reads. The same calls, whole, pin and count. (A handler
//     reads at most its call's size limit, readCall: a call padded to exactly that limit is taken without the
//     frames after it being read. Every byte it acts on authenticated.)

// spaceDoor is the personal VM's signed doors behind the relay and EHBP.
type spaceDoor struct {
	e    *schedEnv
	srv  *httptest.Server
	conn *agentclient.Conn
}

func newSpaceDoor(t *testing.T) *spaceDoor {
	t.Helper()
	e := newSchedEnv(t)
	mux := http.NewServeMux()
	e.s.scheduleRoutes(mux, e.s.id)
	e.s.notifyRoutes(mux, e.s.id)
	e.s.connectionRoutes(mux, e.s.id)
	d := &spaceDoor{e: e, srv: httptest.NewServer(e.s.relayed(mux))}
	t.Cleanup(d.srv.Close)
	var err error
	if d.conn, err = agentclient.New(d.srv.URL, testRelaySeed, e.s.id.MarshalPublicKey()); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *spaceDoor) sender(t *testing.T) ([]byte, *hpke.Sender) {
	t.Helper()
	id := d.e.s.id
	enc, s, err := hpke.NewSender(id.PublicKey(), id.KDF(), id.AEAD(), []byte(ehbpidentity.HPKERequestInfo))
	if err != nil {
		t.Fatal(err)
	}
	return enc, s
}

// post sends body to path inside a signed envelope with the relay's tag, as a signed-in person's tab can; the answer
// is decrypted with s's context when it is encrypted (encrypted: a handler's answer; the middleware's own refusals
// are plaintext).
func (d *spaceDoor) post(t *testing.T, path, tag string, enc []byte, s *hpke.Sender, body []byte) (code int, ans string, encrypted bool) {
	t.Helper()
	req, _ := http.NewRequest("POST", d.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ehbpproto.EncapsulatedKeyHeader, hex.EncodeToString(enc))
	req.Header.Set("X-Agent-User", tag)
	res, err := d.conn.Plain().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	encrypted = res.Header.Get(ehbpproto.ResponseNonceHeader) != ""
	if encrypted {
		secret, err := s.Export(ehbpidentity.ExportLabel, ehbpidentity.ExportLength)
		if err != nil {
			t.Fatal(err)
		}
		if err := ehbpidentity.DecryptResponseWithToken(res, &ehbpidentity.SessionRecoveryToken{ExportedSecret: secret, RequestEnc: enc}); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), encrypted
}

// listCall is a schedules list call in a's space, signed now.
func (d *spaceDoor) listCall(a *runauth.Asker) []byte {
	b, _ := jsonv2.Marshal(d.e.where(a, runauth.ListLabel))
	return b
}

var changedDoors = []string{"/schedules/list", "/schedules/install", "/schedules/results", "/spaces/reseal", "/notify/set", "/connections/list"}

func TestEHBPSpaceDoorsRefuseUnauthenticatedBodies(t *testing.T) {
	d := newSpaceDoor(t)
	tag := "ee" + strings.Repeat("0", 30)
	const bound = 16 << 20
	// What a handler behind these doors answers to a body that isn't its call's JSON (readCall), encrypted as every
	// handler's answer is: an encrypted answer, or this text, means the handler ran.
	const handlerRefusal = "the body must be the call's JSON"
	for _, path := range changedDoors {
		// The control: an authenticated body that isn't the call's JSON reaches the handler, which says so.
		t.Run("an authenticated body that isn't a call"+path, func(t *testing.T) {
			enc, s := d.sender(t)
			if code, ans, encrypted := d.post(t, path, tag, enc, s, sealed(t, s, []byte("x"))); code != 400 || !encrypted || !strings.Contains(ans, handlerRefusal) {
				t.Fatalf("answer %d %.200q (encrypted %v), want the handler's 400, encrypted", code, ans, encrypted)
			}
		})
		t.Run("4GiB"+path, func(t *testing.T) {
			enc, s := d.sender(t)
			body := append(binary.BigEndian.AppendUint32(nil, math.MaxUint32), make([]byte, 16)...)
			runtime.GC()
			before := totalAlloc()
			code, ans, encrypted := d.post(t, path, tag, enc, s, body)
			grew := totalAlloc() - before
			if code != 400 || encrypted || strings.Contains(ans, handlerRefusal) {
				t.Fatalf("answer %d %.200q (encrypted %v), want the middleware's 400, in plaintext", code, ans, encrypted)
			}
			if grew > bound {
				t.Fatalf("%d MiB allocated for a 16-byte frame announcing 4 GiB", grew>>20)
			}
		})
		for name, c := range map[string]struct {
			body func(*hpke.Sender) []byte
			code int
		}{
			"an empty frame, then the end": {func(s *hpke.Sender) []byte { return sealed(t, s, nil) }, 400},
			"a forged first frame":         {func(*hpke.Sender) []byte { return frame(bytes.Repeat([]byte{0x5a}, 64)) }, 422},
		} {
			t.Run(name+path, func(t *testing.T) {
				enc, s := d.sender(t)
				code, ans, encrypted := d.post(t, path, tag, enc, s, c.body(s))
				if code != c.code || encrypted || strings.Contains(ans, handlerRefusal) {
					t.Fatalf("answer %d %.200q (encrypted %v), want the middleware's %d, in plaintext", code, ans, encrypted, c.code)
				}
			})
		}
	}
}

func TestEHBPForgedFrameSpendsNoNewSpace(t *testing.T) {
	d := newSpaceDoor(t)
	tag := "ef" + strings.Repeat("0", 30)
	forged := frame(bytes.Repeat([]byte{0x5a}, 64))
	// More whole calls in new spaces than the tag's day allows, each followed by a forged frame: each refused by the
	// handler, whose read of the body fails.
	var cut []*runauth.Asker
	for i := range 2 * runauth.MaxNewPins {
		a, err := runauth.NewTaggedAsker()
		if err != nil {
			t.Fatal(err)
		}
		cut = append(cut, a)
		enc, s := d.sender(t)
		if code, ans, _ := d.post(t, "/schedules/list", tag, enc, s, append(sealed(t, s, d.listCall(a)), forged...)); code != 400 || !strings.Contains(ans, "the body must be the call's JSON") {
			t.Fatalf("call %d with a forged frame after it: %d %.200q, want the handler's 400 for an unreadable body", i+1, code, ans)
		}
	}
	// The tag's new spaces are all still there: the same number of whole calls pin, and the next one is refused.
	for i := range runauth.MaxNewPins {
		a, _ := runauth.NewTaggedAsker()
		enc, s := d.sender(t)
		if code, ans, _ := d.post(t, "/schedules/list", tag, enc, s, sealed(t, s, d.listCall(a))); code != 200 {
			t.Fatalf("whole call %d in a new space: %d %.200q (the forged calls spent the tag's new spaces)", i+1, code, ans)
		}
	}
	over, _ := runauth.NewTaggedAsker()
	enc, s := d.sender(t)
	if code, ans, _ := d.post(t, "/schedules/list", tag, enc, s, sealed(t, s, d.listCall(over))); code != 429 || !strings.Contains(ans, "too_many_spaces") {
		t.Fatalf("a whole call past the cap: %d %.200q, want 429 too_many_spaces", code, ans)
	}
	// And none of the cut calls' spaces was pinned: another seal key can still take one (with a tag that has room),
	// which a pin made by the cut call would refuse as seal_mismatch; once it has, the cut call's own key is the one
	// refused.
	other := "f0" + strings.Repeat("0", 30)
	moved := *cut[0]
	var err error
	if moved.Seal, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	enc, s = d.sender(t)
	if code, ans, _ := d.post(t, "/schedules/list", other, enc, s, sealed(t, s, d.listCall(&moved))); code != 200 {
		t.Fatalf("the first cut call's space with another seal key, under another tag: %d %.200q (the cut call pinned it)", code, ans)
	}
	enc, s = d.sender(t)
	if code, ans, _ := d.post(t, "/schedules/list", other, enc, s, sealed(t, s, d.listCall(cut[0]))); code != 403 || !strings.Contains(ans, "seal_mismatch") {
		t.Fatalf("the cut call's own key after another pinned the space: %d %.200q, want 403 seal_mismatch", code, ans)
	}
}
