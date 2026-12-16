package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync/atomic"
	"testing"

	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpproto "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"

	"github.com/tacyhq/tacy/agentclient"
	"github.com/tacyhq/tacy/guard"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/relay"
)

// EHBP's two server flaws that upstream fixed in encrypted-http-body-protocol v0.7.0 (its security audit under
// conformance/, "Findings with executable detection"), tested through agentd's own door. The
// relay's envelope carries an inner request whose EHBP header and body a signed-in person's browser makes, so every
// byte these tests send is one such a person can send:
//   - a frame's length prefix, not authenticated, was allocated whole before anything was read (up to 4 GiB a
//     request: one person could exhaust or crash the VM for everyone);
//   - the handler behind the middleware ran after one frame authenticated, even a frame with no payload.
//
// Both tests fail with v0.3.2 (TestEHBPFrameLengthRefusedBeforeAllocation: the announced 60 or 64 MiB allocated per
// request; TestEHBPHandlerWaitsForAuthenticatedPayload: the handler runs on the first three requests below).

// ehbpDoor is agentd's front door (POST /v and the relay) with /run and /tasks wired as main wires them (the guard,
// EHBP's middleware, the handler), each handler counted.
type ehbpDoor struct {
	srv   *httptest.Server
	conn  *agentclient.Conn
	id    *ehbpidentity.Identity
	fm    *fakeModel
	calls map[string]*atomic.Int32
}

func newEHBPDoor(t *testing.T) *ehbpDoor {
	t.Helper()
	id, err := ehbpidentity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return newEHBPDoorWith(t, id)
}

// newEHBPDoorWith is newEHBPDoor with agentd's key id, and POST /probe (behind the task calls' guard and EHBP's
// middleware) answering the sha256 and length of the body it read.
func newEHBPDoorWith(t *testing.T, id *ehbpidentity.Identity) *ehbpDoor {
	t.Helper()
	a, fm, _ := newTestAgent(t, textSSE("an answer"))
	s := newTestServer(t, a, id, defaultLimits)
	d := &ehbpDoor{id: id, fm: fm, calls: map[string]*atomic.Int32{"/run": {}, "/tasks": {}, "/probe": {}}}
	counted := func(path string, h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d.calls[path].Add(1)
			h(w, r)
		})
	}
	mux := http.NewServeMux()
	mux.Handle("POST /run", s.guard(id.Middleware()(counted("/run", s.run))))
	mux.Handle("POST /tasks", s.taskGuard(true, true, id.Middleware()(counted("/tasks", s.taskStart))))
	mux.Handle("POST /probe", s.taskGuard(false, false, id.Middleware()(counted("/probe", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			fail(w, 400, "read")
			return
		}
		writeJSON(w, 200, map[string]any{"sha256": fmt.Sprintf("%x", sha256.Sum256(b)), "len": len(b)})
	}))))
	d.srv = httptest.NewServer(s.relayed(mux))
	t.Cleanup(d.srv.Close)
	var err error
	if d.conn, err = agentclient.New(d.srv.URL, testRelaySeed, id.MarshalPublicKey()); err != nil {
		t.Fatal(err)
	}
	return d
}

// sender is a browser's HPKE context to agentd's key: enc goes in the header, each frame is one Seal.
func (d *ehbpDoor) sender(t *testing.T) ([]byte, *hpke.Sender) {
	t.Helper()
	enc, s, err := hpke.NewSender(d.id.PublicKey(), d.id.KDF(), d.id.AEAD(), []byte(ehbpidentity.HPKERequestInfo))
	if err != nil {
		t.Fatal(err)
	}
	return enc, s
}

// frame is EHBP's framing: a 4-byte big-endian length, then that many bytes.
func frame(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

func sealed(t *testing.T, s *hpke.Sender, plain []byte) []byte {
	t.Helper()
	ct, err := s.Seal(nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	return frame(ct)
}

// send posts body to path inside a signed envelope, with enc as its EHBP key and the headers the relay forwards for a
// browser's run or task: what reaches agentd when a signed-in person's tab sends these bytes.
func (d *ehbpDoor) send(path string, enc, body []byte) (int, error) {
	code, _, err := d.sendRead(path, enc, nil, body)
	return code, err
}

// sendRead is send with the answer's body, decrypted with s's context when it is encrypted.
func (d *ehbpDoor) sendRead(path string, enc []byte, s *hpke.Sender, body []byte) (int, []byte, error) {
	var tok *ehbpidentity.SessionRecoveryToken
	if s != nil {
		secret, err := s.Export(ehbpidentity.ExportLabel, ehbpidentity.ExportLength)
		if err != nil {
			return 0, nil, err
		}
		tok = &ehbpidentity.SessionRecoveryToken{ExportedSecret: secret, RequestEnc: enc}
	}
	return d.sendToken(path, enc, tok, body)
}

// sendToken is sendRead with the request's session token (the browser's, for its own requests).
func (d *ehbpDoor) sendToken(path string, enc []byte, tok *ehbpidentity.SessionRecoveryToken, body []byte) (int, []byte, error) {
	req, _ := http.NewRequest("POST", d.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ehbpproto.EncapsulatedKeyHeader, hex.EncodeToString(enc))
	req.Header.Set(ModelHeader, proto.DefaultModel)
	if path == "/tasks" { // a task needs the relay's user tag; a run without one is a run with no account (as TestRunOverEHBP's)
		req.Header.Set("X-Agent-User", "0123456789abcdef0123456789abcdef")
	}
	res, err := d.conn.Plain().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	if tok != nil && res.Header.Get(ehbpproto.ResponseNonceHeader) != "" {
		if err := ehbpidentity.DecryptResponseWithToken(res, tok); err != nil {
			return 0, nil, err
		}
	}
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, b, err
}

func totalAlloc() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc
}

// A frame whose length prefix is past EHBP's 64 MiB limit is refused before anything is allocated for it, and one
// under the limit costs memory as its bytes arrive, not as its prefix says: inside an envelope (/run, /tasks) and at
// the outer layer (POST /v, which decrypts before the envelope's signature is checked).
func TestEHBPFrameLengthRefusedBeforeAllocation(t *testing.T) {
	d := newEHBPDoor(t)
	const bound = 16 << 20 // what a whole request through the relay and both EHBP layers may allocate here
	for _, c := range []struct {
		name     string
		announce uint32
		sent     int
	}{
		{"4GiB", math.MaxUint32, 16},
		{"64MiB+1", 64<<20 + 1, 16},
		{"60MiB-announced-1KiB-sent", 60 << 20, 1 << 10},
	} {
		body := append(binary.BigEndian.AppendUint32(nil, c.announce), make([]byte, c.sent)...)
		for _, path := range []string{"/run", "/tasks"} {
			t.Run(c.name+path, func(t *testing.T) {
				enc, _ := d.sender(t)
				calls := d.calls[path].Load()
				runtime.GC()
				before := totalAlloc()
				code, err := d.send(path, enc, body)
				grew := totalAlloc() - before
				if err != nil || code != 400 {
					t.Fatalf("answer: %d %v, want 400", code, err)
				}
				if grew > bound {
					t.Fatalf("%d MiB allocated for a %d-byte frame announcing %d bytes", grew>>20, c.sent, c.announce)
				}
				if d.calls[path].Load() != calls {
					t.Fatal("the handler ran")
				}
			})
		}
		t.Run(c.name+"/v", func(t *testing.T) { // the outer layer: no envelope needed to reach the decryption
			enc, _ := d.sender(t)
			req, _ := http.NewRequest("POST", d.srv.URL+relay.Path, bytes.NewReader(body))
			req.Header.Set(ehbpproto.EncapsulatedKeyHeader, hex.EncodeToString(enc))
			runtime.GC()
			before := totalAlloc()
			res, err := http.DefaultClient.Do(req)
			grew := totalAlloc() - before
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 400 {
				t.Fatalf("answer %d, want 400", res.StatusCode)
			}
			if grew > bound {
				t.Fatalf("%d MiB allocated for a %d-byte frame announcing %d bytes", grew>>20, c.sent, c.announce)
			}
		})
	}
}

// The handler behind EHBP's middleware runs only once a frame with payload has authenticated: never for a request
// of empty frames, an empty frame and then the end, an empty frame and then a forged one, a forged or cut first
// frame. A forged frame after a whole request reaches the handler (frames are released one at a time, by design),
// but its read of the body fails, so nothing runs: agentd's handlers read the body to its end before acting.
func TestEHBPHandlerWaitsForAuthenticatedPayload(t *testing.T) {
	forged := frame(bytes.Repeat([]byte{0x5a}, 64))
	for _, c := range []struct {
		name string
		body func(t *testing.T, s *hpke.Sender) []byte
		code int
	}{
		{"zero-length frames only", func(*testing.T, *hpke.Sender) []byte { return make([]byte, 4*1000) }, 400},
		{"an empty frame, then the end", func(t *testing.T, s *hpke.Sender) []byte { return sealed(t, s, nil) }, 400},
		{"an empty frame, then a forged one", func(t *testing.T, s *hpke.Sender) []byte {
			return append(sealed(t, s, nil), forged...)
		}, 400},
		{"a forged first frame", func(*testing.T, *hpke.Sender) []byte { return forged }, 422},
		{"a first frame cut short", func(*testing.T, *hpke.Sender) []byte {
			return append(binary.BigEndian.AppendUint32(nil, 1000), make([]byte, 10)...)
		}, 400},
	} {
		for _, path := range []string{"/run", "/tasks"} {
			t.Run(c.name+path, func(t *testing.T) {
				d := newEHBPDoor(t)
				enc, s := d.sender(t)
				code, err := d.send(path, enc, c.body(t, s))
				if err != nil || code != c.code {
					t.Fatalf("answer: %d %v, want %d", code, err, c.code)
				}
				if n := d.calls[path].Load(); n != 0 {
					t.Fatalf("the handler ran %d time(s) before any payload authenticated", n)
				}
			})
		}
	}

	// A run as a browser makes it: its space and the person's signature (agentclient's Asker, as conn.Run does).
	runBody := func(t *testing.T, d *ehbpDoor) []byte {
		req := proto.RunRequest{Model: proto.DefaultModel, Permissions: guard.AllowAll(), Messages: []proto.Message{{Role: "user", Content: "hello"}}}
		if err := d.conn.Asker.Authorize(&req, d.id.MarshalPublicKey()); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(req)
		return b
	}
	t.Run("a forged frame after a whole request", func(t *testing.T) {
		d := newEHBPDoor(t)
		run := runBody(t, d)
		enc, s := d.sender(t)
		code, err := d.send("/run", enc, append(sealed(t, s, run), forged...))
		if err == nil && code < 400 {
			t.Fatalf("answer %d: the request was taken", code)
		}
		d.fm.mu.Lock()
		defer d.fm.mu.Unlock()
		if len(d.fm.requests) != 0 {
			t.Fatal("the run reached the model")
		}
	})
	// The control: the same request, whole, reaches the handler and runs.
	t.Run("a whole request", func(t *testing.T) {
		d := newEHBPDoor(t)
		run := runBody(t, d)
		enc, s := d.sender(t)
		code, b, err := d.sendRead("/run", enc, s, sealed(t, s, run))
		if err != nil || code != 200 || d.calls["/run"].Load() != 1 {
			t.Fatalf("answer %d %v %.200q, %d call(s)", code, err, b, d.calls["/run"].Load())
		}
	})
}

// Requests the browser's own EHBP client made (testdata/ehbp-browser-requests.json: npm ehbp, the version the chat
// ships, to a test-only identity) are taken by this build's middleware through agentd's door, and each answer opens
// with that request's session token as the browser holds it. The other direction, the browser's client reading
// this build's answers, needs the package under node: the platform repo's jscheck/interop_test.go (check.sh).
func TestEHBPBrowserRequests(t *testing.T) {
	b, err := os.ReadFile("testdata/ehbp-browser-requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		EHBP     string          `json:"ehbp"`
		Identity json.RawMessage `json:"identity"`
		Requests []struct {
			Name, Enc, Body string
			PlaintextSHA256 string `json:"plaintext_sha256"`
			PlaintextLen    int    `json:"plaintext_len"`
			ExportedSecret  string `json:"exported_secret"`
			RequestEnc      string `json:"request_enc"`
		}
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	id, err := ehbpidentity.Import(v.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if v.EHBP == "" || len(v.Requests) != 3 {
		t.Fatalf("vectors: ehbp %q, %d requests", v.EHBP, len(v.Requests))
	}
	d := newEHBPDoorWith(t, id)
	for _, r := range v.Requests {
		t.Run(r.Name, func(t *testing.T) {
			enc, _ := hex.DecodeString(r.Enc)
			body, _ := base64.StdEncoding.DecodeString(r.Body)
			secret, _ := hex.DecodeString(r.ExportedSecret)
			renc, _ := hex.DecodeString(r.RequestEnc)
			code, ans, err := d.sendToken("/probe", enc, &ehbpidentity.SessionRecoveryToken{ExportedSecret: secret, RequestEnc: renc}, body)
			if err != nil || code != 200 {
				t.Fatalf("answer %d %v %.200q", code, err, ans)
			}
			var got struct {
				SHA256 string
				Len    int
			}
			if err := json.Unmarshal(ans, &got); err != nil || got.SHA256 != r.PlaintextSHA256 || got.Len != r.PlaintextLen {
				t.Fatalf("the handler read %+v (%v), the browser sent %d bytes %s", got, err, r.PlaintextLen, r.PlaintextSHA256)
			}
		})
	}
}
