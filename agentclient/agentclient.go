// Package agentclient talks to an agent VM: fetch and verify its attestation, then send EHBP-encrypted /run
// requests to the attested key and read the decrypted event stream.
package agentclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	ehbpclient "github.com/tinfoilsh/encrypted-http-body-protocol/client"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"

	"github.com/tacyhq/tacy/guard"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/relay"
	"github.com/tacyhq/tacy/runauth"
	"github.com/tacyhq/tacy/verifier"
)

var plain = &http.Client{Timeout: 30 * time.Second}

// Attest fetches /attest with a fresh nonce and returns the response, its raw bytes and the nonce.
func Attest(ctx context.Context, base string) (*proto.Attestation, []byte, []byte, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(base, "/")+"/attest?nonce="+hex.EncodeToString(nonce), nil)
	res, err := plain.Do(req)
	if err != nil {
		return nil, nil, nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, nil, nil, err
	}
	if res.StatusCode != 200 {
		return nil, nil, nil, fmt.Errorf("attest: HTTP %d", res.StatusCode)
	}
	var a proto.Attestation
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, nil, nil, fmt.Errorf("attest: %w", err)
	}
	return &a, raw, nonce, nil
}

// Conn sends encrypted requests to one verified agent VM boot.
type Conn struct {
	Base string
	// Relay sends every call as a signed envelope (POST /v); its Sent hook sees what the gateway would.
	Relay *relay.Transport
	// User is the opaque per-user tag sent as X-Agent-User (fairness only); "" sends none.
	User string
	// Model, when set, is sent as X-Agent-Model instead of the request's model (tests: the VM must refuse it).
	Model string
	// Temporary marks every task this connection starts as a temporary chat's (the start's "temporary"): the VM
	// deletes it an hour after nobody follows it.
	Temporary bool
	// Kind and PriceModel, when set, are sent as X-Agent-Kind and X-Agent-Price-Model with a run or a task start: what
	// the relay prices it at (v0.16.0; guard/charge.go). The VM refuses a start whose body doesn't match them.
	Kind, PriceModel string
	// Asker fills each request's space and identity (keys v2 spaces and identities; runauth) unless the request names a space
	// already (tests that send their own). New makes a fresh one: a personal space and identity of this connection.
	Asker *runauth.Asker
	key   []byte
	http  *http.Client

	mu      sync.Mutex
	secrets map[string]string // task -> its run secret (StartTask): status, events and cancel carry a MAC with it
	boots   map[string]string // task -> the queue's boot its last state said (Task.Boot): sent back with each call
}

// TaskBoot is the queue boot this connection last saw for task id ("" when none).
func (c *Conn) TaskBoot(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.boots[id]
}

// SetTaskBoot sets the queue boot sent with task id's calls (a tab that saw it on another connection).
func (c *Conn) SetTaskBoot(id, boot string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.boots == nil {
		c.boots = map[string]string{}
	}
	c.boots[id] = boot
}

// TaskSecret is the run secret this connection started task id with ("" when it didn't).
func (c *Conn) TaskSecret(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.secrets[id]
}

// SetTaskSecret lets this connection follow, see and cancel a task another connection started (its run secret).
func (c *Conn) SetTaskSecret(id, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.secrets == nil {
		c.secrets = map[string]string{}
	}
	c.secrets[id] = secret
}

// ref is a task call's body: the task, its MAC for op (guard.TaskMAC with the task's run secret; none when this
// connection doesn't have it, which the VM refuses), and extra members.
func (c *Conn) ref(op, id string, extra map[string]any) map[string]any {
	m := map[string]any{"task": id}
	if s := c.TaskSecret(id); s != "" {
		m["mac"] = guard.TaskMAC(s, op, id)
	}
	if b := c.TaskBoot(id); b != "" {
		m["boot"] = b
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// Key is the VM key requests are encrypted to (the attested EHBP key).
func (c *Conn) Key() []byte { return c.key }

// authorize fills req's where and who (Asker) unless it names a space already.
func (c *Conn) authorize(req *proto.RunRequest) error {
	if req.Space != "" || c.Asker == nil {
		return nil
	}
	return c.Asker.Authorize(req, c.key)
}

// New makes a connection that encrypts to key (which must come from a verified attestation) and sends every call
// as the relay does: in a POST /v envelope signed with relayKey (the relay-auth signing key, a base64 Ed25519 seed;
// ../relay), encrypted to the same key. The request's own body is EHBP-encrypted to key inside it, as a browser's.
func New(base, relayKey string, key []byte) (*Conn, error) {
	id, err := ehbpidentity.FromPublicKeyBytes(key)
	if err != nil {
		return nil, err
	}
	rk, err := relay.ParseKey(relayKey)
	if err != nil {
		return nil, err
	}
	rt := &relay.Transport{VMKey: key, Key: rk}
	tr, err := ehbpclient.NewTransportWithIdentity(id, ehbpclient.WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		return nil, err
	}
	a, err := runauth.NewAsker()
	if err != nil {
		return nil, err
	}
	return &Conn{Base: strings.TrimSuffix(base, "/"), Relay: rt, Asker: a, key: key, http: &http.Client{Transport: tr}}, nil
}

// Rekey points c at another attested agentd key, keeping its user, asker (space and identity) and relay key: what a
// client does after agentd restarted with a new key (test tools: cmd/e2e after its own kills; a browser verifies
// again on the key mismatch).
func (c *Conn) Rekey(key []byte) error {
	id, err := ehbpidentity.FromPublicKeyBytes(key)
	if err != nil {
		return err
	}
	rt := &relay.Transport{VMKey: key, Key: c.Relay.Key, Base: c.Relay.Base, Now: c.Relay.Now, Sent: c.Relay.Sent}
	tr, err := ehbpclient.NewTransportWithIdentity(id, ehbpclient.WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		return err
	}
	c.Relay, c.key, c.http = rt, key, &http.Client{Transport: tr}
	return nil
}

// Plain is a client for the relay's own plaintext calls (GET /tasks/open, POST /schedules/handoff …): each in a
// signed envelope like the encrypted ones, its body not encrypted inside.
func (c *Conn) Plain() *http.Client { return &http.Client{Transport: c.Relay} }

// Connect attests, verifies and returns a connection to the attested key.
func Connect(ctx context.Context, base, relayKey string, p verifier.Policy) (*Conn, *verifier.Result, error) {
	a, _, nonce, err := Attest(ctx, base)
	if err != nil {
		return nil, nil, err
	}
	res, err := verifier.Verify(ctx, a, nonce, p)
	if err != nil {
		return nil, res, err
	}
	c, err := New(base, relayKey, res.HPKEPublicKey)
	return c, res, err
}

// Run posts req and calls on for each event until [DONE]. The request and every event are EHBP-encrypted.
func (c *Conn) Run(ctx context.Context, req proto.RunRequest, on func(proto.Event)) error {
	if req.Model == "" {
		req.Model = proto.DefaultModel
	}
	if err := c.authorize(&req); err != nil {
		return err
	}
	body, _ := json.Marshal(req)
	r, _ := http.NewRequestWithContext(ctx, "POST", c.Base+"/run", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Agent-Model", req.Model)
	if c.Model != "" {
		r.Header.Set("X-Agent-Model", c.Model)
	}
	c.chargeHeaders(r)
	if c.User != "" {
		r.Header.Set("X-Agent-User", c.User)
	}
	res, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2000))
		return fmt.Errorf("run: HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(b)))
	}
	on = observed("", on)
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		if data == "[DONE]" {
			return nil
		}
		var e proto.Event
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return fmt.Errorf("bad event: %w", err)
		}
		on(e)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("stream ended without [DONE]")
}

// Search sends one web search (POST /search, the plain chat's: agentd app/search.go) and calls on for each event
// until [DONE].
func (c *Conn) Search(ctx context.Context, req proto.SearchRequest, on func(proto.Event)) error {
	if req.Space == "" && c.Asker != nil { // where and who, as for a run (v0.10.0)
		if err := c.Asker.AuthorizeSearch(&req, c.key); err != nil {
			return err
		}
	}
	return c.stream(ctx, "/search", req, on)
}

// Pictures asks for an answer's held-back card photos (POST /pictures, v0.8.20) and calls on for each event until
// [DONE].
func (c *Conn) Pictures(ctx context.Context, req proto.PicturesRequest, on func(proto.Event)) error {
	if req.Space == "" && c.Asker != nil { // where and who, as for a run (v0.10.0)
		if err := c.Asker.AuthorizePictures(&req, c.key); err != nil {
			return err
		}
	}
	return c.stream(ctx, "/pictures", req, on)
}

func (c *Conn) stream(ctx context.Context, path string, req any, on func(proto.Event)) error {
	body, _ := json.Marshal(req)
	r, _ := http.NewRequestWithContext(ctx, "POST", c.Base+path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if c.User != "" {
		r.Header.Set("X-Agent-User", c.User)
	}
	res, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2000))
		return fmt.Errorf("%s: HTTP %d: %s", strings.TrimPrefix(path, "/"), res.StatusCode, strings.TrimSpace(string(b)))
	}
	on = observed("", on)
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		if data == "[DONE]" {
			return nil
		}
		var e proto.Event
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return fmt.Errorf("bad event: %w", err)
		}
		on(e)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("stream ended without [DONE]")
}

// ---- the task API (docs/27; agentd's app/tasks.go) ----------------------------------------------------------

// Task is a task's state as POST /tasks and /tasks/status answer it.
type Task struct {
	Task     string `json:"task"`
	State    string `json:"state"`
	Sub      string `json:"sub,omitempty"`
	Attempt  int    `json:"attempt"`
	Events   int    `json:"events"`
	Held     int    `json:"held,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	Existing bool   `json:"existing,omitempty"`
	// Boot is the queue's boot (app/tasks.go): a later call on the task sends it back, so the VM can tell a task lost
	// to a restart (404 task_unknown_after_restart) from one that never was.
	Boot string `json:"boot,omitempty"`
	// Billing is what the VM told the relay in plaintext headers on this call (app/tasks.go): not in the body.
	Billing TaskBilling `json:"-"`
}

// TaskBilling is the VM's plaintext billing witness for the relay: the task's opaque bill id (X-Agent-Bill), whether
// a start made a new task (X-Agent-Task: new | existing), and whether a cancel may be refunded (X-Agent-Refundable).
type TaskBilling struct {
	Bill       string
	Start      string
	Refundable bool
	// Priced: the start's answer says the VM checked the pricing headers (X-Agent-Priced: 1, v0.16.0).
	Priced bool
}

// chargeHeaders adds what the relay prices a start at (Kind, PriceModel), when set.
func (c *Conn) chargeHeaders(r *http.Request) {
	if c.Kind != "" {
		r.Header.Set("X-Agent-Kind", c.Kind)
	}
	if c.PriceModel != "" {
		r.Header.Set("X-Agent-Price-Model", c.PriceModel)
	}
}

// Observe, when set, sees every event a run, a search, a pictures request or a task's event stream delivers, before
// the caller's callback: task and seq name a task's event (a task followed again from an earlier seq repeats them),
// "" and 0 anything else. Test tools that spend production inference set it to count what they spent
// (internal/testspend); set it before the first request.
var Observe func(task string, seq int, e proto.Event)

// observed wraps on with Observe (as it is now) for a stream that isn't a task's.
func observed(task string, on func(proto.Event)) func(proto.Event) {
	obs := Observe
	if obs == nil {
		return on
	}
	return func(e proto.Event) {
		obs(task, 0, e)
		on(e)
	}
}

// post sends one EHBP-encrypted task call and returns the decrypted response.
func (c *Conn) post(ctx context.Context, path, model string, v any) (*http.Response, error) {
	body, _ := json.Marshal(v)
	r, _ := http.NewRequestWithContext(ctx, "POST", c.Base+path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if model != "" {
		r.Header.Set("X-Agent-Model", model)
		c.chargeHeaders(r) // a start: what the relay prices it at
	}
	if c.User != "" {
		r.Header.Set("X-Agent-User", c.User)
	}
	res, err := c.http.Do(r)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2000))
		res.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d: %s", path, res.StatusCode, strings.TrimSpace(string(b)))
	}
	return res, nil
}

func (c *Conn) taskCall(ctx context.Context, path, model string, v any) (*Task, error) {
	res, err := c.post(ctx, path, model, v)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var t Task
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&t); err != nil {
		return nil, err
	}
	if t.Task != "" && t.Boot != "" {
		c.SetTaskBoot(t.Task, t.Boot)
	}
	t.Billing = TaskBilling{Bill: res.Header.Get("X-Agent-Bill"), Start: res.Header.Get("X-Agent-Task"),
		Refundable: res.Header.Get("X-Agent-Refundable") == "1", Priced: res.Header.Get("X-Agent-Priced") == "1"}
	return &t, nil
}

// StartTask starts req as a task. key, when set, makes the start once-only (a retry finds the same task). Without a
// run secret in req it makes one; the connection keeps it for the task's later calls (TaskSecret).
func (c *Conn) StartTask(ctx context.Context, req proto.RunRequest, key string) (*Task, error) {
	return c.StartTaskCredentials(ctx, req, key, nil)
}

// StartTaskCredentials is StartTask with the person's sealed mail login for the task (v1, agentd's
// app/credentials.go): creds is the credentials member as JSON ([{connection, expires, sealed}]); nil: none.
func (c *Conn) StartTaskCredentials(ctx context.Context, req proto.RunRequest, key string, creds any) (*Task, error) {
	if req.Model == "" {
		req.Model = proto.DefaultModel
	}
	model := req.Model
	if c.Model != "" {
		model = c.Model
	}
	if req.RunSecret == "" {
		b := make([]byte, 32)
		rand.Read(b)
		req.RunSecret = hex.EncodeToString(b)
	}
	// Signed after the run secret is set: the signature covers it (runauth).
	if err := c.authorize(&req); err != nil {
		return nil, err
	}
	t, err := c.taskCall(ctx, "/tasks", model, struct {
		proto.RunRequest
		Key         string `json:"key,omitempty"`
		Credentials any    `json:"credentials,omitempty"`
		Temporary   bool   `json:"temporary,omitempty"`
	}{req, key, creds, c.Temporary})
	if err == nil && !t.Existing { // a start the key found already has the first start's secret
		c.SetTaskSecret(t.Task, req.RunSecret)
	}
	return t, err
}

// Grant answers a permission prompt of a run this client started with secret (its run_secret): decision once,
// always or deny, value what goes out (the prompt's, or an edit). Returns the outcome.
func (c *Conn) Grant(ctx context.Context, secret string, p proto.Permission, decision, value string) (string, error) {
	g := guard.Grant{Task: p.Task, Request: p.Request, Kind: p.Kind, Decision: decision, Value: value}
	g.MAC = guard.GrantMAC(secret, g)
	res, err := c.post(ctx, "/tasks/grant", "", g)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var out struct {
		Outcome string `json:"outcome"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out); err != nil {
		return "", err
	}
	return out.Outcome, nil
}

// SendCredential sends a task's sealed mail login again (POST /tasks/credential, after need_credential): key is the
// task's start key, creds as StartTaskCredentials. It returns the HTTP status and the answer's error code ("" on 200).
func (c *Conn) SendCredential(ctx context.Context, id, key string, creds any) (int, string, error) {
	res, err := c.post(ctx, "/tasks/credential", "", c.ref("credential", id, map[string]any{"key": key, "credentials": creds}))
	if err != nil { // "<path>: HTTP <code>: <body>"
		var code int
		var out struct {
			Error string `json:"error"`
		}
		if _, rest, ok := strings.Cut(err.Error(), ": HTTP "); ok {
			n, body, _ := strings.Cut(rest, ": ")
			code, _ = strconv.Atoi(n)
			json.Unmarshal([]byte(body), &out)
		}
		if code == 0 {
			return 0, "", err
		}
		return code, out.Error, nil
	}
	res.Body.Close()
	return res.StatusCode, "", nil
}

// TaskStatus is a task's state.
func (c *Conn) TaskStatus(ctx context.Context, id string) (*Task, error) {
	return c.taskCall(ctx, "/tasks/status", "", c.ref("status", id, nil))
}

// CancelTask cancels a task.
func (c *Conn) CancelTask(ctx context.Context, id string) (*Task, error) {
	return c.taskCall(ctx, "/tasks/cancel", "", c.ref("cancel", id, nil))
}

// DeleteTask deletes a task and its result (cancelling it first if it still runs).
func (c *Conn) DeleteTask(ctx context.Context, id string) (deleted bool, billing TaskBilling, err error) {
	res, err := c.post(ctx, "/tasks/delete", "", c.ref("delete", id, nil))
	if err != nil {
		return false, TaskBilling{}, err
	}
	defer res.Body.Close()
	var out struct {
		Deleted bool `json:"deleted"`
	}
	json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out)
	return out.Deleted, TaskBilling{Bill: res.Header.Get("X-Agent-Bill"), Refundable: res.Header.Get("X-Agent-Refundable") == "1"}, nil
}

// FollowTask calls on for each of the task's events after seq after, until the task ended ([DONE], nil) or ctx
// ends. Reconnect with the last seq on saw to continue.
func (c *Conn) FollowTask(ctx context.Context, id string, after int, on func(seq int, e proto.Event)) error {
	res, err := c.post(ctx, "/tasks/events", "", c.ref("events", id, map[string]any{"after": after}))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	seq := 0
	if obs := Observe; obs != nil {
		inner := on
		on = func(seq int, e proto.Event) {
			obs(id, seq, e)
			inner(seq, e)
		}
	}
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "id: "); ok {
			if _, err := fmt.Sscan(v, &seq); err != nil {
				return fmt.Errorf("bad event id %q", v)
			}
			continue
		}
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		if data == "[DONE]" {
			return nil
		}
		var e proto.Event
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return fmt.Errorf("bad event: %w", err)
		}
		on(seq, e)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("stream ended without [DONE]")
}
