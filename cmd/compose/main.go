// compose writes compose.yaml for the agent VM and builds the OCI images it runs. Each binary is built
// reproducibly (linux/amd64, CGO off, -trimpath, -buildvcs=false, the Go version of the pinned toolchain image) and
// becomes one image: the pinned distroless base plus one layer holding only the binary (fixed times, owner 0:0,
// mode 0555). Same binaries, same base: same image digests, on any machine. The compose names every image by
// digest only (no tag, no build:), so the CVM's attested compose hash covers exactly the binaries that run.
//
// Four processes (docs/21-gateway-v0.md, docs/22-sandbox-runner.md), each its own container with its own uid,
// linked only by unix sockets in volumes shared by exactly two containers:
//
//   - agentd (./app, service "agentd"): the front door and the runtime (journal and queue, the harness to the
//     brain). No network at all (network_mode none) and no keys: it checks the relay's signatures with the pinned
//     -relay-auth-key (its public half; no environment).
//   - runnerd (./cmd/runnerd, services "runner-00" … "runner-27", the per-task sandbox design §3): each runs the brain of one task
//     (./cmd/brain, our agent loop, untrusted) in a gVisor sandbox for agentd, one sandbox per container life (-max 1
//     -one-life: the container exits after its task and Docker starts it fresh), each as its own uid with its own
//     socket volume, IPC namespace, tmpfs mounts, memory and thread limits and CPU weight: no network, no keys, no
//     capabilities, rootless runsc, Docker's seccomp profile off (runsc brings its own; runnerd's PID 1 filters its
//     own calls). The brain's sandbox has a root holding only its binary (the image's /tacy/brain-root, root's,
//     read-only), no network, and its one link to agentd, a socketpair end passed in as fd 3 (harness/v1). Its image
//     holds runnerd, the brain and gVisor (Google's release, pinned by sha256: see gvisorLayer).
//   - gatewayd (./cmd/gatewayd, service "agentvm"): the only container with a network. The model gateway and the
//     web connector; it leases each key from vaultd per call, scans and redacts (leakscan), and forwards the
//     published port to agentd's HTTP socket. The service keeps the name "agentvm" because it owns port 8080, as
//     the old single container did: an update or a rollback recreates it in place, whatever dstack does with
//     services a compose no longer names.
//   - vaultd (./cmd/vaultd): holds the keys (the only process the Worker's push opens for: TINFOIL_API_KEY and the
//     search keys), no network, releases one key per call to gatewayd's uid only, for a granted connector and exact
//     host.
//
// A one-shot "setup" container (./cmd/setup: root, no network, three capabilities) gives the processes their
// directories on the shared volumes first; every other container waits for it to exit cleanly.
//
// Nothing a provider's key protects ("Keys: never a provider's", the keys plan): no environment variables at
// all (Phala's encrypted env is under its keys; the API keys arrive by the Worker's push, vault/secrets.go), no
// volume on the disk (the only volumes are the socket directories, each a tmpfs), and no container logs (logging
// none on every service: Docker's json-file driver writes to the disk; cmd/e2e's overlay may turn them back on for
// a throwaway). The app-compose fields that go with it (allowed_envs [], swap_size 0, key_provider none with
// an ephemeral data disk where Phala takes it) are set at deploy (the keys plan §3.3, §3.5).
//
// gVisor (runsc and the sidecars it runs from gvisor-bin/) is Google's release tarball, downloaded once into the
// user's cache and checked against the tarball's sha256 and each binary's (sandbox/gvisor.go) before it goes into
// runnerd's image, as its own layer (it changes less often than runnerd and the brain, so an update pulls only the
// small layer), with gVisor's LICENSE next to the binaries (cmd/compose/gvisor-LICENSE, pinned by sha256: the
// tarball has none). Same pinned bytes, same layer: the image stays reproducible.
//
//	go run ./cmd/compose                  # after editing anything the binaries build from
//	go run ./cmd/compose --check          # verify compose.yaml matches the source (no write)
//	go run ./cmd/compose --oci DIR        # also write each image as an OCI layout, DIR/<name> (the release pushes them)
//	go run ./cmd/compose --check --manifest release.json --version v0.2.0 --commit <sha>
//	                                      # also write the release manifest (release.yml, scripts/reproduce.sh)
//
// The compose hash is sha256(compose.yaml): dstack puts the file unchanged in app-compose.json as
// docker_compose_file (whose own hash is the attested compose-hash), and the verifier hashes that string. It is the
// subject a release signs, together with release.json and the image digests.
package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	agentvm "github.com/tacyhq/tacy"
	"github.com/tacyhq/tacy/gateway/cftunnel"
	"github.com/tacyhq/tacy/kms"
	"github.com/tacyhq/tacy/safety"
	"github.com/tacyhq/tacy/sandbox"
	"github.com/tacyhq/tacy/verifier"
)

// Go toolchain image, pinned by digest. Its Go version must equal mise.toml's: the binaries are built with that
// version, natively or in this container (release.yml and scripts/reproduce.sh build in it), and give the same bytes.
const image = "golang:1.27.2-alpine@sha256:f92b6ef800e499660581efdabdf25d9d817a9d124eaf900924f0504e7e27e12d"

// baseImage is every image's base: Google's distroless static (Debian 13, tag nonroot: no shell, no package manager;
// CA certificates, /etc/passwd, /tmp), pinned by its linux/amd64 manifest digest. A new digest is a reviewed change.
const baseImage = "gcr.io/distroless/static-debian13@sha256:2293b36c7c9082bf4115aab724b4d2cddec82c8eba39bf27ac0517e159acf150"

// Registry is where the release pushes the images; the compose names them here, by digest.
const Registry = "ghcr.io/tacyhq/tacy"

const modulePath = "github.com/tacyhq/tacy"

// The keys vaultd gets from the Tacy key service after boot (its release: the secrets bundle's TINFOIL, EXA and
// TAVILY keys; vault/secrets.go, cmd/vaultd). gatewayd picks its search provider as if they were set, since none is
// when it starts. No container gets an environment variable from the deployer (allowed_envs is empty), and the chat
// Worker pushes nothing.
var expectedKeys = []string{"TINFOIL_API_KEY", "EXA_API_KEY", "TAVILY_API_KEY"}

// searchProvider is gatewayd's search provider (it was the SEARCH_PROVIDER env variable before v0.20.0).
const searchProvider = "exa"

// The Tacy key service (the keys plan §2): kmsID is its id (ed25519:<base64>, from the genesis ceremony: kmsctl genesis
// prints it and writes kms-id.txt), which agentd and vaultd pin (-kms-key) so they take only replies it signed;
// kmsURLs are its replicas' https base URLs, in the order gatewayd tries them (-kms-url). The verifier checks every
// -kms-key is a pinned KMS id (verifier.KMSIDs or the signed trust list) and every -kms-url https. kmsID is the
// verifier's release pin (verifier.ReleaseKMSID, filled in at the release), so the compose and the verifiers can't
// disagree. Empty: not pinned yet, and the generator refuses to write a compose (the VM would have no keys at all).
const kmsID = verifier.ReleaseKMSID

// kmsURLs were kmsd's replicas (the v0.21.0 line). Since the split-key unlock (the keys plan §11) no compose names a key
// service: unlockd reaches the holders the newest signed unlock policy names, on unlockDomain only. Kept empty so
// dev pins files of the v0.21.0 line still parse.
var kmsURLs []string

// unlockDomain: every holder URL in the unlock policy must be https on this domain or under it (gatewayd's
// -unlock-domain; the no-downtime plan row 2: our own domains). keys-cf.tacy.io, keys-v.tacy.io, later keys-g.tacy.io.
const unlockDomain = verifier.UnlockDomain

// unlockAdminKeys are the admin keys the unlock policy must be signed by (kms-admin-1, the key the
// ceremony signs kms-unlock-policy with; privacy review #4: the VM pins them, so a forged policy never reaches it).
// Rotating them is a VM release (the no-downtime plan row 15 via next_admin_keys). unlockMinEpoch is the lowest epoch the VM
// takes: the release after a re-split to e+1 raises it.
const (
	unlockAdminKeys = kmsAdminKeys
	unlockMinEpoch  = "1"
)

// stateURL is the chat Worker, whose sealed-state API (GET/PUT /api/vm/state/<name>, the chat's vm-state.ts) keeps
// the VM's sealed state: ciphertext only, under the key service's keys (-state-url, gatewayd's fixed calls).
const stateURL = "https://chat.tacy.io"

// socketVolumes are the only volumes: a tmpfs each (nothing on the disk), owned and moded for the two containers
// that share it (as setup's -dir sets them too). runnersock-NN: runner NN's socket (its uid's, agentd's group), one
// volume per runner so no runner can reach another's (the per-task sandbox design §3, review 2 M1). opssock is gatewayd's ops socket for
// vaultd's fixed calls (the key service and the sealed-state API): vaultd's primary group is gatewayd's.
// unlockagent, unlockvault: unlockd's sockets for agentd and vaultd (group unlockd's, which each joins; the uid is
// checked by SO_PEERCRED); unlockgw: gatewayd's unlock socket for unlockd's fixed calls (unlockd joins gatewayd's group).
var socketVolumes = append(runnerVolumes(), []socketVolume{
	{"agentsock", agentdUID, gatewaydUID, "0770"},
	{"vaultsock", vaultdUID, gatewaydUID, "0750"},
	{"opssock", gatewaydUID, gatewaydUID, "0750"},
	{"unlockagent", unlockdUID, unlockdUID, "0750"},
	{"unlockvault", unlockdUID, unlockdUID, "0750"},
	{"unlockgw", gatewaydUID, gatewaydUID, "0750"},
}...)

type socketVolume struct{ name, uid, gid, mode string }

// runnerVolumes are the runners' socket volumes, runnersock-00 … (runnerNN).
func runnerVolumes() []socketVolume {
	var v []socketVolume
	for k := range runners {
		v = append(v, socketVolume{"runnersock-" + runnerNN(k), runnerUID(k), agentdUID, "0750"})
	}
	return v
}

// relayAuthKey is the public half of the relay's request-signing key (purpose relay-auth; ../relay, the keys plan §3.4):
// agentd takes only envelopes it signed (-relay-auth-key). Its private half is the chat Worker's secret
// AGENT_VM_RELAY_KEY for now (later the Tacy key service's). Make it offline with
// `go run ./cmd/safetysign keygen DIR relay-auth` (prints the public key for here; DIR/relay-auth.key is the seed).
// Empty: not pinned yet, and the generator refuses to write a compose (agentd would take no request).
const relayAuthKey = "ed25519:HwAuJy8LJPfmHSB0nECuC9OD2PzXVKVn7+wdm89pWIo="

// uids. Each process has its own; none is root (agentd was until VM release 2). Each socket is 0660, owned by the
// process that listens, with the group of the one peer (also checked by uid with SO_PEERCRED). agentd needs no
// root: dstack's guest agent socket is mode 0777 (dstack v0.6.1, os/common/rootfs/dstack-guest-agent.socket,
// SocketMode=0777; the guest agent doesn't check the caller's uid), and setup gives agentd its queue directory and
// its socket directories.
//
// Rollback: an older compose runs agentd as root without capabilities (no DAC override), which can't open files
// this uid owns with mode 0600. So the new layout leaves what an older agentd uses as it was: the queue moves to
// /state/agentd (the older one used /state/queue.db, which setup removes; the runs it held ended with the process
// anyway). Since v0.4.0 runnerd's socket directory is a new volume (runnersock); the brain's (brainsock2, and
// brainsock before it) is no longer named and stays on disk as it was, for a rollback. The agent socket directory is
// reset at every start, so it needs nothing. The build-on-CVM composes' volumes (bin, gocache, gomod) aren't named
// here and stay on disk unused, so a rollback to one finds its cached binaries. Since the per-task sandbox design each runner has its own
// socket volume (runnersock-NN), every one a tmpfs; v0.23.x's runnersock is no longer named.
const (
	agentdUID   = verifier.AgentdUID
	gatewaydUID = "10001"
	vaultdUID   = "10002"
	unlockdUID  = verifier.UnlockdUID
)

// The brain runs as 65534 (nobody) inside its sandbox (sandbox/runsc.go), in a user namespace of runnerd's.

// The runner containers (the per-task sandbox design §3, §7): runners of them, runner NN as uid verifier.RunnerUIDBase+NN with agentd's
// group (so its socket is agentd's to open), each serving one brain sandbox per container life. 28 = 24 tasks
// (agentd's -max-runs), 2 ready brains, 2 runners restarting. The limits are each container's own (rootless runsc
// runs with --ignore-cgroups), so they bound its one sandbox; the brain's GOMEMLIMIT (runner.BrainGoMemLimit) stays
// under runnerMem. CPU weights (cpu_shares): with 24 busy brains gatewayd keeps about a fifth of the CPU and agentd a
// tenth (the per-task sandbox design §7). The verifier pins the form exactly and these numbers within bounds (verifier.ReleaseShape),
// so they can be tuned in a VM release alone; the count too (verifier.MinRunners to MaxRunners).
const (
	runners           = 28
	runnerMem         = "256m"
	runnerPids        = "128"
	runnerCPUShares   = "1024"
	agentdCPUShares   = "4096"
	gatewaydCPUShares = "8192"
	runnerTmpfs       = "32m" // runsc's state (exec: runsc's own files); the brain's root is the image's
	runnerTmp         = "16m"
)

// runnerNN is runner k's two-digit number; runnerUID its uid.
func runnerNN(k int) string  { return fmt.Sprintf("%02d", k) }
func runnerUID(k int) string { return itoa(verifier.RunnerUIDBase + k) }

// bins are the binaries: name (its path /tacy/<name> in an image) and package.
var bins = []struct{ name, pkg string }{
	{"agentd", "./app"},
	{"brain", "./cmd/brain"},
	{"gatewayd", "./cmd/gatewayd"},
	{"runnerd", "./cmd/runnerd"},
	{"setup", "./cmd/setup"},
	{"unlockd", "./cmd/unlockd"},
	{"vaultd", "./cmd/vaultd"},
}

// Safety trust roots (docs/23-safety-controls.md), pinned here so the attested compose names them; the same in
// agentd, gatewayd and vaultd. Public keys only ("ed25519:<base64>"). Stage 2 (v0.6.0): both made offline on
// 2026-10-18. The admin key signs policies (and the firm's stop lists); its private half never goes online. The
// operator key signs the heartbeat and the global stop; its private half is only the chat Worker's secret. With admin keys pinned nothing runs until a signed policy covers the space
// (policy_missing). safetyURL: the chat Worker's route that serves the newest heartbeat and the signed policy;
// gatewayd pulls it every 10 s (empty: pushes to POST /safety only). Changing any of these is a release.
const (
	safetyFirm  = "f_chat"
	operatorKey = "ed25519:UjnT9P6APMBeNg5pJlGCLbwOKDlVJQO3m3+yDzby2os="
	adminKeys   = "ed25519:Ii1apdLLHa+9d1d/vAjiipxNV7fS9m2lwFva67v4VFg="
	safetyURL   = "https://chat.tacy.io/api/safety/docs"
)

// The firm key log: once f_chat's firm key log exists, keylogGenesis is
// its genesis entry's hash (safetysign keylog-check prints it) and the admin key leaves the compose: the VM takes
// admin signers from the log's current key admins and verifies the log itself (entries from keylogURL, pulled by
// gatewayd with the documents, or POST /keylog). Our offline admin key becomes the log's recovery kit, so
// the policies it signed (chat-v1 and chat-v2, safety.ChatPolicyV1 and ChatPolicyV2; v2 is the one in force) are
// carried: taken as signed by the key admins, nothing else the kit signs is. Empty: the release pins adminKeys as before.
//
// f_chat's genesis was signed offline on 2026-10-18 (its owner's identity i_nrqykwaqqhlrcbdruyhwgqty2i as the
// first key admin, the offline admin key as the kit); the entry is testdata/fchat-genesis.json. Pinned from v0.9.0.
const (
	keylogGenesis = "a35f4cb79bd5066638a0fd0aa8dc855b951febba003e6a6fd3e335adc8d47cfd"
	keylogCarry   = safety.ChatPolicyV1 + "," + safety.ChatPolicyV2
	keylogURL     = "https://chat.tacy.io/api/safety/keylog"
)

// dnsTLS is gatewayd's DNS-over-TLS resolver (gateway/dot.go, the keys plan §3.4, PX-4): every lookup the VM makes goes
// there over TLS, checked against this name, never as plain DNS through the provider's network. The resolver sees
// every name the VM looks up, so which one is still open: Quad9 here as the placeholder
// (others: Cloudflare one.one.one.one@1.1.1.1:853, Mullvad dns.mullvad.net@194.242.2.2:853, or our own). Changing
// it is a release (the attested compose names it).
const dnsTLS = "dns.quad9.net@9.9.9.9:853,149.112.112.112:853"

// agentdArgs is agentd's command: the runners (runner NN's socket at /run/tacy/runner-NN/runner.sock, its listener
// checked to be uid verifier.RunnerUIDBase+NN), its sockets, the relay's signing key, unlockd's socket (its keys and
// its quotes; its sealed state at the chat Worker), and the trust roots.
func agentdArgs(relayKey string) []string {
	return append([]string{"-runners", itoa(runners), "-runner-uid", itoa(verifier.RunnerUIDBase), "-runner-dir", verifier.RunnerDir,
		"-gateway-socket", "/run/tacy/agent/gateway.sock", "-listen-unix", "/run/tacy/agent/http.sock", "-listen-uid", gatewaydUID,
		"-listen-gid", gatewaydUID, "-mem-limit-mib", "600", "-relay-auth-key", relayKey,
		"-unlock-socket", "/run/tacy/unlock/agentd.sock", "-state", "relay"}, safetyArgs()...)
}

// gatewaydFixedArgs are gatewayd's fixed hosts: the chat Worker; the holders, read from its newest unlock policy
// (checked against the KMS id, on unlockDomain); vaultd's ops socket and unlockd's unlock socket.
func gatewaydFixedArgs(kms, state string) []string {
	return []string{"-state-url", state, "-ops-socket", "/run/tacy/ops/gateway.sock", "-vault-uid", vaultdUID,
		"-kms-key", kms, "-unlock-domain", unlockDomain, "-unlock-admin-keys", unlockAdminKeys, "-unlock-admin-threshold", "1",
		"-unlock-socket", "/run/tacy/unlockgw/gateway.sock", "-unlockd-uid", unlockdUID}
}

// vaultdUnlockArgs: vaultd's keys from unlockd; its sealed state through gatewayd's ops socket.
func vaultdUnlockArgs() []string {
	return []string{"-unlock-socket", "/run/tacy/unlockv/vaultd.sock", "-ops-socket", "/run/tacy/ops/gateway.sock"}
}

// unlockdArgs: the KMS id, gatewayd's unlock socket, its two peers' sockets and uids, the host tmpfs.
func unlockdArgs(kms string) []string {
	return []string{"-kms-key", kms, "-unlock-admin-keys", unlockAdminKeys, "-unlock-admin-threshold", "1", "-min-epoch", unlockMinEpoch,
		"-gateway-socket", "/run/tacy/unlockgw/gateway.sock",
		"-agent-socket", "/run/tacy/unlock/agentd.sock", "-agent-uid", agentdUID,
		"-vault-socket", "/run/tacy/unlockv/vaultd.sock", "-vault-uid", vaultdUID, "-cache-dir", verifier.UnlockCacheDir}
}

// safetyArgs are the trust-root flags every guard process gets.
func safetyArgs() []string { return trustArgs(adminKeys, keylogGenesis, keylogCarry) }

// personalSpaces: f_chat's VM is the shared chat VM (keys v2 spaces and identities): people's personal spaces
// run under the firm's policy with the seal key their request proves, and member budgets count per the relay's
// daily per-user tag. A firm's own VM leaves it off: a space there runs only under its own signed policy.
const personalSpaces = true

// trustArgs: the firm, the operator key, and either the admin keys or the key log genesis (with the carried
// documents), never both; and whether people's personal spaces run here.
func trustArgs(admins, genesis, carry string) []string {
	a := []string{"-firm", safetyFirm}
	if personalSpaces {
		a = append(a, "-personal-spaces")
	}
	if operatorKey != "" {
		a = append(a, "-operator-key", operatorKey)
	}
	switch {
	case genesis != "":
		a = append(a, "-keylog-genesis", genesis)
		if carry != "" {
			a = append(a, "-keylog-carry", carry)
		}
	case admins != "":
		a = append(a, "-admin-keys", admins)
	}
	return a
}

// pullArgs are gatewayd's sources: the documents, and the key log when one is pinned.
func pullArgs(genesis string) []string {
	var a []string
	if safetyURL != "" {
		a = append(a, "-safety-url", safetyURL)
	}
	if genesis != "" && keylogURL != "" {
		a = append(a, "-keylog-url", keylogURL)
	}
	return a
}

// images are the images: name (under Registry; its entrypoint is the binary of that name), the other binaries in
// its layer, and whether it carries gVisor (its own layer, /tacy/gvisor). Every binary is in exactly one image; the
// brain runs inside runnerd's sandbox, so it ships in runnerd's image, as the only file of the brain's root
// (verifier.BrainRoot, /tacy/brain-root/brain: the directory and the binary root's, mode 0555, so no uid but root
// can change either; runnerd's -brain-root checks it, sandbox.CheckBrainRoot). Adding a binary: an entry in bins,
// here, and a service below that uses its image.
var images = []struct {
	name   string
	with   []withBin
	gvisor bool
}{
	{name: "agentd"},
	{name: "gatewayd"},
	{name: "runnerd", with: []withBin{{bin: "brain", path: strings.TrimPrefix(verifier.BrainRoot, "/tacy/") + "/brain", dirMode: 0o555}}, gvisor: true},
	{name: "setup"},
	{name: "unlockd"},
	{name: "vaultd"},
}

// withBin is another binary in an image's layer: at path under /tacy/, its directory dirMode if set (it then holds
// only that binary; 0: 0755).
type withBin struct {
	bin, path string
	dirMode   int64
}

// gvisorDir is where runnerd's image holds gVisor: runsc, and gvisor-bin/ next to it.
const gvisorDir = "/tacy/gvisor"

func run(env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %v: %v\n%s", name, args, err, errb.String())
	}
	return out.String(), nil
}

// target is the CVM's platform (peer_linux.go, not peer_other.go).
var target = []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "GOFLAGS=", "GOEXPERIMENT="}

// goVersion is the toolchain image's Go version ("go1.27.2").
func goVersion() string {
	return "go" + strings.SplitN(strings.TrimPrefix(image, "golang:"), "-", 2)[0]
}

// buildBinary builds pkg for the CVM and returns the binary.
func buildBinary(pkg string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "agentvm-build")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "bin")
	if _, err := run(target, "go", "build", "-trimpath", "-buildvcs=false", "-o", bin, pkg); err != nil {
		return nil, err
	}
	return os.ReadFile(bin)
}

// epoch is every time in a layer and in the image config.
var epoch = time.Unix(0, 0).UTC()

// file is one file of a layer: its path under /tacy/ and its bytes (mode 0555).
type file struct {
	path    string
	data    []byte
	mode    int64 // 0: 0555 (a binary)
	dirMode int64 // 0: its directory is 0755 like the others; else that mode, and the directory holds only this file
}

// filesLayer is a deterministic gzip'd tar holding the files under /tacy/ (0555) in sorted order, each after its
// directories (0755, or a file's dirMode), owner 0:0, time 0. compress/gzip's output depends only on the input and
// the Go version, which is pinned.
func filesLayer(files []file) ([]byte, error) {
	files = append([]file(nil), files...)
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	dirs, own := map[string]bool{}, map[string]bool{} // own: a directory of a file's dirMode
	write := func(h *tar.Header, data []byte) error {
		h.ModTime, h.Format = epoch, tar.FormatUSTAR
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	for _, f := range files {
		if f.path == "" || strings.HasPrefix(f.path, "/") || strings.HasSuffix(f.path, "/") || strings.Contains(f.path, "..") {
			return nil, fmt.Errorf("bad layer path %q", f.path)
		}
		parts := strings.Split("tacy/"+f.path, "/")
		for i := 1; i < len(parts); i++ {
			d := strings.Join(parts[:i], "/") + "/"
			parent := i == len(parts)-1
			if own[d] || parent && f.dirMode != 0 && dirs[d] {
				return nil, fmt.Errorf("layer path %q: %s holds only one file (its own mode)", f.path, d)
			}
			if !dirs[d] {
				dirs[d] = true
				mode := int64(0o755)
				if parent && f.dirMode != 0 {
					mode, own[d] = f.dirMode, true
				}
				if err := write(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: mode}, nil); err != nil {
					return nil, err
				}
			}
		}
		mode := cmp.Or(f.mode, 0o555)
		if err := write(&tar.Header{Name: "tacy/" + f.path, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(f.data))}, f.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// binaryLayer is the layer of an image holding one binary: /tacy/ (0755) and /tacy/<name> (0555).
func binaryLayer(name string, bin []byte) ([]byte, error) {
	return filesLayer([]file{{path: name, data: bin}})
}

// layer is one gzip'd layer of an image and its history line.
type layer struct {
	gz []byte
	by string
}

// buildImage is base plus the binary's layer, with /tacy/<name> as the entrypoint and fixed times. The digest
// depends only on base and bin.
func buildImage(base v1.Image, name string, bin []byte) (v1.Image, error) {
	gz, err := binaryLayer(name, bin)
	if err != nil {
		return nil, err
	}
	return buildLayers(base, name, layer{gz, "tacy cmd/compose: /tacy/" + name})
}

// buildLayers is base plus the layers in order, with /tacy/<name> as the entrypoint and fixed times. The digest
// depends only on base and the layers' bytes.
func buildLayers(base v1.Image, name string, layers ...layer) (v1.Image, error) {
	img := base
	for _, l := range layers {
		gz := l.gz
		tl, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(gz)), nil },
			tarball.WithMediaType(types.OCILayer))
		if err != nil {
			return nil, err
		}
		if img, err = mutate.Append(img, mutate.Addendum{Layer: tl, MediaType: types.OCILayer,
			History: v1.History{Created: v1.Time{Time: epoch}, CreatedBy: l.by}}); err != nil {
			return nil, err
		}
	}
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	cf = cf.DeepCopy()
	cf.Created = v1.Time{Time: epoch}
	cf.Config.Entrypoint = []string{"/tacy/" + name}
	cf.Config.Cmd = nil
	return mutate.ConfigFile(img, cf)
}

// fetchBase gets the base image by digest from its registry, anonymously (the digest is checked on every read).
func fetchBase() (v1.Image, error) {
	ref, err := name.NewDigest(baseImage)
	if err != nil {
		return nil, err
	}
	img, err := remote.Image(ref, remote.WithAuth(authn.Anonymous))
	if err != nil {
		return nil, fmt.Errorf("base image %s: %w", baseImage, err)
	}
	if mt, err := img.MediaType(); err != nil || mt != types.OCIManifestSchema1 {
		return nil, fmt.Errorf("base image %s: media type %q (want one platform's OCI manifest): %v", baseImage, mt, err)
	}
	cf, err := img.ConfigFile()
	if err != nil || cf.OS != "linux" || cf.Architecture != "amd64" {
		return nil, fmt.Errorf("base image %s isn't linux/amd64: %v", baseImage, err)
	}
	return img, nil
}

// Binary is one built binary.
type Binary struct {
	Name   string
	SHA256 string
}

// Image is one built image.
type Image struct {
	Name string
	Ref  string // Registry/<name>@sha256:<digest>
	img  v1.Image
}

// Release is what build makes: every binary and every image.
type Release struct {
	Binaries []Binary
	Images   []Image
}

func (r *Release) binary(name string) string {
	for _, b := range r.Binaries {
		if b.Name == name {
			return b.SHA256
		}
	}
	return ""
}

// MaxCompose is the most compose.yaml may take: Phala refuses a compose that, with its pre-launch script (~1 KiB),
// is over 200 KiB. Kept with some room.
const MaxCompose = 196 << 10

// refusedWords are words Phala refuses anywhere in a compose, case-insensitively, whatever the context:
// provisioning answers 400 "You are not allowed to deploy the target applications since it violates our terms of
// use". "frp" (a tunneling tool's name) is one. Found 2026-10-16 by bisecting the compose against Phala's provision
// endpoint, which creates nothing until a commit. Add a word here if Phala ever refuses a compose for it.
var refusedWords = []string{"frp"}

// refusedWord returns the first refused word some line of s contains, or "".
func refusedWord(s string) string {
	for _, ln := range strings.Split(strings.ToLower(s), "\n") {
		for _, w := range refusedWords {
			if strings.Contains(ln, w) {
				return w
			}
		}
	}
	return ""
}

// gvisorTarball returns Google's gVisor release tarball, checked against its pin (sandbox.GVisorTarSHA256): from
// $TACY_GVISOR_TARBALL if set, else from the user's cache, else downloaded (then cached). Wherever it comes from,
// only the pinned bytes are used.
func gvisorTarball() ([]byte, error) {
	check := func(b []byte, from string) ([]byte, error) {
		if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != sandbox.GVisorTarSHA256 {
			return nil, fmt.Errorf("gVisor tarball from %s: sha256 %x isn't the pinned %s", from, h, sandbox.GVisorTarSHA256)
		}
		return b, nil
	}
	if p := os.Getenv("TACY_GVISOR_TARBALL"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return check(b, p)
	}
	cache := ""
	if d, err := os.UserCacheDir(); err == nil {
		cache = filepath.Join(d, "tacy", "gvisor-"+sandbox.GVisorRelease+"-x86_64.tar.bz2")
		if b, err := os.ReadFile(cache); err == nil {
			if b, err := check(b, cache); err == nil {
				return b, nil
			}
		}
	}
	resp, err := http.Get(sandbox.GVisorURL)
	if err != nil {
		return nil, fmt.Errorf("gVisor tarball: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gVisor tarball %s: %s", sandbox.GVisorURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
	if err != nil {
		return nil, fmt.Errorf("gVisor tarball: %w", err)
	}
	if b, err = check(b, sandbox.GVisorURL); err != nil {
		return nil, err
	}
	if cache != "" && os.MkdirAll(filepath.Dir(cache), 0o755) == nil {
		if tmp, err := os.CreateTemp(filepath.Dir(cache), ".gvisor-*"); err == nil {
			_, werr := tmp.Write(b)
			if cerr := tmp.Close(); werr == nil && cerr == nil {
				os.Rename(tmp.Name(), cache)
			}
			os.Remove(tmp.Name())
		}
	}
	return b, nil
}

// gVisor's license (Apache-2.0, with the BSD note for some files) as published in its repository at the release's
// tag (gvisorLicenseURL); the tarball has none. It ships next to the binaries, at /tacy/gvisor/LICENSE in runnerd's
// image, from this copy (cmd/compose/gvisor-LICENSE), checked against gvisorLicenseSHA256. Here rather than in
// sandbox/gvisor.go so runnerd's binary doesn't change with it.
const (
	gvisorLicenseURL    = "https://raw.githubusercontent.com/google/gvisor/release-" + sandbox.GVisorRelease + "/LICENSE"
	gvisorLicenseSHA256 = "0fbab5c58efbdf6d31e8085214f2dd821659c03d73cff3ed2b08e98826ea1cd9"
)

//go:embed gvisor-LICENSE
var gvisorLicense []byte

// gvisorLayer is the layer holding gVisor's binaries at /tacy/gvisor (runsc, gvisor-bin/...): taken from the
// pinned tarball, each checked against its own pin (sandbox.GVisorFiles), nothing else from the tarball; and its
// license next to them (/tacy/gvisor/LICENSE, 0444), which the tarball doesn't carry.
func gvisorLayer(tarball []byte) ([]byte, error) {
	if h := sha256.Sum256(gvisorLicense); hex.EncodeToString(h[:]) != gvisorLicenseSHA256 {
		return nil, fmt.Errorf("gVisor LICENSE: sha256 %x isn't the pinned %s", h, gvisorLicenseSHA256)
	}
	gvisorRel := strings.TrimPrefix(gvisorDir, "/tacy/")
	want := map[string]string{}
	for _, f := range sandbox.GVisorFiles {
		want[f[0]] = f[1]
	}
	var files []file
	tr := tar.NewReader(bzip2.NewReader(bytes.NewReader(tarball)))
	for len(want) > 0 {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("gVisor tarball: %w", err)
		}
		sum, ok := want[h.Name]
		if !ok {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("gVisor tarball: %s isn't a regular file", h.Name)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
			return nil, fmt.Errorf("gVisor %s: sha256 %x isn't the pinned %s", h.Name, got, sum)
		}
		delete(want, h.Name)
		files = append(files, file{path: gvisorRel + "/" + h.Name, data: b})
	}
	for n := range want {
		return nil, fmt.Errorf("gVisor tarball has no %s", n)
	}
	files = append(files, file{path: gvisorRel + "/LICENSE", data: gvisorLicense, mode: 0o444})
	return filesLayer(files)
}

// build builds every binary and every image.
func build() (*Release, error) {
	if v, err := run(nil, "go", "env", "GOVERSION"); err != nil || strings.TrimSpace(v) != goVersion() {
		return nil, fmt.Errorf("go is %q, want %s (the toolchain image's; reproducible binaries need the same version): %v",
			strings.TrimSpace(v), goVersion(), err)
	}
	base, err := fetchBase()
	if err != nil {
		return nil, err
	}
	r := &Release{}
	bin := map[string][]byte{}
	for _, b := range bins {
		if bin[b.name], err = buildBinary(b.pkg); err != nil {
			return nil, err
		}
		h := sha256.Sum256(bin[b.name])
		r.Binaries = append(r.Binaries, Binary{b.name, hex.EncodeToString(h[:])})
	}
	used := map[string]bool{}
	for _, im := range images {
		var layers []layer
		if im.gvisor {
			tb, err := gvisorTarball()
			if err != nil {
				return nil, err
			}
			gz, err := gvisorLayer(tb)
			if err != nil {
				return nil, err
			}
			layers = append(layers, layer{gz, "tacy cmd/compose: " + gvisorDir + " (gVisor " + sandbox.GVisorRelease + ", " + sandbox.GVisorURL + ")"})
		}
		if im.name == "gatewayd" {
			l, err := cloudflaredLayer()
			if err != nil {
				return nil, err
			}
			if l != nil {
				layers = append(layers, *l)
			}
		}
		files, names := []file{{path: im.name, data: bin[im.name]}}, []string{im.name}
		for _, w := range im.with {
			files, names = append(files, file{path: w.path, data: bin[w.bin], dirMode: w.dirMode}), append(names, w.bin)
		}
		by := "tacy cmd/compose:"
		for i, f := range files {
			if f.data == nil || used[names[i]] {
				return nil, fmt.Errorf("image %s: binary %s isn't built or is in another image", im.name, names[i])
			}
			used[names[i]] = true
			by += " /tacy/" + f.path
		}
		gz, err := filesLayer(files)
		if err != nil {
			return nil, err
		}
		img, err := buildLayers(base, im.name, append(layers, layer{gz, by})...)
		if err != nil {
			return nil, err
		}
		d, err := img.Digest()
		if err != nil {
			return nil, err
		}
		r.Images = append(r.Images, Image{Name: im.name, Ref: registry + "/" + im.name + "@" + d.String(), img: img})
	}
	if cfd.confined { // the confined variant's own image: the base and the cloudflared layer
		l, err := cloudflaredFiles()
		if err != nil {
			return nil, err
		}
		img, err := buildLayers(base, "cftunnel", *l)
		if err != nil {
			return nil, err
		}
		d, err := img.Digest()
		if err != nil {
			return nil, err
		}
		r.Images = append(r.Images, Image{Name: "cftunnel", Ref: registry + "/cftunnel@" + d.String(), img: img})
	}
	if len(used) != len(bins) {
		return nil, fmt.Errorf("%d binaries, %d in images", len(bins), len(used))
	}
	return r, nil
}

// releasePins are what a compose pins beyond its images: the relay's key, the key service and the chat Worker; and
// the key mode (keysInVM: key_provider none, Fix B; otherwise the KMS fallback).
type releasePins struct {
	relayAuthKey, kmsID, stateURL string
	kmsURLs                       []string
	keysInVM                      bool
}

// pinned is this release's (the constants above).
func pinned() releasePins {
	return releasePins{relayAuthKey: relayAuthKey, kmsID: kmsID, stateURL: stateURL, kmsURLs: kmsURLs, keysInVM: !agentvm.KMSFallback}
}

// generate returns compose.yaml for the release's images and pins.
func generate(r *Release) (string, error) { return generateWith(r, pinned()) }

// generateWith is generate with other pins (tests: dev keys).
func generateWith(r *Release, p releasePins) (string, error) {
	ref := map[string]string{}
	for _, im := range r.Images {
		ref[im.Name] = im.Ref
	}
	brainSum, runscSum := r.binary("brain"), sandbox.GVisorFiles[0][1]
	if brainSum == "" || sandbox.GVisorFiles[0][0] != "runsc" {
		return "", fmt.Errorf("no brain binary or runsc pin")
	}
	var b strings.Builder
	b.WriteString(`# Generated by go run ./cmd/compose from the agent VM source. Don't edit by hand.
#
# Five processes (docs/22, the keys plan §11.2), each in its own container with its own uid, linked only by unix
# sockets: agentd (front door and runtime; no network), runnerd (the brain in a gVisor sandbox, rootless runsc; no
# network, no keys, no capabilities), gatewayd (service "agentvm": the only network and the only way in), vaultd
# (the API keys; no network) and unlockd (the split-key unlock: the only one with dstack's socket and the root key;
# no network). A one-shot setup container (root, no network) gives them their directories first.
# runnerd runs in ` + itoa(runners) + ` containers, runner-00 to runner-` + runnerNN(runners-1) + ` (the per-task sandbox design): each serves one task's brain sandbox per
# container life (-max 1 -one-life: it exits after its task and Docker starts it fresh), as its own uid
# (` + runnerUID(0) + `+NN, agentd's group) with its own socket volume, IPC namespace, tmpfs, memory and thread limits
# and CPU weight. The brain's root is the image's ` + verifier.BrainRoot + ` (root's, read-only).
`)
	if cfd.bin != nil && !cfd.confined {
		b.WriteString(`# The tunnel: our patched, reproducibly built cloudflared (` + cftunnel.BinPath + `, sha256
# ` + cfd.sha + `; it refuses configs the edge pushes, has no
# management service and no WARP or private-network routing) runs in gatewayd's container, confined: gatewayd's
# launcher (root with SETUID and SETGID only) starts gatewayd as 10001 and cloudflared as ` + itoa(cftunnel.TunnelUID) + `, both with no
# capabilities; cloudflared's uid can reach no vault, agentd, unlockd or dstack socket, only gatewayd's ingress
# allowlist (a probe as its uid checks this before every start). The token is leased from vaultd after the unlock.
`)
		if cfd.noListen {
			b.WriteString("# gatewayd publishes no port and nothing listens on 8080: the tunnel is the only way in.\n")
		}
		b.WriteString("#\n")
	}
	if p.keysInVM {
		b.WriteString(`# key_provider none (Fix B): the data disk is under a key made inside the TD at boot, so there is no pre-launch
# script; setup makes unlockd's cache directory in the host's /run (tmpfs). Every service sets ulimits core 0.
#
`)
	} else {
		b.WriteString(`# The app-compose's pre-launch script puts Docker's image stores in TD memory (verifier.MemoryRootScript). Every
# service sets ulimits core 0.
#
`)
	}
	b.WriteString(`# Every image is named by digest only: the pinned distroless base (` + baseImage + `)
# plus one layer with the binaries at /tacy/<name>; runnerd's image also holds the brain and, in a layer of its own,
# gVisor ` + sandbox.GVisorRelease + ` at ` + gvisorDir + ` (Google's release ` + sandbox.GVisorURL + `,
# sha256 ` + sandbox.GVisorTarSHA256 + `, each binary checked; its Apache-2.0 LICENSE at
# ` + gvisorDir + `/LICENSE). Rebuild them from the tagged source (scripts/reproduce.sh) to get the same digests.
# Binaries (linux/amd64, sha256):
`)
	for _, bin := range r.Binaries {
		fmt.Fprintf(&b, "#   %-8s %s\n", bin.Name, bin.SHA256)
	}
	for _, f := range sandbox.GVisorFiles {
		fmt.Fprintf(&b, "#   %-8s %s (gVisor %s)\n", "", f[1], f[0])
	}
	// args writes the command (the image's entrypoint is the binary) as a flow list.
	args := func(a ...string) {
		q := make([]string, len(a))
		for i, s := range a {
			q[i] = `"` + s + `"`
		}
		b.WriteString("    command: [" + strings.Join(q, ", ") + "]\n")
	}
	// mounts writes a volumes list.
	mounts := func(m ...string) {
		b.WriteString("    volumes:\n")
		for _, v := range m {
			b.WriteString("      - " + v + "\n")
		}
	}
	// runnerMounts: each runner's socket volume where setup and agentd mount it (verifier.RunnerDir/runner-NN).
	var runnerMounts, runnerDirs []string
	for k := range runners {
		nn := runnerNN(k)
		runnerMounts = append(runnerMounts, "runnersock-"+nn+":"+verifier.RunnerDir+"/runner-"+nn)
		runnerDirs = append(runnerDirs, "-dir", verifier.RunnerDir+"/runner-"+nn+"="+runnerUID(k)+":"+agentdUID+":0750")
	}
	// service: a long-running process's container. opts are extra security options (the runner's).
	service := func(svc, img, user string, network bool, opts ...string) {
		b.WriteString("  " + svc + ":\n    image: " + ref[img] + "\n    entrypoint: [\"/tacy/" + img + "\"]\n")
		if !network {
			b.WriteString("    network_mode: none\n")
		}
		sec := `"no-new-privileges:true"`
		for _, o := range opts {
			sec += `, "` + o + `"`
		}
		b.WriteString(`    restart: unless-stopped
    logging:
      driver: none
    ulimits:
      core: 0
    depends_on:
      setup:
        condition: service_completed_successfully
    user: "` + user + `"
    read_only: true
    cap_drop: [ALL]
    security_opt: [` + sec + `]
`)
	}
	// setup: root, no network, only the capabilities chown, chmod and rm on others' files need. Socket directories,
	// each in a volume only its two containers mount: agentd's HTTP socket and gatewayd's gateway/v0 socket (agentd,
	// gatewayd by group); vaultd's socket (gatewayd may only enter); each runner's socket (that runner listens, agentd
	// may only enter). Nothing else: no process keeps anything on a disk (v0.20.0).
	b.WriteString(`services:
  setup:
    image: ` + ref["setup"] + `
    entrypoint: ["/tacy/setup"]
    network_mode: none
    restart: "no"
    logging:
      driver: none
    ulimits:
      core: 0
    user: "0:0"
    read_only: true
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER]
    security_opt: ["no-new-privileges:true"]
`)
	setupMounts := append(append([]string{"agentsock:/run/tacy/agent", "vaultsock:/run/tacy/vault"}, runnerMounts...),
		"opssock:/run/tacy/ops", "unlockagent:/run/tacy/unlock", "unlockvault:/run/tacy/unlockv", "unlockgw:/run/tacy/unlockgw")
	// key_provider none: no pre-launch script makes unlockd's cache directory, so setup does (host /run, tmpfs); and
	// agentd's task queue directory (V1-DESIGN §6.2, verifier.TasksRules), for agentd's uid alone.
	var unlockCache []string
	if p.keysInVM {
		setupMounts = append(setupMounts, verifier.UnlockCacheDir+":"+verifier.UnlockCacheDir, verifier.TasksDir+":"+verifier.TasksDir)
		unlockCache = []string{"-dir", verifier.UnlockCacheDir + "=" + unlockdUID + ":" + unlockdUID + ":0700",
			"-dir", verifier.TasksDir + "=" + agentdUID + ":" + agentdUID + ":0700"}
	}
	mounts(setupMounts...)
	setupDirs := append([]string{"-dir", "/run/tacy/agent=" + agentdUID + ":" + gatewaydUID + ":0770",
		"-dir", "/run/tacy/vault=" + vaultdUID + ":" + gatewaydUID + ":0750"}, runnerDirs...)
	args(append(append(setupDirs, "-dir", "/run/tacy/ops="+gatewaydUID+":"+gatewaydUID+":0750",
		"-dir", "/run/tacy/unlock="+unlockdUID+":"+unlockdUID+":0750",
		"-dir", "/run/tacy/unlockv="+unlockdUID+":"+unlockdUID+":0750",
		"-dir", "/run/tacy/unlockgw="+gatewaydUID+":"+gatewaydUID+":0750"), unlockCache...)...)
	// agentd: every runner's socket volume (it dials runner NN at /run/tacy/runner-NN/runner.sock and checks the
	// listener's uid), its CPU weight 4 runners'.
	service("agentd", "agentd", agentdUID+":"+agentdUID, false)
	b.WriteString(`    group_add: ["` + gatewaydUID + `", "` + unlockdUID + `"]
    cpu_shares: ` + agentdCPUShares + "\n")
	agentdMounts := append(append([]string(nil), runnerMounts...), "agentsock:/run/tacy/agent", "unlockagent:/run/tacy/unlock")
	agentd := agentdArgs(p.relayAuthKey)
	if p.keysInVM { // the task queue in the host tmpfs setup made (TD memory): open tasks survive container restarts
		agentdMounts = append(agentdMounts, verifier.TasksDir+":"+verifier.TasksDir)
		agentd = append(agentd, "-tasks-dir", verifier.TasksDir)
	}
	mounts(agentdMounts...)
	if p.relayAuthKey == "" {
		return "", fmt.Errorf("relayAuthKey isn't pinned (the keys plan §3.4): agentd would take no request")
	}
	if p.kmsID == "" || p.stateURL == "" {
		return "", fmt.Errorf("kmsID and stateURL aren't pinned (the keys plan §11): the VM would have no keys")
	}
	args(agentd...)
	// The runners: rootless runsc needs no capabilities, only Docker's seccomp profile off (it refuses the user and
	// mount namespaces runsc makes; runsc filters its own sandbox and gofer, runnerd's PID 1 its own calls). Each
	// container's memory and pids limits bound its one sandbox (runsc runs with --ignore-cgroups). Its exec tmpfs holds
	// runsc's state; the brain's root is the image's (-brain-root, root's, read-only), never a copy its uid could
	// change. runnerd checks that the gVisor release and runsc hash it's given are the ones it was built with, and the
	// brain's hash and root. ipc private: no other container can join its IPC namespace. Its socket volume is its own,
	// mounted by agentd and setup only; PID 1 accepts one connection from agentd's uid, then exits with its task.
	for k := range runners {
		nn, uid := runnerNN(k), runnerUID(k)
		service("runner-"+nn, "runnerd", uid+":"+agentdUID, false, "seccomp:unconfined")
		b.WriteString(`    ipc: private
    mem_limit: ` + runnerMem + `
    memswap_limit: ` + runnerMem + `
    pids_limit: ` + runnerPids + `
    cpu_shares: ` + runnerCPUShares + `
    tmpfs: ["/run/runner:exec,size=` + runnerTmpfs + `,mode=0700,uid=` + uid + `,gid=` + agentdUID + `", "/tmp:size=` + runnerTmp + `"]
`)
		mounts("runnersock-" + nn + ":/run/tacy/runner")
		args("-socket", "/run/tacy/runner/runner.sock", "-agent-uid", agentdUID,
			"-gvisor", gvisorDir, "-gvisor-release", sandbox.GVisorRelease, "-runsc-sha256", runscSum,
			"-brain-root", verifier.BrainRoot, "-brain-sha256", brainSum, "-dir", "/run/runner", "-platform", "systrap", "-rootless",
			"-max", "1", "-one-life")
	}
	launch := cfd.bin != nil && !cfd.confined // the in-container tunnel: gatewayd's launcher (review H1)
	if launch {
		// Root with SETUID and SETGID only (verifier.GatewaydLaunchException): the launcher starts gatewayd as its uid
		// with no capabilities and cloudflared as cftunnel.TunnelUID (gateway/cftunnel launch_linux.go).
		service("agentvm", "gatewayd", "0:0", true)
		s := b.String()
		i := strings.LastIndex(s, "    cap_drop: [ALL]\n") + len("    cap_drop: [ALL]\n")
		b.Reset()
		b.WriteString(s[:i] + "    cap_add: [SETGID, SETUID]\n" + s[i:])
	} else {
		service("agentvm", "gatewayd", gatewaydUID+":"+gatewaydUID, true)
	}
	// Every model call, the reader and image decoding run here: 8 runners' CPU weight (the per-task sandbox design §7, review 2 L5).
	b.WriteString("    cpu_shares: " + gatewaydCPUShares + "\n")
	if !cfd.noListen {
		b.WriteString(`    ports:
      - "8080:8080"
`)
	}
	if launch {
		// /tmp is gatewayd's alone; the tunnel's tmpfs holds the ingress socket (group cloudflared's) and the probe's
		// report (gatewayd's).
		b.WriteString(`    tmpfs: ["/tmp:mode=0700,uid=` + gatewaydUID + `,gid=` + gatewaydUID + `", "` + cftunnel.Dir + `:size=1m,mode=0750,uid=` +
			gatewaydUID + `,gid=` + itoa(cftunnel.TunnelUID) + `"]
`)
	} else {
		b.WriteString("    tmpfs: [/tmp]\n")
	}
	b.WriteString(`    volumes:
      - agentsock:/run/tacy/agent
      - vaultsock:/run/tacy/vault
      - opssock:/run/tacy/ops
      - unlockgw:/run/tacy/unlockgw
`)
	b.WriteString("    environment:\n      HOME: /tmp\n")
	gw := append([]string{"-socket", "/run/tacy/agent/gateway.sock", "-agent-uid", agentdUID, "-vault-socket", "/run/tacy/vault/vault.sock",
		"-listen", ":8080", "-forward", "/run/tacy/agent/http.sock", "-search-provider", searchProvider,
		"-expected-keys", strings.Join(expectedKeys, ",")}, gatewaydFixedArgs(p.kmsID, p.stateURL)...)
	if cfd.noListen {
		gw = append(gw[:6:6], gw[8:]...) // drop "-listen", ":8080"
	}
	gw = append(gw, safetyArgs()...)
	gw = append(gw, pullArgs(keylogGenesis)...)
	if dnsTLS != "" {
		gw = append(gw, "-dns-tls", dnsTLS)
	}
	gw = append(gw, cloudflaredArgs()...)
	args(gw...)
	service("vaultd", "vaultd", vaultdUID+":"+gatewaydUID, false) // primary group: gatewayd's, so its socket is the gateway's to open
	// unlockd's socket for its keys (it joins unlockd's group), and gatewayd's ops socket. No dstack socket.
	b.WriteString(`    group_add: ["` + unlockdUID + `"]
    volumes:
      - vaultsock:/run/tacy/vault
      - opssock:/run/tacy/ops
      - unlockvault:/run/tacy/unlockv
`)
	va := append([]string{"-socket", "/run/tacy/vault/vault.sock", "-gateway-uid", gatewaydUID, "-group-mode"}, vaultdUnlockArgs()...)
	args(append(va, safetyArgs()...)...)
	// unlockd (the keys plan §11.2): the only container with dstack's socket (quotes, never GetKey) and the host tmpfs its
	// keyring survives container restarts in (made by the memory-root pre-launch script, TD memory); it joins
	// gatewayd's group for its unlock socket. No network, no port (verifier.UnlockdRules).
	service("unlockd", "unlockd", unlockdUID+":"+unlockdUID, false)
	b.WriteString(`    group_add: ["` + gatewaydUID + `"]
    volumes:
      - /var/run/dstack.sock:/var/run/dstack.sock
      - ` + verifier.UnlockCacheDir + `:` + verifier.UnlockCacheDir + `
      - unlockagent:/run/tacy/unlock
      - unlockvault:/run/tacy/unlockv
      - unlockgw:/run/tacy/unlockgw
`)
	ua := unlockdArgs(p.kmsID)
	if p.keysInVM {
		ua = append(ua, verifier.UnlockdKeyModeFlag, verifier.KeyProviderNone)
	}
	args(ua...)
	b.WriteString("volumes:\n")
	for _, v := range socketVolumes {
		b.WriteString("  " + v.name + ":\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: \"size=1m,uid=" + v.uid +
			",gid=" + v.gid + ",mode=" + v.mode + "\"\n")
	}
	if cfd.confined {
		c, err := confine(b.String(), ref["cftunnel"])
		if err != nil {
			return "", err
		}
		b.Reset()
		b.WriteString(c)
	}
	// The verifier's rules (every image by digest, no tag, no build:; unlockd's isolation), on what it will see: a
	// production verifier's for the release's form (the tunnel, no -listen, no spike routes), the e2e level's for
	// development composes (unit tests' and --dev-out's, with -listen and the published 8080).
	check := verifier.ComposeImages
	if cfd.bin == nil || !cfd.noListen || cfd.spike || cfd.confined {
		check = verifier.ComposeImagesE2E
	}
	if _, err := check(b.String()); err != nil {
		return "", err
	}
	script, mode := verifier.MemoryRootScript, verifier.KeyProviderKMS
	if p.keysInVM {
		script, mode = "", verifier.KeyProviderNone
	}
	if err := verifier.UnlockdRules(b.String(), &script, mode); err != nil {
		return "", err
	}
	if w := refusedWord(b.String()); w != "" {
		return "", fmt.Errorf("compose.yaml would contain %q, which Phala refuses (terms of use)", w)
	}
	if b.Len() > MaxCompose {
		return "", fmt.Errorf("compose.yaml would be %d bytes; Phala takes at most 200 KiB with the pre-launch script (limit here %d)", b.Len(), MaxCompose)
	}
	return b.String(), nil
}

// writeLayout writes img as an OCI image layout at dir (one image, nothing else), for the release to push.
func writeLayout(dir string, img v1.Image) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	p, err := layout.Write(dir, empty.Index)
	if err != nil {
		return err
	}
	return p.AppendImage(img)
}

// Manifest describes one release (release.json, a release asset). Everything in it can be recomputed from the
// tagged source with scripts/reproduce.sh.
type Manifest struct {
	Schema        string `json:"schema"` // tacy-release/v2 (v1 had no images: the CVM built the binaries)
	Repository    string `json:"repository"`
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	ComposeSHA256 string `json:"compose_sha256"` // sha256(compose.yaml), the signed subject and the attested value
	// sha256(app-compose.json): the exact CVM manifest the release deploys, which the verifier requires (since the
	// app-compose pin; absent in earlier releases).
	AppComposeSHA256 string            `json:"app_compose_sha256,omitempty"`
	Binaries         map[string]string `json:"binaries"`   // name -> sha256 of the binary (linux/amd64)
	Images           map[string]string `json:"images"`     // name -> Registry/<name>@sha256:<digest>, as compose.yaml names them
	BaseImage        string            `json:"base_image"` // every image's base, by digest
	GoVersion        string            `json:"go_version"`
	BuildImage       string            `json:"build_image"`      // the toolchain image the release builds in
	GVisor           *GVisor           `json:"gvisor,omitempty"` // the gVisor release in runnerd's image (since v0.4.0)
	// TunnelSlot is the slot (a: vm-a, b: vm-b) whose tunnel token gatewayd leases (--tunnel-slot; since v1). The next
	// release takes the other one.
	TunnelSlot string `json:"tunnel_slot,omitempty"`
	// GCP is the Google Cloud part (--gcp-out, gcp.go): the guest image files and the boot sets a Google VM of this
	// release must match. Absent: the release runs on Phala only.
	GCP *GCPRelease `json:"gcp,omitempty"`
}

// GVisor is the third-party release an image carries: Google's tarball and the binaries taken from it.
type GVisor struct {
	Release       string            `json:"release"`
	URL           string            `json:"url"`
	TarballSHA256 string            `json:"tarball_sha256"`
	Files         map[string]string `json:"files"` // path under the image's /tacy/gvisor -> sha256
	Image         string            `json:"image"` // the image holding it
}

// AppComposeFile is the app-compose.json the release's CVM attests (verifier.ReleaseAppCompose of compose.yaml, no
// pre-launch script), next to it; AppComposeDeployFile what the deploy sends Phala for it (verifier.DeployAppCompose).
const (
	AppComposeFile       = "app-compose.json"
	AppComposeDeployFile = "app-compose.deploy.json"
)

// Schema is release.json's schema.
const Schema = "tacy-release/v2"

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	check := flag.Bool("check", false, "compare with compose.yaml instead of writing it")
	ociDir := flag.String("oci", "", "also write each image as an OCI image layout in this directory (<dir>/<name>)")
	manifest := flag.String("manifest", "", "also write the release manifest (JSON) to this path")
	version := flag.String("version", "", "release version for the manifest (vX.Y.Z)")
	commit := flag.String("commit", "", "release commit for the manifest")
	kmsFallback := flag.Bool("kms-fallback", agentvm.KMSFallback, "app-compose.json takes keys from the pinned KMS root (key_provider kms) "+
		"instead of making them in the VM (key_provider none, Fix B); the default is pins.go KMSFallback")
	kmsMode := flag.Bool("kms", false, "build the key service's image and write "+KMSComposeFile+" instead (kms.go)")
	kmsAdmin := flag.String("kms-admin-keys", "", "--kms: the admin keys kmsd pins (required, no default; a staging key service needs keys of its own)")
	kmsThreshold := flag.Int("kms-admin-threshold", 1, "--kms: admin signatures an admin document needs")
	kmsID := flag.String("kms-id", "", "--kms: the pinned KMS id (start locked); empty: start empty (genesis)")
	kmsFloor := flag.String("kms-floor", "", "--kms: the lowest release any policy may allow")
	kmsPeers := flag.String("kms-peers", "", "--kms: replica URLs to get M from while locked")
	kmsRole := flag.String("kms-role", kms.RolePrimary, "--kms: primary (leases and the register) or standby (keeps M only)")
	kmsStaging := flag.Bool("kms-staging", false, "--kms: a staging key service (its admin keys may not include a production admin key)")
	kmsRelease := flag.Bool("kms-release", false, "--kms: the production key service (kmsAdminKeys, the release's KMS id; kms.go), what --check and --manifest take")
	ifPinned := flag.Bool("if-pinned", false, "when the release pins (relayAuthKey, kmsID, kmsURLs) aren't set yet, say so and build nothing (CI before the key service's genesis)")
	devOut := flag.String("dev-out", "", "development (throwaways): write the composes into this directory, never over the repo's (dev.go)")
	devPins := flag.String("dev-pins", "", "development: a JSON file of staging pins (relay key, key service, state API) in place of the release's; needs --dev-out")
	devRegistry := flag.String("dev-registry", "", "development: name the images in this registry (host/path) instead of "+Registry+"; needs --dev-out")
	cfdBin := flag.String("cloudflared", "", "spike (vm-fix-b-cloudflared): put this cloudflared binary and its config in gatewayd's image; needs --dev-out")
	cfdSum := flag.String("cloudflared-sha256", "", "spike: the binary's pinned sha256")
	cfdAccess := flag.String("cloudflared-access", "", "spike: team,aud of the Access app cloudflared checks the JWT of")
	cfdSecret := flag.String("tunnel-secret", "", "spike: the vault secret name of the tunnel token")
	cfdSpike := flag.Bool("tunnel-spike-routes", false, "spike: gatewayd's /spike/* test routes on the tunnel")
	cfdConfined := flag.Bool("cloudflared-confined", false, "spike: the confined variant (cloudflared in its own service, cftunnel)")
	cfdNoListen := flag.Bool("no-listen", false, "with --cloudflared (in-container): no gatewayd -listen and no published 8080 (the release always has none)")
	slotFlag := flag.String("tunnel-slot", "", "the release's tunnel slot, a (vm-a) or b (vm-b): required to write the release compose; "+
		"--check and --dev-out take the committed compose.yaml's")
	gcpOut := flag.String("gcp-out", "", "with --manifest: also build the Google Cloud files into this directory and add release.json's gcp section (gcp.go)")
	gcpEndorse := flag.String("gcp-endorsements", "", "only check a release.json's Google Cloud firmware pins against Google's signed endorsements and print them (scripts/reproduce.sh)")
	gcpFetch := flag.String("gcp-fetch", "", "only download dstack's image for Google Cloud into this directory and check its pinned sha256, then exit (release.yml, scripts/reproduce.sh)")
	listen := flag.Bool("listen", false, "development (--dev-out): keep gatewayd's -listen :8080 and the published port beside the release's tunnel, for harnesses that still reach the VM through Phala's gateway")
	flag.Parse()
	if *gcpEndorse != "" {
		if err := gcpEndorsements(*gcpEndorse); err != nil {
			fail(err)
		}
		return
	}
	if *gcpFetch != "" {
		p, err := gcpSource(*gcpFetch)
		if err != nil {
			fail(err)
		}
		fmt.Println(p)
		return
	}
	if *gcpOut != "" && (*manifest == "" || *kmsMode || *devOut != "") {
		fail(fmt.Errorf("--gcp-out goes with --manifest (the agent VM release), not --kms or --dev-out"))
	}
	if *cfdNoListen && (*cfdBin == "" || *cfdConfined) {
		fail(fmt.Errorf("--no-listen needs --cloudflared (in-container); the release has no -listen anyway"))
	}
	if *cfdBin != "" && *devOut == "" {
		fail(fmt.Errorf("--cloudflared is the spike's: it needs --dev-out"))
	}
	if *listen && (*devOut == "" || *cfdBin != "") {
		fail(fmt.Errorf("--listen is for development composes of the release's tunnel (--dev-out, no --cloudflared)"))
	}
	// First, before anything is fetched or built: no release manifest with the Access placeholders.
	if err := manifestPins(*manifest, *kmsMode); err != nil {
		fail(err)
	}
	if err := setCloudflared(*cfdBin, *cfdSum, *cfdAccess, *cfdSecret, *cfdSpike, *cfdConfined); err != nil {
		fail(err)
	}
	if (*cfdBin != "" || *kmsMode) && *slotFlag != "" {
		fail(fmt.Errorf("--tunnel-slot is the release tunnel's (not with --cloudflared or --kms)"))
	}
	slot := ""
	if *cfdBin != "" {
		cfd.noListen = *cfdNoListen
	} else if !*kmsMode {
		// The release's tunnel (vm-v1): the pinned patched cloudflared in gatewayd's container, no -listen, no 8080.
		committed, _ := os.ReadFile("compose.yaml")
		var err error
		if slot, err = tunnelSlot(*slotFlag, *check || *devOut != "", *check, committed); err != nil {
			fail(err)
		}
		if err := setReleaseTunnel(*listen, slot); err != nil {
			fail(err)
		}
	}
	if (*devPins != "" || *devRegistry != "") && *devOut == "" {
		fail(fmt.Errorf("--dev-pins and --dev-registry need --dev-out (a development compose never replaces the repo's)"))
	}
	if *devOut != "" && (*check || *manifest != "") {
		fail(fmt.Errorf("--dev-out writes a development compose: no --check, no --manifest"))
	}
	if err := setDevRegistry(*devRegistry); err != nil {
		fail(err)
	}
	if *devOut != "" {
		if err := os.MkdirAll(*devOut, 0o755); err != nil {
			fail(err)
		}
	}
	if *manifest != "" && (*version == "" || *commit == "") {
		fail(fmt.Errorf("--manifest needs --version and --commit"))
	}
	if *kmsMode {
		if *kmsRelease {
			// Only the release's settings: no flag may change what the committed kms-compose.yaml says.
			var set []string
			flag.Visit(func(f *flag.Flag) {
				if strings.HasPrefix(f.Name, "kms-") && f.Name != "kms-release" {
					set = append(set, "--"+f.Name)
				}
			})
			if *devOut != "" {
				set = append(set, "--dev-out")
			}
			if len(set) > 0 {
				fail(fmt.Errorf("--kms-release takes no other --kms-* flag and no --dev-out (got %s)", strings.Join(set, " ")))
			}
			a, err := releaseKMSArgs()
			if err != nil {
				fail(err)
			}
			kmsMain(*check, *ociDir, "", *manifest, *version, *commit, a)
			return
		}
		if *kmsAdmin == "" {
			fail(fmt.Errorf("--kms needs --kms-release or --kms-admin-keys (no default)"))
		}
		if *check || *manifest != "" {
			fail(fmt.Errorf("--kms --check and --manifest are for the release: use --kms-release"))
		}
		if *devOut != "" && !*kmsStaging {
			fail(fmt.Errorf("--kms --dev-out is for a staging key service: add --kms-staging"))
		}
		kmsMain(false, *ociDir, *devOut, "", "", "", KMSArgs{AdminKeys: *kmsAdmin, AdminThreshold: *kmsThreshold, KMSID: *kmsID, Floor: *kmsFloor, Peers: *kmsPeers,
			Role: *kmsRole, Staging: *kmsStaging})
		return
	}
	if *kmsRelease {
		fail(fmt.Errorf("--kms-release needs --kms"))
	}
	pins := pinned()
	if *ifPinned && *devPins == "" && (pins.relayAuthKey == "" || pins.kmsID == "") {
		fmt.Println("the release pins (relayAuthKey, kmsID) aren't set yet: no agent VM compose at this commit (--if-pinned)")
		return
	}
	if *devPins != "" {
		var err error
		if pins, err = loadDevPins(*devPins); err != nil {
			fail(err)
		}
	}
	pins.keysInVM = !*kmsFallback
	rel, err := build()
	if err != nil {
		fail(err)
	}
	out, err := generateWith(rel, pins)
	if err != nil {
		fail(err)
	}
	h := sha256.Sum256([]byte(out))
	// In the KMS fallback the pre-launch script puts the image stores in TD memory (verifier.MemoryRootScript; the keys plan
	// §11.2); with key_provider none there is none (the disk's key is the TD's).
	var pre []byte
	if *kmsFallback {
		pre = []byte(verifier.MemoryRootScript)
	}
	appCompose, err := verifier.ReleaseAppCompose([]byte(out), pre, *kmsFallback)
	if err != nil {
		fail(err)
	}
	deploy, err := verifier.DeployAppCompose(appCompose)
	if err != nil {
		fail(err)
	}
	ah := sha256.Sum256(appCompose)
	if *check {
		cur, _ := os.ReadFile("compose.yaml")
		if string(cur) != out {
			fmt.Println("compose.yaml is stale or was edited: run go run ./cmd/compose")
			os.Exit(1)
		}
		if cur, _ := os.ReadFile(AppComposeFile); !bytes.Equal(cur, appCompose) {
			fmt.Println(AppComposeFile + " is stale or was edited: run go run ./cmd/compose")
			os.Exit(1)
		}
		if cur, _ := os.ReadFile(AppComposeDeployFile); !bytes.Equal(cur, deploy) {
			fmt.Println(AppComposeDeployFile + " is stale or was edited: run go run ./cmd/compose")
			os.Exit(1)
		}
		fmt.Printf("compose.yaml and %s match the source, the reproducible binaries and their images\n", AppComposeFile)
	} else {
		if err := os.WriteFile(devPath(*devOut, "compose.yaml"), []byte(out), 0o644); err != nil {
			fail(err)
		}
		if err := os.WriteFile(devPath(*devOut, AppComposeFile), appCompose, 0o644); err != nil {
			fail(err)
		}
		if err := os.WriteFile(devPath(*devOut, AppComposeDeployFile), deploy, 0o644); err != nil {
			fail(err)
		}
		fmt.Printf("wrote %s (%d bytes) and %s (%d bytes)\n", devPath(*devOut, "compose.yaml"), len(out), AppComposeFile, len(appCompose))
	}
	fmt.Printf("compose sha256 %x (%d bytes), tunnel slot %s\n", h, len(out), slot)
	fmt.Printf("app-compose sha256 %x (%d bytes)\n", ah, len(appCompose))
	m := Manifest{Schema: Schema, Repository: "https://" + modulePath, Version: *version, Commit: *commit,
		ComposeSHA256: hex.EncodeToString(h[:]), AppComposeSHA256: hex.EncodeToString(ah[:]), Binaries: map[string]string{},
		Images: map[string]string{}, BaseImage: baseImage, GoVersion: goVersion(), BuildImage: image, TunnelSlot: slot}
	for _, b := range rel.Binaries {
		m.Binaries[b.Name] = b.SHA256
		fmt.Printf("%-8s binary sha256 %s\n", b.Name, b.SHA256)
	}
	for _, im := range images {
		if im.gvisor {
			m.GVisor = &GVisor{Release: sandbox.GVisorRelease, URL: sandbox.GVisorURL, TarballSHA256: sandbox.GVisorTarSHA256,
				Files: map[string]string{}, Image: im.name}
			for _, f := range sandbox.GVisorFiles {
				m.GVisor.Files[f[0]] = f[1]
			}
			m.GVisor.Files["LICENSE"] = gvisorLicenseSHA256
		}
	}
	for _, im := range rel.Images {
		m.Images[im.Name] = im.Ref
		fmt.Printf("%-8s image %s\n", im.Name, im.Ref)
		if *ociDir != "" {
			if err := writeLayout(filepath.Join(*ociDir, im.Name), im.img); err != nil {
				fail(err)
			}
		}
	}
	if *ociDir != "" {
		names := make([]string, 0, len(rel.Images))
		for _, im := range rel.Images {
			names = append(names, im.Name)
		}
		sort.Strings(names)
		fmt.Printf("wrote OCI layouts %s/{%s}\n", *ociDir, strings.Join(names, ","))
	}
	if *gcpOut != "" {
		src, err := gcpSource("")
		if err != nil {
			fail(err)
		}
		if m.GCP, err = gcpRelease(src, *gcpOut, ""); err != nil {
			fail(err)
		}
		for _, f := range []string{"gcp-boot.tar.gz", "gcp-data.tar.gz", "gcp-sys-config.json"} {
			fmt.Printf("%-20s sha256 %s\n", f, m.GCP.Guest.Files[f])
		}
		fmt.Printf("Google Cloud: RTMR1 %s RTMR2 %s (computed from dstack %s's image, = the verifier's sets)\n",
			short(m.GCP.Guest.Boot.RTMR1), short(m.GCP.Guest.Boot.RTMR2), m.GCP.Guest.Dstack)
	}
	if *manifest != "" {
		j, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(*manifest, append(j, '\n'), 0o644); err != nil {
			fail(err)
		}
		fmt.Printf("wrote %s\n", *manifest)
	}
}
