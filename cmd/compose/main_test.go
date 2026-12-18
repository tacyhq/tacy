package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"go.yaml.in/yaml/v3"

	agentvm "github.com/tacyhq/tacy"
	"github.com/tacyhq/tacy/gateway"
	"github.com/tacyhq/tacy/safety"
	"github.com/tacyhq/tacy/sandbox"
	"github.com/tacyhq/tacy/verifier"
)

// compose.yaml must be what the current source generates: the reproducible binaries, their images on the pinned
// base (fetched from its registry by digest), and the compose naming them. Skipped with -short (network, builds).
func TestComposeCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binaries and fetches the base image")
	}
	if p := pinned(); p.relayAuthKey == "" || p.kmsID == "" {
		t.Skip("RELEASE BLOCKER: relayAuthKey and kmsID aren't pinned yet (the release's relay key and the key " +
			"service's genesis); compose.yaml is regenerated with them")
	}
	t.Chdir("../..") // restored after the test: later tests read ../../compose.yaml (TestManifestAccessPin)
	cur, _ := os.ReadFile("compose.yaml")
	slot, err := committedSlot(cur)
	if err != nil {
		t.Fatal(err)
	}
	if err := setReleaseTunnel(false, slot); err != nil { // what main sets for the release (cloudflared.go)
		t.Fatal(err)
	}
	defer func() {
		cfd.bin, cfd.sha, cfd.config, cfd.access, cfd.secret, cfd.noListen = nil, "", nil, "", "", false
	}()
	rel, err := build()
	if err != nil {
		t.Fatal(err)
	}
	out, err := generate(rel)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != out {
		t.Fatal("compose.yaml is stale: run go run ./cmd/compose")
	}
}

// devPins are the tests' pins while a release's aren't set: dev keys and hosts that exist nowhere.
var devPins = releasePins{relayAuthKey: "ed25519:" + strings.Repeat("A", 43) + "=", kmsID: "ed25519:" + strings.Repeat("B", 43) + "=",
	stateURL: "https://chat.example", kmsURLs: []string{"https://kms-1.example", "https://kms-2.example"}}

// readCompose is what the layout tests check: compose.yaml once the release's pins are set (TestComposeCurrent
// keeps it what the source generates); until then, the generator's output for compose.yaml's own images and
// binaries with devPins (the committed file predates the key service and is regenerated with the release).
func readCompose(t *testing.T) []byte {
	out, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		out, err = os.ReadFile("compose.yaml") // TestComposeCurrent changed to the module root
	}
	if err != nil {
		t.Fatal(err)
	}
	if p := pinned(); p.relayAuthKey != "" && p.kmsID != "" {
		return out
	}
	gen, err := generateWith(releaseOf(t, out), devPins)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(gen)
}

// releaseOf reads a compose's images (by service) and binaries (its header) back into a Release.
func releaseOf(t *testing.T, compose []byte) *Release {
	t.Helper()
	var doc struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(compose, &doc); err != nil {
		t.Fatal(err)
	}
	r := &Release{}
	runner := "runner-00" // the per-task runners (the per-task sandbox design), each of runnerd's image; v0.23.x's one runner
	if _, ok := doc.Services["runner"]; ok {
		runner = "runner"
	}
	for svc, bin := range map[string]string{"setup": "setup", "agentd": "agentd", runner: "runnerd", "agentvm": "gatewayd", "vaultd": "vaultd", "unlockd": "unlockd"} {
		r.Images = append(r.Images, Image{Name: bin, Ref: doc.Services[svc].Image})
	}
	for _, ln := range strings.Split(string(compose), "\n") {
		f := strings.Fields(strings.TrimPrefix(ln, "#"))
		if strings.HasPrefix(ln, "#   ") && len(f) == 2 && len(f[1]) == 64 {
			r.Binaries = append(r.Binaries, Binary{Name: f[0], SHA256: f[1]})
		}
	}
	return r
}

type service struct {
	Image       string            `yaml:"image"`
	Entrypoint  []string          `yaml:"entrypoint"`
	Command     []string          `yaml:"command"`
	NetworkMode string            `yaml:"network_mode"`
	User        string            `yaml:"user"`
	ReadOnly    bool              `yaml:"read_only"`
	CapDrop     []string          `yaml:"cap_drop"`
	CapAdd      []string          `yaml:"cap_add"`
	SecurityOpt []string          `yaml:"security_opt"`
	Ports       []string          `yaml:"ports"`
	Volumes     []string          `yaml:"volumes"`
	Environment map[string]string `yaml:"environment"`
	GroupAdd    []string          `yaml:"group_add"`
	DependsOn   map[string]struct {
		Condition string `yaml:"condition"`
	} `yaml:"depends_on"`
	Restart      string   `yaml:"restart"`
	Tmpfs        []string `yaml:"tmpfs"`
	MemLimit     string   `yaml:"mem_limit"`
	MemswapLimit string   `yaml:"memswap_limit"`
	PidsLimit    int      `yaml:"pids_limit"`
	CPUShares    int      `yaml:"cpu_shares"`
	IPC          string   `yaml:"ipc"`
	Ulimits      struct {
		Core *int `yaml:"core"`
	} `yaml:"ulimits"`
	Logging struct {
		Driver string `yaml:"driver"`
	} `yaml:"logging"`
}

type volume struct {
	DriverOpts map[string]string `yaml:"driver_opts"`
}

func services(t *testing.T) map[string]service {
	s, _ := composeDoc(t)
	return s
}

func composeDoc(t *testing.T) (map[string]service, map[string]volume) {
	var doc struct {
		Services map[string]service `yaml:"services"`
		Volumes  map[string]volume  `yaml:"volumes"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(readCompose(t)))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc.Services, doc.Volumes
}

// Nothing a provider's key protects (the keys plan, v0.20.0): no environment variable from the deployer (no ${…} at all),
// no volume on the disk (every volume a tmpfs), no container logs (logging none on every service).
func TestComposeNothingOnTheDisk(t *testing.T) {
	out := string(readCompose(t))
	if strings.Contains(out, "${") {
		t.Error("compose.yaml takes a variable from the deployer")
	}
	svcs, vols := composeDoc(t)
	for name, s := range svcs {
		if s.Logging.Driver != "none" {
			t.Errorf("%s: logging %q", name, s.Logging.Driver)
		}
		// No core dumps (a crash would write the process's memory to its writable layer on the disk).
		if s.Ulimits.Core == nil || *s.Ulimits.Core != 0 {
			t.Errorf("%s: ulimits core isn't 0", name)
		}
		for k, v := range s.Environment {
			if k != "HOME" || v != "/tmp" || name != "agentvm" {
				t.Errorf("%s: env %s", name, k)
			}
		}
		for _, v := range s.Volumes {
			src := strings.SplitN(v, ":", 2)[0]
			if strings.HasPrefix(src, "/") {
				// Only unlockd binds a host path: dstack's socket and the host tmpfs of its keyring (TD memory); with
				// key_provider none setup binds that tmpfs too, to give it to unlockd's uid (no pre-launch script).
				ok := name == "unlockd" && (src == "/var/run/dstack.sock" || src == verifier.UnlockCacheDir)
				ok = ok || (name == "setup" && src == verifier.UnlockCacheDir && !agentvm.KMSFallback)
				// agentd's task queue (V1-DESIGN §6.2): the host tmpfs setup makes for agentd alone (key_provider none).
				ok = ok || ((name == "setup" || name == "agentd") && src == verifier.TasksDir && !agentvm.KMSFallback)
				if !ok {
					t.Errorf("%s: host path %s", name, v)
				}
			} else if _, ok := vols[src]; !ok {
				t.Errorf("%s: volume %s isn't declared", name, src)
			}
		}
	}
	if len(vols) != len(socketVolumes) {
		t.Errorf("%d volumes, want only the %d socket directories", len(vols), len(socketVolumes))
	}
	for name, v := range vols {
		if v.DriverOpts["type"] != "tmpfs" || v.DriverOpts["device"] != "tmpfs" || !strings.HasPrefix(v.DriverOpts["o"], "size=1m,") {
			t.Errorf("volume %s isn't a tmpfs: %v", name, v.DriverOpts)
		}
	}
	for _, flag := range []string{"-storage", "-conn-file"} {
		if strings.Contains(out, `"`+flag+`"`) {
			t.Errorf("compose.yaml still has %s", flag)
		}
	}
	gw := " " + strings.Join(svcs["agentvm"].Command, " ") + " "
	if !strings.Contains(gw, " -search-provider "+searchProvider+" ") || !strings.Contains(gw, " -expected-keys "+strings.Join(expectedKeys, ",")+" ") {
		t.Errorf("gatewayd: %s", gw)
	}
}

// the keys plan §11.2: agentd and vaultd take their keys from unlockd only, over their own sockets; unlockd pins the KMS
// id and reaches the holders only through gatewayd's unlock socket; gatewayd reads the holders' URLs from the
// policy (checked against the same KMS id) on our domain only; no key service (kmsd) is named; agentd keeps its state
// at the chat Worker (sealed). Only unlockd has dstack's socket. The verifier reads the same flags (checkKMSID,
// UnlockdRules).
func TestComposeKeyService(t *testing.T) {
	p := pinned()
	if p.kmsID == "" {
		p = devPins
	}
	svcs := services(t)
	cmd := func(s string) string { return " " + strings.Join(svcs[s].Command, " ") + " " }
	agentd, vaultd, gw, ud := cmd("agentd"), cmd("vaultd"), cmd("agentvm"), cmd("unlockd")
	if !strings.Contains(agentd, " -unlock-socket /run/tacy/unlock/agentd.sock ") || !strings.Contains(agentd, " -state relay ") ||
		strings.Contains(agentd, "-kms-") {
		t.Errorf("agentd: %s", agentd)
	}
	if !strings.Contains(vaultd, " -unlock-socket /run/tacy/unlockv/vaultd.sock ") || !strings.Contains(vaultd, " -ops-socket /run/tacy/ops/gateway.sock ") ||
		strings.Contains(vaultd, "-kms-") {
		t.Errorf("vaultd: %s", vaultd)
	}
	if !strings.Contains(ud, " -kms-key "+p.kmsID+" ") || !strings.Contains(ud, " -gateway-socket /run/tacy/unlockgw/gateway.sock ") ||
		!strings.Contains(ud, " -agent-uid "+agentdUID+" ") || !strings.Contains(ud, " -vault-uid "+vaultdUID+" ") ||
		!strings.Contains(ud, " -cache-dir "+verifier.UnlockCacheDir+" ") || strings.Contains(ud, "-dev-") {
		t.Errorf("unlockd: %s", ud)
	}
	if !strings.Contains(gw, " -state-url "+p.stateURL+" ") || !strings.Contains(gw, " -kms-key "+p.kmsID+" ") ||
		!strings.Contains(gw, " -unlock-domain "+unlockDomain+" ") || !strings.Contains(gw, " -unlockd-uid "+unlockdUID+" ") ||
		strings.Contains(gw, "-kms-url") || strings.Contains(gw, "-dev-fixed-http") {
		t.Errorf("gatewayd: %s", gw)
	}
	for name, s := range svcs {
		for _, v := range s.Volumes {
			if strings.HasPrefix(v, "/var/run/dstack.sock") && name != "unlockd" {
				t.Errorf("%s mounts dstack's socket", name)
			}
		}
	}
	keys, urls, err := composeKMSArgs(string(readCompose(t)))
	if err != nil || len(keys) != 1 || keys[0] != p.kmsID || len(urls) != 0 {
		t.Errorf("what the verifier reads: %v %v %v", keys, urls, err)
	}
	// Without the pins nothing is generated.
	for _, bad := range []releasePins{{relayAuthKey: devPins.relayAuthKey}, {relayAuthKey: devPins.relayAuthKey, kmsID: devPins.kmsID}} {
		if _, err := generateWith(releaseOf(t, readCompose(t)), bad); err == nil {
			t.Errorf("a compose without the key pins: %+v", bad)
		}
	}
}

// composeKMSArgs reads every -kms-key and -kms-url value, as the verifier does.
func composeKMSArgs(compose string) (keys, urls []string, err error) {
	var doc struct {
		Services map[string]struct {
			Command []string `yaml:"command"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(compose), &doc); err != nil {
		return nil, nil, err
	}
	for _, s := range doc.Services {
		for i := 0; i+1 < len(s.Command); i++ {
			switch s.Command[i] {
			case "-kms-key":
				if !slices.Contains(keys, s.Command[i+1]) {
					keys = append(keys, s.Command[i+1])
				}
			case "-kms-url":
				urls = append(urls, s.Command[i+1])
			}
		}
	}
	return keys, urls, nil
}

// The process layout of docs/21 and the split-key unlock: only gatewayd (service agentvm) has a network; agentd,
// the runner (the brain's gVisor sandbox), vaultd, unlockd and setup have none. Only unlockd has dstack's socket. The keys go to vaultd only, the run token to agentd only.
// Every image is ours, by digest, and runs the binary of its name. Only setup adds capabilities; only the runner
// has Docker's seccomp profile off.
func TestComposeLayout(t *testing.T) {
	out := readCompose(t)
	if len(out) > MaxCompose {
		t.Fatalf("compose.yaml is %d bytes (limit %d)", len(out), MaxCompose)
	}
	images, err := verifier.ComposeImages(string(out))
	if err != nil {
		t.Fatal(err)
	}
	byName := services(t)
	binOf := map[string]string{"setup": "setup", "agentd": "agentd", "agentvm": "gatewayd", "vaultd": "vaultd", "unlockd": "unlockd"}
	for k := range runners {
		binOf["runner-"+runnerNN(k)] = "runnerd"
	}
	if len(byName) != len(binOf) || len(images) != len(binOf) || runners != 28 {
		t.Fatalf("%d services, %d runners", len(byName), runners)
	}
	for name, bin := range binOf {
		s, ok := byName[name]
		if !ok {
			t.Fatalf("no service %s", name)
		}
		if !strings.HasPrefix(s.Image, Registry+"/"+bin+"@sha256:") || len(s.Entrypoint) != 1 || s.Entrypoint[0] != "/tacy/"+bin {
			t.Errorf("%s: image %s, entrypoint %v", name, s.Image, s.Entrypoint)
		}
		if (s.NetworkMode == "none") != (name != "agentvm") {
			t.Errorf("%s: network_mode %q", name, s.NetworkMode)
		}
		if len(s.Ports) > 0 { // vm-v1: the tunnel is the only way in, so not even gatewayd publishes one
			t.Errorf("%s: published ports %v", name, s.Ports)
		}
		sec := []string{"no-new-privileges:true"}
		if verifier.RunnerContainer(name) {
			sec = append(sec, "seccomp:unconfined")
		}
		if !s.ReadOnly || len(s.CapDrop) != 1 || s.CapDrop[0] != "ALL" || strings.Join(s.SecurityOpt, ",") != strings.Join(sec, ",") {
			t.Errorf("%s isn't hardened: %v", name, s.SecurityOpt)
		}
		// setup's three, and gatewayd's launcher's two (review H1: it starts gatewayd and cloudflared as their uids).
		if (len(s.CapAdd) > 0) != (name == "setup" || name == "agentvm") ||
			name == "agentvm" && strings.Join(s.CapAdd, ",") != "SETGID,SETUID" {
			t.Errorf("%s: cap_add %v", name, s.CapAdd)
		}
		for _, env := range []string{"TINFOIL_API_KEY", "TAVILY_API_KEY", "BRAVE_SEARCH_API_KEY", "EXA_API_KEY", "AGENT_VM_TOKEN", "SEARCH_PROVIDER"} {
			if _, ok := s.Environment[env]; ok {
				t.Errorf("%s: %s in the env (keys come from the key service)", name, env)
			}
		}
		for _, v := range s.Volumes {
			if strings.Contains(v, "dstack.sock") && name != "unlockd" {
				t.Errorf("%s mounts dstack's socket", name)
			}
		}
		if name == "setup" {
			if s.User != "0:0" || s.Restart != "no" || strings.Join(s.CapAdd, ",") != "CHOWN,DAC_OVERRIDE,FOWNER" || len(s.Environment) != 0 {
				t.Errorf("setup: user %q restart %q caps %v env %v", s.User, s.Restart, s.CapAdd, s.Environment)
			}
			continue
		}
		// No long-running process is root but gatewayd's launcher (which runs gatewayd as gatewaydUID, with -tunnel-uid);
		// each waits for setup.
		launcher := name == "agentvm" && s.User == "0:0" && strings.Contains(strings.Join(s.Command, " "), "-tunnel-uid 10006 ")
		if s.User == "" || strings.HasPrefix(s.User, "0") && !launcher || s.DependsOn["setup"].Condition != "service_completed_successfully" ||
			s.Restart != "unless-stopped" {
			t.Errorf("%s: user %q, depends_on %v, restart %q", name, s.User, s.DependsOn, s.Restart)
		}
	}
	if !strings.Contains(strings.Join(byName["unlockd"].Volumes, " "), "/var/run/dstack.sock:/var/run/dstack.sock") {
		t.Error("unlockd doesn't mount dstack's socket")
	}
	if byName["unlockd"].User != unlockdUID+":"+unlockdUID || strings.Join(byName["unlockd"].GroupAdd, ",") != gatewaydUID ||
		strings.Join(byName["vaultd"].GroupAdd, ",") != unlockdUID {
		t.Errorf("unlockd's uid or groups: %v %v %v", byName["unlockd"].User, byName["unlockd"].GroupAdd, byName["vaultd"].GroupAdd)
	}
	agentd, gw, setup := byName["agentd"], byName["agentvm"], strings.Join(byName["setup"].Command, " ")
	if agentd.User != agentdUID+":"+agentdUID || !strings.Contains(strings.Join(gw.Command, " "), "-agent-uid "+agentdUID+" ") {
		t.Error("agentd's uid and gatewayd's -agent-uid differ")
	}
	if byName["vaultd"].User != vaultdUID+":"+gatewaydUID || gw.User != "0:0" {
		t.Error("uids")
	}
	uids := map[string]bool{agentdUID: true, gatewaydUID: true, vaultdUID: true, unlockdUID: true, "10006": true}
	for k := range runners { // each runner its own uid, none another process's, in agentd's group
		u := byName["runner-"+runnerNN(k)].User
		if uid, gid, _ := strings.Cut(u, ":"); uid != itoa(20000+k) || gid != agentdUID || uids[uid] {
			t.Errorf("runner-%s: user %q", runnerNN(k), u)
		}
		uids[strings.Split(u, ":")[0]] = true
	}
	if strings.Join(agentd.GroupAdd, ",") != gatewaydUID+","+unlockdUID {
		t.Errorf("agentd's groups %v", agentd.GroupAdd)
	}
	// The socket directories, set by setup (and by their tmpfs options): one per runner, its uid's, agentd's group.
	if !strings.Contains(strings.Join(agentd.Command, " "), "-runners 28 -runner-uid 20000 -runner-dir /run/tacy ") ||
		strings.Contains(strings.Join(agentd.Command, " "), "-runner-socket") ||
		!strings.Contains(setup, "-dir /run/tacy/agent="+agentdUID+":"+gatewaydUID+":0770") ||
		!strings.Contains(setup, "-dir /run/tacy/vault="+vaultdUID+":"+gatewaydUID+":0750") {
		t.Errorf("agentd %v, setup: %s", agentd.Command, setup)
	}
	for k := range runners {
		if !strings.Contains(setup+" ", "-dir /run/tacy/runner-"+runnerNN(k)+"="+itoa(20000+k)+":"+agentdUID+":0750 ") {
			t.Errorf("setup makes no directory for runner-%s: %s", runnerNN(k), setup)
		}
	}
	// Each socket directory is mounted only by its two containers (and setup): a runner's only by it and agentd.
	who := map[string]string{"agentsock": "agentd agentvm setup", "vaultsock": "agentvm setup vaultd", "opssock": "agentvm setup vaultd",
		"unlockagent": "agentd setup unlockd", "unlockvault": "setup unlockd vaultd", "unlockgw": "agentvm setup unlockd"}
	for k := range runners {
		who["runnersock-"+runnerNN(k)] = "agentd runner-" + runnerNN(k) + " setup"
	}
	names := slices.Sorted(maps.Keys(byName))
	for vol, want := range who {
		var got []string
		for _, name := range names {
			for _, v := range byName[name].Volumes {
				if strings.HasPrefix(v, vol+":") {
					got = append(got, name)
				}
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("volume %s mounted by %v", vol, got)
		}
	}
	if _, vols := composeDoc(t); len(vols) != len(who) {
		t.Errorf("%d volumes, want %d", len(vols), len(who))
	}
}

// The runners (docs/22, the per-task sandbox design §3): rootless runsc on systrap from their image's gVisor, the pinned release and runsc
// named (runnerd refuses others), the brain's root from the image with its pin, one sandbox per container life (-max
// 1 -one-life), only agentd's uid allowed, each its own uid, private IPC, container limits and CPU weight that bound
// its one sandbox, an exec tmpfs for runsc's state, and nothing of the other processes or runners: only its own
// socket volume, no environment, no groups. agentd's and gatewayd's CPU weights are 4 and 8 runners'.
func TestComposeRunner(t *testing.T) {
	svcs := services(t)
	brain := ""
	for _, ln := range strings.Split(string(readCompose(t)), "\n") {
		if f := strings.Fields(ln); len(f) == 3 && f[0] == "#" && f[1] == "brain" {
			brain = f[2]
		}
	}
	if len(brain) != 64 {
		t.Fatal("no brain hash in the header")
	}
	want := []string{"-socket", "/run/tacy/runner/runner.sock", "-agent-uid", agentdUID, "-gvisor", gvisorDir,
		"-gvisor-release", sandbox.GVisorRelease, "-runsc-sha256", sandbox.GVisorFiles[0][1], "-brain-root", "/tacy/brain-root",
		"-brain-sha256", brain, "-dir", "/run/runner", "-platform", "systrap", "-rootless", "-max", "1", "-one-life"}
	for k := range runners {
		nn, uid := runnerNN(k), itoa(20000+k)
		r := svcs["runner-"+nn]
		if !slices.Equal(r.Command, want) {
			t.Errorf("runner-%s's command %v", nn, r.Command)
		}
		if r.MemLimit != "256m" || r.MemswapLimit != "256m" || r.PidsLimit != 128 || r.CPUShares != 1024 || r.IPC != "private" {
			t.Errorf("runner-%s: limits %s %s %d, cpu %d, ipc %q", nn, r.MemLimit, r.MemswapLimit, r.PidsLimit, r.CPUShares, r.IPC)
		}
		if strings.Join(r.Tmpfs, " ") != "/run/runner:exec,size=32m,mode=0700,uid="+uid+",gid="+agentdUID+" /tmp:size=16m" {
			t.Errorf("runner-%s: tmpfs %v", nn, r.Tmpfs)
		}
		if strings.Join(r.Volumes, " ") != "runnersock-"+nn+":/run/tacy/runner" || len(r.Environment) != 0 || len(r.GroupAdd) != 0 || len(r.Ports) != 0 {
			t.Errorf("runner-%s: volumes %v env %v groups %v", nn, r.Volumes, r.Environment, r.GroupAdd)
		}
		if r.Image != svcs["runner-00"].Image {
			t.Errorf("runner-%s: image %s", nn, r.Image)
		}
	}
	if svcs["agentd"].CPUShares != 4096 || svcs["agentvm"].CPUShares != 8192 {
		t.Errorf("CPU weights: agentd %d, gatewayd %d", svcs["agentd"].CPUShares, svcs["agentvm"].CPUShares)
	}
	for name, s := range svcs {
		if (s.CPUShares != 0) != (name == "agentd" || name == "agentvm" || verifier.RunnerContainer(name)) || (s.IPC != "") != verifier.RunnerContainer(name) {
			t.Errorf("%s: cpu_shares %d, ipc %q", name, s.CPUShares, s.IPC)
		}
	}
	if sandbox.CheckPins(sandbox.GVisorRelease, sandbox.GVisorFiles[0][1]) != nil || sandbox.CheckPins("20250101.0", sandbox.GVisorFiles[0][1]) == nil ||
		sandbox.CheckPins(sandbox.GVisorRelease, strings.Repeat("0", 64)) == nil {
		t.Error("CheckPins")
	}
	// Nothing else privileged anywhere (the strict decoder above refuses unknown keys such as privileged, pid,
	// userns_mode, devices or cgroup).
	for _, ln := range strings.Split(string(readCompose(t)), "\n") {
		if strings.Contains(ln, "seccomp") && !strings.Contains(ln, `security_opt: ["no-new-privileges:true", "seccomp:unconfined"]`) {
			t.Errorf("seccomp line %q", ln)
		}
	}
	if n := strings.Count(string(readCompose(t)), "seccomp:unconfined"); n != runners {
		t.Errorf("seccomp:unconfined %d times", n)
	}
}

// compose.yaml is what the generator writes for compose.yaml's own images and binaries, offline (no build, no
// network): a change to the generator's structure that isn't in compose.yaml fails here even with -short.
// TestComposeCurrent (not -short) also rebuilds every binary and image, and go run ./cmd/compose --check is that.
// A branch that changes the structure without a release build regenerates the file this way with
// TACY_COMPOSE_RESHAPE=1 (compose.yaml, app-compose.json and app-compose.deploy.json; the images and binaries stay
// the committed ones until the release's go run ./cmd/compose, which --check then compares against the source).
func TestComposeShape(t *testing.T) {
	cur, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p := pinned(); p.relayAuthKey == "" || p.kmsID == "" {
		t.Skip("the release pins aren't set")
	}
	slot, err := committedSlot(cur)
	if err != nil {
		t.Fatal(err)
	}
	saved := cfd
	defer func() { cfd = saved }()
	// What setReleaseTunnel sets, without the binary: generateWith reads only that one is set, and its pin.
	cfd.bin, cfd.sha, cfd.access, cfd.secret, cfd.noListen = []byte{0}, ReleaseCloudflaredSHA256, releaseAccessTeam+","+releaseAccessAUD, tunnelSlots[slot], true
	out, err := generate(releaseOf(t, cur))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("TACY_COMPOSE_RESHAPE") == "1" {
		ac, err := agentvm.ReleaseAppCompose([]byte(out))
		if err != nil {
			t.Fatal(err)
		}
		deploy, err := verifier.DeployAppCompose(ac)
		if err != nil {
			t.Fatal(err)
		}
		for name, b := range map[string][]byte{"compose.yaml": []byte(out), AppComposeFile: ac, AppComposeDeployFile: deploy} {
			if err := os.WriteFile("../../"+name, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("wrote compose.yaml (%d bytes), %s and %s with the committed images and binaries", len(out), AppComposeFile, AppComposeDeployFile)
		return
	}
	if string(cur) != out {
		t.Fatal("compose.yaml's structure isn't the generator's: run go run ./cmd/compose (or, without a build, TACY_COMPOSE_RESHAPE=1 go test -run TestComposeShape ./cmd/compose)")
	}
}

// Phala refuses a compose with a refused word in it (terms of use).
func TestComposeNoRefusedWords(t *testing.T) {
	if w := refusedWord(string(readCompose(t))); w != "" {
		t.Fatalf("compose.yaml contains %q", w)
	}
}

// fakeBase stands in for the distroless base (offline): one layer, an OCI manifest.
func fakeBase(t *testing.T) v1.Image {
	t.Helper()
	img, err := buildImage(mutate.MediaType(empty.Image, types.OCIManifestSchema1), "base", []byte("base"))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// An image is the base plus one layer: /tacy/ (0755) and /tacy/<name> (0555), root-owned, time 0, nothing else;
// the entrypoint is the binary. The same binary gives the same digest; another binary another one. The OCI layout
// holds exactly that image.
func TestImageLayout(t *testing.T) {
	base := fakeBase(t)
	bin := []byte("\x7fELF not really a binary")
	img, err := buildImage(base, "agentd", bin)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := buildImage(fakeBase(t), "agentd", append([]byte{}, bin...))
	other, _ := buildImage(base, "agentd", append(append([]byte{}, bin...), 0))
	d1, _ := img.Digest()
	d2, _ := again.Digest()
	d3, _ := other.Digest()
	if d1 != d2 || d1 == d3 {
		t.Fatalf("digests %s %s %s", d1, d2, d3)
	}
	layers, _ := img.Layers()
	baseLayers, _ := base.Layers()
	if len(layers) != len(baseLayers)+1 {
		t.Fatalf("%d layers on a %d-layer base", len(layers), len(baseLayers))
	}
	top := layers[len(layers)-1]
	if mt, _ := top.MediaType(); mt != types.OCILayer {
		t.Fatalf("layer media type %s", mt)
	}
	rc, err := top.Compressed()
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(rc)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var got []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || h.ModTime.Unix() != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s: owner %d:%d %q:%q, time %v", h.Name, h.Uid, h.Gid, h.Uname, h.Gname, h.ModTime)
		}
		got = append(got, h.Name)
		switch h.Name {
		case "tacy/":
			if h.Mode != 0o755 || h.Typeflag != tar.TypeDir {
				t.Errorf("tacy/: %o", h.Mode)
			}
		case "tacy/agentd":
			b, _ := io.ReadAll(tr)
			if h.Mode != 0o555 || h.Typeflag != tar.TypeReg || !bytes.Equal(b, bin) {
				t.Errorf("tacy/agentd: mode %o", h.Mode)
			}
		default:
			t.Errorf("unexpected entry %s", h.Name)
		}
	}
	if len(got) != 2 {
		t.Fatalf("entries %v", got)
	}
	cf, _ := img.ConfigFile()
	if strings.Join(cf.Config.Entrypoint, " ") != "/tacy/agentd" || len(cf.Config.Cmd) != 0 || cf.Created.Unix() != 0 ||
		cf.History[len(cf.History)-1].Created.Unix() != 0 {
		t.Fatalf("config %+v", cf.Config)
	}
	if mt, _ := img.MediaType(); mt != types.OCIManifestSchema1 {
		t.Fatalf("manifest media type %s", mt)
	}
	dir := t.TempDir()
	if err := writeLayout(dir, img); err != nil {
		t.Fatal(err)
	}
	idx, err := layout.ImageIndexFromPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	im, _ := idx.IndexManifest()
	if len(im.Manifests) != 1 || im.Manifests[0].Digest != d1 || len(im.Manifests[0].Annotations) != 0 {
		t.Fatalf("layout index %+v", im)
	}
}

// The binary layer is deterministic: the same bytes give the same gzip'd tar.
func TestBinaryLayerDeterministic(t *testing.T) {
	a, _ := binaryLayer("x", []byte("abc"))
	b, _ := binaryLayer("x", []byte("abc"))
	if !bytes.Equal(a, b) {
		t.Fatal("layer isn't deterministic")
	}
}

// layerEntries lists a gzip'd tar layer: name -> mode, and each file's sha256; it fails on anything not 0:0 at time 0.
func layerEntries(t *testing.T, gz []byte) (map[string]int64, map[string]string, []string) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	modes, sums, order := map[string]int64{}, map[string]string{}, []string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || h.ModTime.Unix() != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s: owner %d:%d, time %v", h.Name, h.Uid, h.Gid, h.ModTime)
		}
		modes[h.Name] = h.Mode
		order = append(order, h.Name)
		if h.Typeflag == tar.TypeReg {
			b, _ := io.ReadAll(tr)
			s := sha256.Sum256(b)
			sums[h.Name] = hex.EncodeToString(s[:])
		}
	}
	return modes, sums, order
}

// A layer of several files: sorted, each after its directories (0755), files 0555; one file gives exactly the
// single-binary layer's bytes (the other images' digests don't move). Bad paths are refused.
func TestFilesLayer(t *testing.T) {
	gz, err := filesLayer([]file{{path: "runnerd", data: []byte("r")}, {path: "gvisor/gvisor-bin/x", data: []byte("x")}, {path: "brain", data: []byte("b")}, {path: "gvisor/runsc", data: []byte("s")}})
	if err != nil {
		t.Fatal(err)
	}
	modes, _, order := layerEntries(t, gz)
	want := "tacy/ tacy/brain tacy/gvisor/ tacy/gvisor/gvisor-bin/ tacy/gvisor/gvisor-bin/x tacy/gvisor/runsc tacy/runnerd"
	if strings.Join(order, " ") != want {
		t.Fatalf("entries %v", order)
	}
	for n, m := range modes {
		if (strings.HasSuffix(n, "/") && m != 0o755) || (!strings.HasSuffix(n, "/") && m != 0o555) {
			t.Errorf("%s: %o", n, m)
		}
	}
	one, _ := filesLayer([]file{{path: "agentd", data: []byte("a")}})
	bin, _ := binaryLayer("agentd", []byte("a"))
	if !bytes.Equal(one, bin) {
		t.Fatal("single-file layer differs")
	}
	for _, bad := range []string{"", "/abs", "dir/", "../x", "a/../../x"} {
		if _, err := filesLayer([]file{{path: bad, data: []byte("x")}}); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
}

// runnerd's layer (the per-task sandbox design §3): the brain is the only file of /tacy/brain-root, the directory and the binary root's
// and mode 0555 (runnerd's -brain-root refuses anything another uid could write: sandbox.CheckBrainRoot); the other
// directories 0755 as before. A directory of its own mode holds only its one file.
func TestRunnerdLayerBrainRoot(t *testing.T) {
	var with []withBin
	for _, im := range images {
		if im.name == "runnerd" {
			with = im.with
		}
	}
	if len(with) != 1 || with[0].bin != "brain" || "/tacy/"+with[0].path != verifier.BrainRoot+"/brain" || with[0].dirMode != 0o555 {
		t.Fatalf("runnerd's image holds %+v", with)
	}
	gz, err := filesLayer([]file{{path: "runnerd", data: []byte("r")}, {path: with[0].path, data: []byte("b"), dirMode: with[0].dirMode}})
	if err != nil {
		t.Fatal(err)
	}
	modes, _, order := layerEntries(t, gz)
	if strings.Join(order, " ") != "tacy/ tacy/brain-root/ tacy/brain-root/brain tacy/runnerd" {
		t.Fatalf("entries %v", order)
	}
	if modes["tacy/"] != 0o755 || modes["tacy/brain-root/"] != 0o555 || modes["tacy/brain-root/brain"] != 0o555 || modes["tacy/runnerd"] != 0o555 {
		t.Fatalf("modes %v", modes)
	}
	for name, fs := range map[string][]file{
		"a second file in it":       {{path: "brain-root/brain", data: []byte("b"), dirMode: 0o555}, {path: "brain-root/x", data: []byte("x")}},
		"a subdirectory in it":      {{path: "brain-root/brain", data: []byte("b"), dirMode: 0o555}, {path: "brain-root/d/x", data: []byte("x")}},
		"its directory made before": {{path: "brain-root/a", data: []byte("a")}, {path: "brain-root/brain", data: []byte("b"), dirMode: 0o555}},
	} {
		if _, err := filesLayer(fs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// gVisor in runnerd's image: exactly the pinned binaries from the pinned tarball and its license, under /tacy/gvisor; a tarball
// that isn't the pinned one is refused, wherever it comes from. Skipped with -short (downloads 167 MB once, then
// the user's cache).
func TestGVisorLayer(t *testing.T) {
	if testing.Short() {
		t.Skip("needs gVisor's release tarball")
	}
	tb, err := gvisorTarball()
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gvisorLayer(tb)
	if err != nil {
		t.Fatal(err)
	}
	modes, sums, _ := layerEntries(t, gz)
	if len(modes) != 4+len(sandbox.GVisorFiles) || modes["tacy/"] != 0o755 || modes["tacy/gvisor/"] != 0o755 || modes["tacy/gvisor/gvisor-bin/"] != 0o755 {
		t.Fatalf("entries %v", modes)
	}
	// gVisor's license ships next to its binaries, read-only, the pinned text.
	if p := "tacy/gvisor/LICENSE"; sums[p] != gvisorLicenseSHA256 || modes[p] != 0o444 {
		t.Errorf("%s: %s %o", p, sums[p], modes[p])
	}
	for _, f := range sandbox.GVisorFiles {
		if p := "tacy/gvisor/" + f[0]; sums[p] != f[1] || modes[p] != 0o555 {
			t.Errorf("%s: %s %o", p, sums[p], modes[p])
		}
	}
	again, _ := gvisorLayer(tb)
	if !bytes.Equal(gz, again) {
		t.Fatal("gVisor layer isn't deterministic")
	}
	// Another tarball: refused by its hash; a damaged one (its pin aside) by the binaries' hashes or bzip2.
	bad := filepath.Join(t.TempDir(), "gvisor.tar.bz2")
	os.WriteFile(bad, append(append([]byte{}, tb[:len(tb)/2]...), 0), 0o644)
	t.Setenv("TACY_GVISOR_TARBALL", bad)
	if _, err := gvisorTarball(); err == nil || !strings.Contains(err.Error(), "isn't the pinned") {
		t.Fatalf("other tarball: %v", err)
	}
	cut := append([]byte{}, tb[:len(tb)/3]...)
	if _, err := gvisorLayer(cut); err == nil {
		t.Fatal("cut tarball accepted")
	}
}

// The firm key log: the compose pins either the admin keys or the key log genesis (with the carried chat policy and
// the key log source for gatewayd), never both; and every guard process gets the same trust roots.
func TestTrustArgs(t *testing.T) {
	legacy := strings.Join(trustArgs(adminKeys, "", keylogCarry), " ")
	if !strings.Contains(legacy, "-admin-keys "+adminKeys) || strings.Contains(legacy, "-keylog") {
		t.Errorf("without a genesis: %s", legacy)
	}
	g := strings.Repeat("ab", 32)
	logged := strings.Join(trustArgs(adminKeys, g, keylogCarry), " ")
	if strings.Contains(logged, "-admin-keys") || !strings.Contains(logged, "-keylog-genesis "+g) || !strings.Contains(logged, "-keylog-carry "+keylogCarry) ||
		!strings.Contains(logged, "-operator-key "+operatorKey) {
		t.Errorf("with a genesis: %s", logged)
	}
	if !strings.Contains(legacy, "-personal-spaces") || !strings.Contains(logged, "-personal-spaces") {
		t.Error("f_chat's VM is the shared chat VM: people's personal spaces run there")
	}
	if keylogCarry != safety.ChatPolicyV1+","+safety.ChatPolicyV2 || !strings.HasPrefix(safety.ChatPolicyV2, "b1cf194b") {
		t.Error("the carried documents are the two chat policies the old admin key signed (v2 in force)")
	}
	if p := strings.Join(pullArgs(g), " "); !strings.Contains(p, "-keylog-url "+keylogURL) || !strings.Contains(p, "-safety-url "+safetyURL) {
		t.Errorf("gatewayd pulls: %s", p)
	}
	if p := strings.Join(pullArgs(""), " "); strings.Contains(p, "-keylog-url") {
		t.Errorf("no key log without a genesis: %s", p)
	}
	// The generated compose matches the constants: each of agentd, gatewayd and vaultd gets safetyArgs().
	out := string(readCompose(t))
	want := flowArgs(safetyArgs())
	if n := strings.Count(out, want); n != 3 {
		t.Errorf("safety args in %d services, want 3 (%s)", n, want)
	}
	if (keylogGenesis == "") == strings.Contains(out, "-keylog-genesis") {
		t.Error("compose.yaml and keylogGenesis disagree")
	}
}

// flowArgs is how args appear inside a service's command flow sequence.
func flowArgs(a []string) string {
	q := make([]string, len(a))
	for i, s := range a {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

// the keys plan §3.4: agentd checks the relay's signatures with the pinned public key (no token in any environment), and
// gatewayd resolves names over TLS to the pinned resolver. The generator refuses to write a compose without the key.
func TestTransportArgs(t *testing.T) {
	a := " " + strings.Join(agentdArgs("ed25519:k"), " ") + " "
	if !strings.Contains(a, " -relay-auth-key ed25519:k ") || !strings.Contains(a, " -listen-unix /run/tacy/agent/http.sock ") {
		t.Fatalf("agentd: %s", a)
	}
	if relayAuthKey != "" {
		if _, err := safety.ParseKey(relayAuthKey); err != nil {
			t.Fatalf("relayAuthKey: %v", err)
		}
	} else if _, err := generate(&Release{Binaries: []Binary{{Name: "brain", SHA256: "x"}}}); err == nil ||
		!strings.Contains(err.Error(), "relayAuthKey") {
		t.Fatalf("a compose was generated without the relay's key: %v", err)
	}
	if _, err := gateway.ParseDoT(dnsTLS); err != nil {
		t.Fatalf("dnsTLS: %v", err)
	}
}
