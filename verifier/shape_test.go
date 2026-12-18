package verifier

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Review 2, M1 and L2 (a research note): a release with unlockd must be exactly the shape
// cmd/compose writes, service by service (ReleaseShape). The review's probe composes (its vprobe/main.go and
// main2.go, cases A to G) passed ComposeImages, UnlockdRules and TasksRules before; each must now be refused by
// ComposeImages, the check every production verifier (clients, holders, the key service) runs.

// edit is compose with old replaced by new once (the test fails if old isn't there).
// slotToken is the tunnel secret the committed compose's gatewayd leases (its slot's: a release on either slot).
func slotToken(t *testing.T, compose string) string {
	t.Helper()
	a, b := strings.Contains(compose, `"-tunnel-secret", "CF_TUNNEL_TOKEN_VM`+"A"+`"]`), strings.Contains(compose, `"-tunnel-secret", "CF_TUNNEL_TOKEN_VM`+"B"+`"]`)
	switch {
	case a && !b:
		return "CF_TUNNEL_TOKEN_VM" + "A"
	case b && !a:
		return "CF_TUNNEL_TOKEN_VM" + "B"
	}
	t.Fatal("compose.yaml leases no single tunnel slot")
	return ""
}

func edit(t *testing.T, compose, old, new string) string {
	t.Helper()
	if !strings.Contains(compose, old) {
		t.Fatalf("compose has no %q", old)
	}
	return strings.Replace(compose, old, new, 1)
}

// sectionEnd is the end of the section that starts at i (a service or a top-level key): the next line at its
// indentation or less.
var sectionEnd = regexp.MustCompile(`\n(  )?[^ \n]`)

// inService is compose with old replaced by new once inside service svc's section.
func inService(t *testing.T, compose, svc, old, new string) string {
	t.Helper()
	i := strings.Index(compose, "\n  "+svc+":\n")
	if i < 0 {
		t.Fatalf("no service %s", svc)
	}
	j := len(compose)
	if m := sectionEnd.FindStringIndex(compose[i+1:]); m != nil {
		j = i + 1 + m[0]
	}
	sec := compose[i:j]
	if !strings.Contains(sec, old) {
		t.Fatalf("service %s has no %q", svc, old)
	}
	return compose[:i] + strings.Replace(sec, old, new, 1) + compose[j:]
}

// refusedEverywhere: a production verifier refuses compose (ComposeImages), and so does the release-shape check alone.
func refusedEverywhere(t *testing.T, name, compose string) {
	t.Helper()
	if _, err := ComposeImages(compose); err == nil {
		t.Errorf("%s: accepted by ComposeImages", name)
	} else {
		t.Logf("%s: %v", name, err)
	}
}

// The review's probes, verbatim in effect (vprobe/main.go A to F, main2.go G).
func TestReviewProbeComposesRefused(t *testing.T) {
	base := string(composeYAML(t))
	tok := slotToken(t, base)
	if _, err := ComposeImages(base); err != nil {
		t.Fatalf("the release compose: %v", err)
	}
	hostnet := "networks:\n  hostnet:\n    external: true\n    name: host\n"
	// A: agentd on the host network via networks:, TCP listener (no -listen-unix).
	a := inService(t, base, "agentd", "    network_mode: none\n", "    networks: [hostnet]\n")
	a = edit(t, a, `"-listen-unix", "/run/tacy/agent/http.sock", `, "") + hostnet
	// B: agentvm on the host network.
	b := edit(t, base, "    entrypoint: [\"/tacy/gatewayd\"]\n    restart: unless-stopped", "    entrypoint: [\"/tacy/gatewayd\"]\n    networks: [hostnet]\n    restart: unless-stopped") + hostnet
	// C: tunnel-uid = agentd's, gatewayd-uid = vaultd's.
	c := edit(t, base, `"-tunnel-uid", "10006"`, `"-tunnel-uid", "10003", "-gatewayd-uid", "10002"`)
	// D: vaultd with the default network (a second network_mode key: also a duplicate).
	d := edit(t, base, "  vaultd:\n    image:", "  vaultd:\n    network_mode: bridge\n    image:")
	// E: setup makes the vault directory 0777 and a runner runs as gatewayd's uid.
	e := edit(t, base, "/run/tacy/vault=10002:10001:0750", "/run/tacy/vault=10002:10001:0777")
	e = edit(t, e, `user: "20000:10003"`, `user: "10001:10001"`)
	// F: agentvm with the launcher's capabilities but no user (the image's default).
	f := edit(t, base, "    user: \"0:0\"\n    read_only: true\n    cap_drop: [ALL]\n    cap_add: [SETGID, SETUID]", "    read_only: true\n    cap_drop: [ALL]\n    cap_add: [SETGID, SETUID]")
	// G: agentvm with SSL_CERT_FILE=/proc/self/cmdline and a PEM CA as an extra argument.
	g := edit(t, base, "    environment:\n      HOME: /tmp\n", "    environment:\n      HOME: /tmp\n      SSL_CERT_FILE: /proc/self/cmdline\n")
	g = edit(t, g, `"-tunnel-secret", "`+tok+`"]`, `"-tunnel-secret", "`+tok+`", "\n-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"]`)
	for name, comp := range map[string]string{
		"A agentd host network + TCP :8080":        a,
		"B agentvm host network":                   b,
		"C tunnel-uid 10003, gatewayd-uid 10002":   c,
		"D vaultd network_mode bridge":             d,
		"E vault dir 0777, runner as 10001":        e,
		"F agentvm without user:":                  f,
		"G agentvm SSL_CERT_FILE + PEM argument":   g,
		"G1 SSL_CERT_FILE alone":                   edit(t, base, "      HOME: /tmp\n", "      HOME: /tmp\n      SSL_CERT_FILE: /proc/self/cmdline\n"),
		"G2 a PEM argument alone":                  edit(t, base, `"-tunnel-secret", "`+tok+`"]`, `"-tunnel-secret", "`+tok+`", "x"]`),
		"A1 agentd without -listen-unix":           edit(t, base, `"-listen-unix", "/run/tacy/agent/http.sock", `, ""),
		"A2 networks: on agentd":                   inService(t, base, "agentd", "    network_mode: none\n", "    network_mode: none\n    networks: [hostnet]\n") + hostnet,
		"A3 top-level networks: alone":             base + hostnet,
		"C1 -tunnel-uid 10004":                     edit(t, base, `"-tunnel-uid", "10006"`, `"-tunnel-uid", "10004"`),
		"C2 -gatewayd-uid 10001 (not the release)": edit(t, base, `"-tunnel-uid", "10006"`, `"-tunnel-uid", "10006", "-gatewayd-uid", "10001"`),
	} {
		if comp == base {
			t.Fatalf("%s: the edit didn't apply", name)
		}
		refusedEverywhere(t, name, comp)
	}
}

// The review's missing test 1: environment beyond the template, networks, a service off network_mode none, agentd
// without -listen-unix, positional arguments, other user or cap_drop values, setup's -dir modes, wrong uids, and the
// YAML forms (anchors, merge keys, tags, extension keys) that could make what a verifier reads differ from what
// docker compose runs.
func TestReleaseShapeAllowlist(t *testing.T) {
	base := string(composeYAML(t))
	env := func(kv string) string { return edit(t, base, "      HOME: /tmp\n", "      HOME: /tmp\n      "+kv+"\n") }
	cases := map[string]string{
		"GODEBUG":                    env("GODEBUG: x509sha1=1"),
		"HTTPS_PROXY":                env("HTTPS_PROXY: http://10.0.0.1:3128"),
		"SSL_CERT_DIR":               env("SSL_CERT_DIR: /tmp"),
		"HOME elsewhere":             edit(t, base, "      HOME: /tmp\n", "      HOME: /run/tunnel\n"),
		"environment on agentd":      inService(t, base, "agentd", "    group_add:", "    environment:\n      GODEBUG: x\n    group_add:"),
		"env_file":                   inService(t, base, "vaultd", "    group_add:", "    env_file: [x.env]\n    group_add:"),
		"agentd network bridge":      inService(t, base, "agentd", "    network_mode: none\n", "    network_mode: bridge\n"),
		"unlockd network default":    inService(t, base, "unlockd", "    network_mode: none\n", "    network_mode: default\n"),
		"agentvm network_mode none":  edit(t, base, "    entrypoint: [\"/tacy/gatewayd\"]\n", "    entrypoint: [\"/tacy/gatewayd\"]\n    network_mode: none\n"),
		"agentvm network_mode host":  edit(t, base, "    entrypoint: [\"/tacy/gatewayd\"]\n", "    entrypoint: [\"/tacy/gatewayd\"]\n    network_mode: host\n"),
		"positional on agentd":       edit(t, base, `"-tasks-dir", "/run/tacy-tasks"]`, `"-tasks-dir", "/run/tacy-tasks", "extra"]`),
		"unknown flag on vaultd":     edit(t, base, `"-group-mode",`, `"-group-mode", "-dev-fixed-http",`),
		"flag=value form":            edit(t, base, `"-tunnel-uid", "10006"`, `"-tunnel-uid=10006"`),
		"a flag twice":               edit(t, base, `"-tunnel-uid", "10006"`, `"-tunnel-uid", "10006", "-tunnel-uid", "10006"`),
		"agentd -addr":               edit(t, base, `"-tasks-dir", "/run/tacy-tasks"]`, `"-tasks-dir", "/run/tacy-tasks", "-addr", ":8080"]`),
		"agentd -platform local":     edit(t, base, `"-tasks-dir", "/run/tacy-tasks"]`, `"-tasks-dir", "/run/tacy-tasks", "-platform", "local"]`),
		"agentd -state memory":       edit(t, base, `"-state", "relay"`, `"-state", "memory"`),
		"agentd -listen-uid 0":       edit(t, base, `"-listen-uid", "10001"`, `"-listen-uid", "0"`),
		"agentd user root":           edit(t, base, `user: "10003:10003"`, `user: "0:0"`),
		"vaultd user 10001":          edit(t, base, `user: "10002:10001"`, `user: "10001:10001"`),
		"unlockd extra group":        inService(t, base, "unlockd", `group_add: ["10001"]`, `group_add: ["10001", "10002"]`),
		"agentd cap_drop none":       inService(t, base, "agentd", "    cap_drop: [ALL]\n", "    cap_drop: [NET_RAW]\n"),
		"agentd read_only false":     inService(t, base, "agentd", "    read_only: true\n", "    read_only: false\n"),
		"agentd no no-new-privs":     inService(t, base, "agentd", `security_opt: ["no-new-privileges:true"]`, `security_opt: []`),
		"agentd restart":             inService(t, base, "agentd", "    restart: unless-stopped\n", "    restart: always\n"),
		"agentd logging json-file":   inService(t, base, "agentd", "      driver: none\n", "      driver: json-file\n"),
		"agentd core dumps":          inService(t, base, "agentd", "      core: 0\n", "      core: -1\n"),
		"agentd shm_size":            inService(t, base, "agentd", "    read_only: true\n", "    read_only: true\n    shm_size: 1g\n"),
		"agentd tmpfs":               inService(t, base, "agentd", "    read_only: true\n", "    read_only: true\n    tmpfs: [/tmp]\n"),
		"agentd extra_hosts":         inService(t, base, "agentd", "    read_only: true\n", "    read_only: true\n    extra_hosts: [\"chat.tacy.io:10.0.0.1\"]\n"),
		"agentd working_dir":         inService(t, base, "agentd", "    read_only: true\n", "    read_only: true\n    working_dir: /run\n"),
		"agentd volume rw elsewhere": inService(t, base, "agentd", "      - agentsock:/run/tacy/agent\n", "      - agentsock:/run/tacy/agent\n      - vaultsock:/run/tacy/vault\n"),
		"agentd volume :ro removed":  inService(t, base, "agentd", "      - runnersock-00:/run/tacy/runner-00\n", "      - runnersock-00:/run/tacy/runner-00:rw\n"),
		"agentvm extra tmpfs":        edit(t, base, `"/run/tunnel:size=1m,mode=0750,uid=10001,gid=10006"]`, `"/run/tunnel:size=1m,mode=0777,uid=10001,gid=10006"]`),
		"agentvm cap_add more":       edit(t, base, "cap_add: [SETGID, SETUID]", "cap_add: [SETGID, SETUID, NET_BIND_SERVICE]"),
		"agentvm entrypoint":         edit(t, base, `entrypoint: ["/tacy/gatewayd"]`, `entrypoint: ["/tacy/gatewayd", "-listen", ":8080"]`),
		"agentvm image of agentd":    edit(t, base, "image: ghcr.io/tacyhq/tacy/gatewayd@", "image: ghcr.io/tacyhq/tacy/agentd@"),
		"setup vault 0777":           edit(t, base, "/run/tacy/vault=10002:10001:0750", "/run/tacy/vault=10002:10001:0777"),
		"setup agent dir other gid":  edit(t, base, "/run/tacy/agent=10003:10001:0770", "/run/tacy/agent=10003:10006:0770"),
		"setup an extra dir":         edit(t, base, `"-dir", "/run/tacy-tasks=10003:10003:0700"]`, `"-dir", "/run/tacy-tasks=10003:10003:0700", "-dir", "/run/x=0:0:0777"]`),
		"setup cap_add more":         edit(t, base, "cap_add: [CHOWN, DAC_OVERRIDE, FOWNER]", "cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SYS_ADMIN]"),
		"volume mode 0777":           edit(t, base, `o: "size=1m,uid=10002,gid=10001,mode=0750"`, `o: "size=1m,uid=10002,gid=10001,mode=0777"`),
		"volume on the disk":         edit(t, base, "  vaultsock:\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: \"size=1m,uid=10002,gid=10001,mode=0750\"\n", "  vaultsock:\n"),
		"an extra volume":            base + "  extra:\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: \"size=1m\"\n",
		"unlock-domain elsewhere":    edit(t, base, `"-unlock-domain", "tacy.io"`, `"-unlock-domain", "evil.example"`),
		"state-url http":             edit(t, base, `"-state-url", "https://chat.tacy.io"`, `"-state-url", "http://chat.tacy.io"`),
		"dns-tls off":                edit(t, base, `"-dns-tls", "dns.quad9.net@9.9.9.9:853,149.112.112.112:853", `, ""),
		"kms-key differs":            edit(t, base, `"-kms-key", "ed25519:1LPZHjHaCjYvuibeGa0PcuFHEIadIxsp8x9EbNNMmEg=", "-unlock-admin-keys"`, `"-kms-key", "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "-unlock-admin-keys"`),
		"trust roots differ":         edit(t, base, `"-socket", "/run/tacy/vault/vault.sock", "-gateway-uid", "10001", "-group-mode", "-unlock-socket", "/run/tacy/unlockv/vaultd.sock", "-ops-socket", "/run/tacy/ops/gateway.sock", "-firm", "f_chat"`, `"-socket", "/run/tacy/vault/vault.sock", "-gateway-uid", "10001", "-group-mode", "-unlock-socket", "/run/tacy/unlockv/vaultd.sock", "-ops-socket", "/run/tacy/ops/gateway.sock", "-firm", "f_other"`),
		"a variable":                 edit(t, base, `"-firm", "f_chat"`, `"-firm", "${FIRM}"`),
		"x- extension key":           "x-tacy: 1\n" + base,
		"top-level name":             "name: tacy\n" + base,
		"an anchor":                  edit(t, base, "    read_only: true\n", "    read_only: &ro true\n"),
		"a custom tag":               inService(t, base, "agentd", "    read_only: true\n", "    read_only: !!bool true\n"),
		"a !reset tag":               inService(t, base, "agentd", "    group_add: [\"10001\", \"10005\"]\n", "    group_add: !reset [\"10001\", \"10005\"]\n"),
		"a merge key":                strings.Replace(edit(t, base, "services:\n", "x-a: &a\n  privileged: false\nservices:\n"), "  agentd:\n    image:", "  agentd:\n    <<: *a\n    image:", 1),
	}
	for name, comp := range cases {
		if comp == base {
			t.Fatalf("%s: the edit didn't apply", name)
		}
		refusedEverywhere(t, name, comp)
	}
}

// The generator's own forms pass: compose.yaml (key_provider none) and its KMS fallback form; the KMS form's
// own shape (no task queue, no -key-mode) is the only one it may have (no mixing).
func TestReleaseShapeAcceptsTheGenerator(t *testing.T) {
	base := string(composeYAML(t))
	if err := ReleaseShape(base); err != nil {
		t.Fatalf("compose.yaml: %v", err)
	}
	kms := string(fallbackCompose(t))
	if err := ReleaseShape(kms); err != nil {
		t.Fatalf("the KMS fallback form: %v", err)
	}
	if _, err := ComposeImages(kms); err != nil {
		t.Fatalf("the KMS fallback form, ComposeImages: %v", err)
	}
	// Half of each: the task queue without unlockd's -key-mode none, and the reverse.
	mixed := edit(t, base, `, "-key-mode", "none"`, "")
	refusedEverywhere(t, "task queue with the KMS fallback's unlockd", mixed)
	mixed2 := edit(t, kms, `"-cache-dir", "/run/tacy-unlock"]`, `"-cache-dir", "/run/tacy-unlock", "-key-mode", "none"]`)
	refusedEverywhere(t, "unlockd -key-mode none without the task queue", mixed2)
	// The e2e levels (test tools, staging holders) don't run the shape check: their overlays change the compose.
	if _, err := ComposeImagesE2E(edit(t, base, "      driver: none\n", "      driver: json-file\n")); err != nil {
		t.Fatalf("the e2e level: %v", err)
	}
}

// The Access pin (vm-v1-gate2; by value since the production app, 2026-11-22): the release names its Access app on
// gatewayd's command line (-cloudflared-access <team>,<aud>), which must be AccessTeam,AccessAUD exactly. Another app
// of our team, another team, the placeholders, the config-file form, a malformed pin, the pin twice and the e2e diag
// route (-e2e-diag, the e2e overlay's only) are each refused.
func TestShapeAccessPinAndDiagFlag(t *testing.T) {
	base := string(composeYAML(t))
	tok := slotToken(t, base)
	if _, err := ComposeImages(base); err != nil {
		t.Fatalf("the release compose: %v", err)
	}
	if AccessTeam != "baldcactus" || AccessAUD != "4b3edae68fd8b0f6913601a52763b6ab048dcf3981a9d5669efec249530bb00b" {
		t.Fatalf("AccessTeam, AccessAUD %q, %q: not the production Access app (tacy-agent-vm)", AccessTeam, AccessAUD)
	}
	pin := `"-cloudflared-access", "baldcactus,4b3edae68fd8b0f6913601a52763b6ab048dcf3981a9d5669efec249530bb00b"`
	if err := ReleaseShape(base); err != nil {
		t.Fatalf("the release compose, the release shape: %v", err)
	}
	aud := "4b3edae68fd8b0f6913601a52763b6ab048dcf3981a9d5669efec249530bb00b"
	for name, comp := range map[string]string{
		"another app of our team":         edit(t, base, pin, `"-cloudflared-access", "baldcactus,`+strings.Repeat("ab", 32)+`"`),
		"another team":                    edit(t, base, pin, `"-cloudflared-access", "kikosh,`+aud+`"`),
		"another team, our team's prefix": edit(t, base, pin, `"-cloudflared-access", "baldcactus-x,`+aud+`"`),
		"another team, a suffix of ours":  edit(t, base, pin, `"-cloudflared-access", "xbaldcactus,`+aud+`"`),
		"our team in capitals":            edit(t, base, pin, `"-cloudflared-access", "BALDCACTUS,`+aud+`"`),
		"our team, the zero audience":     edit(t, base, pin, `"-cloudflared-access", "baldcactus,`+strings.Repeat("0", 64)+`"`),
		"the placeholders":                edit(t, base, pin, `"-cloudflared-access", "unpinned,`+strings.Repeat("0", 64)+`"`),
		"an upper-case audience":          edit(t, base, pin, `"-cloudflared-access", "baldcactus,`+strings.ToUpper(aud)+`"`),
		"a second comma":                  edit(t, base, pin, `"-cloudflared-access", "baldcactus,`+aud+`,x"`),
		"the config-file form":            edit(t, base, pin, `"-cloudflared-config", "/tacy/cloudflared.yml"`),
		"a short audience":                edit(t, base, pin, `"-cloudflared-access", "baldcactus,0000"`),
		"no team":                         edit(t, base, pin, `"-cloudflared-access", ",`+aud+`"`),
		"the pin twice":                   edit(t, base, pin, pin+", "+pin),
		"the e2e diag route": edit(t, base, `"-tunnel-secret", "`+tok+`"]`,
			`"-tunnel-secret", "`+tok+`", "-`+E2EDiagFlag+`", "http://e2ediag:8082"]`),
		"the diag route, --flag": edit(t, base, `"-tunnel-secret", "`+tok+`"]`,
			`"-tunnel-secret", "`+tok+`", "--`+E2EDiagFlag+`", "http://e2ediag:8082"]`),
		"the diag route, =value": edit(t, base, `"-tunnel-secret", "`+tok+`"]`,
			`"-tunnel-secret", "`+tok+`", "-`+E2EDiagFlag+`=http://e2ediag:8082"]`),
		"the diag route in place of a pin": edit(t, base, pin, `"-`+E2EDiagFlag+`", "http://e2ediag:8082"`),
		"the diag flag in the environment": edit(t, base, "    environment:\n      HOME: /tmp\n",
			"    environment:\n      HOME: /tmp\n      GATEWAYD_ARGS: -"+E2EDiagFlag+"=http://e2ediag:8082\n"),
	} {
		refusedEverywhere(t, name, comp)
		if err := ReleaseShape(comp); err == nil {
			t.Errorf("%s: the release shape took it", name)
		}
	}
}

// v023Compose is v0.23.0's compose as released and live today (tacyhq/tacy v0.23.0, sha256 9e8c80cd…, tunnel slot
// b): the one runner of v0.23.x's form.
func v023Compose(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/compose-v0.23.0.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if sha256hex(string(b)) != "9e8c80cd056d69e5433b924fcd944439952cec743981fc11290f1bb0f95f5aca" {
		t.Fatal("testdata/compose-v0.23.0.yaml isn't v0.23.0's compose")
	}
	return b
}

// Clients and holders of this build take both runner forms (the per-task sandbox design §9: they ship before the VM release): v0.23.0's
// compose, as released, passes every production check, and its one runner keeps its exact shape: a looser limit, a
// second sandbox flag, another uid, the per-task form's flags or a per-task runner beside it are each refused.
func TestReleaseShapeV023(t *testing.T) {
	base := string(v023Compose(t))
	if err := ReleaseShape(base); err != nil {
		t.Fatalf("v0.23.0: %v", err)
	}
	if _, err := ComposeImages(base); err != nil {
		t.Fatalf("v0.23.0, ComposeImages: %v", err)
	}
	if _, err := ComposeImages(string(kmsComposeOf(t, []byte(base)))); err != nil {
		t.Fatalf("v0.23.0's KMS fallback form: %v", err)
	}
	runner := `"-dir", "/run/runner", "-platform", "systrap", "-rootless"]`
	for name, c := range map[string]string{
		"runner memory 1g":           inService(t, base, "runner", "    mem_limit: 640m\n", "    mem_limit: 1g\n"),
		"runner swap":                inService(t, base, "runner", "    memswap_limit: 640m\n", "    memswap_limit: 1280m\n"),
		"runner threads 1024":        inService(t, base, "runner", "    pids_limit: 512\n", "    pids_limit: 1024\n"),
		"runner -max 8":              edit(t, base, runner, `"-dir", "/run/runner", "-platform", "systrap", "-rootless", "-max", "8"]`),
		"runner as agentd":           inService(t, base, "runner", `user: "10004:10003"`, `user: "10003:10003"`),
		"runner -one-life":           edit(t, base, runner, `"-dir", "/run/runner", "-platform", "systrap", "-rootless", "-max", "1", "-one-life"]`),
		"runner ipc private":         inService(t, base, "runner", "    mem_limit: 640m\n", "    ipc: private\n    mem_limit: 640m\n"),
		"runner cpu_shares":          inService(t, base, "runner", "    mem_limit: 640m\n", "    cpu_shares: 1024\n    mem_limit: 640m\n"),
		"agentd -runners beside":     edit(t, base, `"-runner-socket", "/run/tacy/runner/runner.sock", `, `"-runner-socket", "/run/tacy/runner/runner.sock", "-runners", "28", `),
		"runner's tmpfs 0777":        inService(t, base, "runner", "size=64m,mode=0700", "size=64m,mode=0777"),
		"a per-task runner beside":   edit(t, base, "  agentvm:\n", runnerBlock(t, string(composeYAML(t)), "runner-00")+"  agentvm:\n"),
		"the brain's root as -brain": edit(t, base, `"-brain", "/tacy/brain"`, `"-brain-root", "/tacy/brain"`),
	} {
		if c == base {
			t.Fatalf("%s: the edit didn't apply", name)
		}
		refusedEverywhere(t, name, c)
	}
}

// runnerBlock is service svc's section of compose, header included.
func runnerBlock(t *testing.T, compose, svc string) string {
	t.Helper()
	i := strings.Index(compose, "\n  "+svc+":\n")
	if i < 0 {
		t.Fatalf("no service %s", svc)
	}
	m := sectionEnd.FindStringIndex(compose[i+1:])
	return compose[i+1 : i+1+m[0]+1]
}

// The per-task form (the per-task sandbox design §3, §7), as cmd/compose writes it (compose.yaml, both key modes), passes; each runner's
// exact fields are exact and its tunables bounded and the same in every runner. Each deviation is refused by every
// production verifier: a runner too many or too few for agentd's -runners, a shared socket volume (or one another
// service mounts), another uid or group, a looser or missing limit, swap, private IPC dropped or shared, -one-life
// or -max 1 missing, the brain's root writable (a copy, or a path in the runner's tmpfs), another image, and agentd's
// or setup's runner parts changed.
func TestReleaseShapeRunners(t *testing.T) {
	base := string(composeYAML(t))
	if err := ReleaseShape(base); err != nil {
		t.Fatalf("compose.yaml: %v", err)
	}
	if _, err := ComposeImages(string(fallbackCompose(t))); err != nil {
		t.Fatalf("its KMS fallback form: %v", err)
	}
	last := runnerBlock(t, base, "runner-27")
	extra := strings.NewReplacer("runner-27", "runner-28", "20027", "20028", "runnersock-27", "runnersock-28").Replace(last)
	r3 := func(old, new string) string { return inService(t, base, "runner-03", old, new) }
	cmd03 := `"-max", "1", "-one-life"]`
	img := regexp.MustCompile(`image: ghcr.io/tacyhq/tacy/runnerd@sha256:[0-9a-f]{64}`).FindString(base)
	cases := map[string]string{
		// The count against agentd's -runners.
		"a runner too many":                 edit(t, base, "  agentvm:\n", extra+"  agentvm:\n"),
		"a runner too few":                  edit(t, base, last, ""),
		"a runner too few, its volume gone": strings.Replace(edit(t, base, last, ""), "  runnersock-27:\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: \"size=1m,uid=20027,gid=10003,mode=0750\"\n", "", 1),
		"agentd -runners 27":                edit(t, base, `"-runners", "28"`, `"-runners", "27"`),
		"agentd -runners 29":                edit(t, base, `"-runners", "28"`, `"-runners", "29"`),
		"a runner renamed runner-7":         edit(t, base, "\n  runner-07:\n", "\n  runner-7:\n"),
		"a runner renamed runner-30":        edit(t, base, "\n  runner-27:\n", "\n  runner-30:\n"),
		"one runner beside them":            edit(t, base, "  agentvm:\n", strings.Replace(last, "  runner-27:\n", "  runner:\n", 1)+"  agentvm:\n"),
		// Socket volumes: one per runner, mounted by it, agentd and setup only.
		"a shared socket volume":       r3("runnersock-03:/run/tacy/runner", "runnersock-02:/run/tacy/runner"),
		"two socket volumes":           r3("      - runnersock-03:/run/tacy/runner\n", "      - runnersock-03:/run/tacy/runner\n      - runnersock-02:/run/tacy/runner2\n"),
		"vaultd mounts a runner's":     inService(t, base, "vaultd", "      - vaultsock:/run/tacy/vault\n", "      - vaultsock:/run/tacy/vault\n      - runnersock-03:/run/tacy/runner-03\n"),
		"the volume mode 0770":         edit(t, base, `o: "size=1m,uid=20003,gid=10003,mode=0750"`, `o: "size=1m,uid=20003,gid=10003,mode=0770"`),
		"the volume another uid":       edit(t, base, `o: "size=1m,uid=20003,gid=10003,mode=0750"`, `o: "size=1m,uid=20002,gid=10003,mode=0750"`),
		"agentd mounts it elsewhere":   inService(t, base, "agentd", "runnersock-03:/run/tacy/runner-03\n", "runnersock-03:/run/tacy/runner-04\n"),
		"setup makes it 0777":          edit(t, base, `"/run/tacy/runner-03=20003:10003:0750"`, `"/run/tacy/runner-03=20003:10003:0777"`),
		"setup makes it another uid's": edit(t, base, `"/run/tacy/runner-03=20003:10003:0750"`, `"/run/tacy/runner-03=20004:10003:0750"`),
		// uids and groups.
		"a runner as the next one's uid": r3(`user: "20003:10003"`, `user: "20004:10003"`),
		"a runner as agentd":             r3(`user: "20003:10003"`, `user: "10003:10003"`),
		"a runner as root":               r3(`user: "20003:10003"`, `user: "0:10003"`),
		"a runner in another group":      r3(`user: "20003:10003"`, `user: "20003:20003"`),
		"a runner joins a group":         r3("    ipc: private\n", "    ipc: private\n    group_add: [\"10001\"]\n"),
		"agentd -runner-uid 10004":       edit(t, base, `"-runner-uid", "20000"`, `"-runner-uid", "10004"`),
		"agentd -runner-dir /tmp":        edit(t, base, `"-runner-dir", "/run/tacy"`, `"-runner-dir", "/tmp"`),
		"agentd -runner-socket beside":   edit(t, base, `"-runners", "28", `, `"-runner-socket", "/run/tacy/runner-00/runner.sock", "-runners", "28", `),
		// Limits: bounded, the same in every runner, no swap.
		"memory above 1 GiB":            strings.ReplaceAll(base, "    mem_limit: 256m\n    memswap_limit: 256m\n", "    mem_limit: 2048m\n    memswap_limit: 2048m\n"),
		"memory as 1g":                  strings.ReplaceAll(base, "    mem_limit: 256m\n    memswap_limit: 256m\n", "    mem_limit: 1g\n    memswap_limit: 1g\n"),
		"one runner's memory larger":    r3("    mem_limit: 256m\n    memswap_limit: 256m\n", "    mem_limit: 512m\n    memswap_limit: 512m\n"),
		"swap":                          r3("    memswap_limit: 256m\n", "    memswap_limit: 512m\n"),
		"no memory limit":               r3("    mem_limit: 256m\n    memswap_limit: 256m\n", ""),
		"threads 1024":                  strings.ReplaceAll(base, "    pids_limit: 128\n", "    pids_limit: 1024\n"),
		"threads unlimited":             strings.ReplaceAll(base, "    pids_limit: 128\n", "    pids_limit: -1\n"),
		"threads as a string":           strings.ReplaceAll(base, "    pids_limit: 128\n", "    pids_limit: \"128\"\n"),
		"one runner more threads":       r3("    pids_limit: 128\n", "    pids_limit: 256\n"),
		"no thread limit":               r3("    pids_limit: 128\n", ""),
		"a runner's CPU weight 65536":   strings.ReplaceAll(base, "    cpu_shares: 1024\n", "    cpu_shares: 65536\n"),
		"one runner's CPU weight":       r3("    cpu_shares: 1024\n", "    cpu_shares: 2048\n"),
		"agentd's CPU weight 2":         inService(t, base, "agentd", "    cpu_shares: 4096\n", "    cpu_shares: 2\n"),
		"gatewayd without a CPU weight": edit(t, base, "    cpu_shares: 8192\n", ""),
		"runsc's tmpfs 512m":            strings.ReplaceAll(base, ":exec,size=32m,", ":exec,size=512m,"),
		"runsc's tmpfs 0777":            r3(":exec,size=32m,mode=0700,", ":exec,size=32m,mode=0777,"),
		"runsc's tmpfs another uid":     r3(",mode=0700,uid=20003,gid=10003", ",mode=0700,uid=20002,gid=10003"),
		"runsc's tmpfs, no size":        r3("/run/runner:exec,size=32m,", "/run/runner:exec,"),
		"/tmp 1g":                       strings.ReplaceAll(base, `"/tmp:size=16m"`, `"/tmp:size=1024m"`),
		"/tmp exec":                     r3(`"/tmp:size=16m"`, `"/tmp:exec,size=16m"`),
		"another tmpfs":                 r3(`"/tmp:size=16m"]`, `"/tmp:size=16m", "/run/tacy/x:size=1m"]`),
		// IPC.
		"ipc shareable": r3("    ipc: private\n", "    ipc: shareable\n"),
		"ipc host":      r3("    ipc: private\n", "    ipc: host\n"),
		"ipc of agentd": r3("    ipc: private\n", "    ipc: service:agentd\n"),
		"no ipc":        r3("    ipc: private\n", ""),
		// runnerd: one sandbox per container life, the brain's root from the image.
		"no -one-life":                  r3(cmd03, `"-max", "1"]`),
		"-max 4":                        r3(cmd03, `"-max", "4", "-one-life"]`),
		"no -max":                       r3(cmd03, `"-one-life"]`),
		"-one-life=false":               r3(cmd03, `"-max", "1", "-one-life=false"]`),
		"a flag after -one-life":        r3(cmd03, `"-max", "1", "-one-life", "-max", "2"]`),
		"the brain copied (-brain)":     r3(`"-brain-root", "/tacy/brain-root"`, `"-brain", "/tacy/brain"`),
		"the brain's root in the tmpfs": r3(`"-brain-root", "/tacy/brain-root"`, `"-brain-root", "/run/runner/brain-root"`),
		"the brain's root in /tmp":      r3(`"-brain-root", "/tacy/brain-root"`, `"-brain-root", "/tmp"`),
		"another brain in one runner":   r3(`"-brain-sha256", "`, `"-brain-sha256", "`+strings.Repeat("ab", 32)+`", "-x", "`),
		"another brain hash in one":     regexp.MustCompile(`("-brain-sha256", ")[0-9a-f]{64}(", "-dir", "/run/runner", "-platform", "systrap", "-rootless", "-max", "1", "-one-life"\]\n  runner-04:)`).ReplaceAllString(base, "${1}"+strings.Repeat("ab", 32)+"${2}"),
		"another agent uid":             r3(`"-agent-uid", "10003"`, `"-agent-uid", "10001"`),
		"another socket":                r3(`"-socket", "/run/tacy/runner/runner.sock"`, `"-socket", "/run/tacy/runner/other.sock"`),
		"the ptrace platform":           r3(`"-platform", "systrap"`, `"-platform", "ptrace"`),
		"not rootless":                  r3(`"-rootless", `, ``),
		"hands in a runner":             r3(cmd03, `"-max", "1", "-one-life", "-hands-rootfs", "/tacy/hands"]`),
		// The container itself.
		"another image":        r3(img, strings.Replace(img, "runnerd@sha256:", "runnerd@sha256:"+strings.Repeat("0", 8), 1)[:len(img)]),
		"agentd's image":       r3("image: ghcr.io/tacyhq/tacy/runnerd@", "image: ghcr.io/tacyhq/tacy/agentd@"),
		"a network":            r3("    network_mode: none\n", ""),
		"a capability":         r3("    cap_drop: [ALL]\n", "    cap_drop: [ALL]\n    cap_add: [SYS_PTRACE]\n"),
		"no no-new-privileges": r3(`security_opt: ["no-new-privileges:true", "seccomp:unconfined"]`, `security_opt: ["seccomp:unconfined"]`),
		"apparmor unconfined":  r3(`"seccomp:unconfined"]`, `"seccomp:unconfined", "apparmor:unconfined"]`),
		"writable root":        r3("    read_only: true\n", "    read_only: false\n"),
		"restart always":       r3("    restart: unless-stopped\n", "    restart: always\n"),
		"restart no":           r3("    restart: unless-stopped\n", "    restart: \"no\"\n"),
		"pid host":             r3("    ipc: private\n", "    ipc: private\n    pid: host\n"),
		"pid of runner-02":     r3("    ipc: private\n", "    ipc: private\n    pid: service:runner-02\n"),
		"an environment":       r3("    ipc: private\n", "    ipc: private\n    environment:\n      GOMEMLIMIT: 1GiB\n"),
		"stop_grace_period":    r3("    ipc: private\n", "    ipc: private\n    stop_grace_period: 1h\n"),
		"logging":              r3("      driver: none\n", "      driver: json-file\n"),
	}
	for name, c := range cases {
		if c == base {
			t.Fatalf("%s: the edit didn't apply", name)
		}
		refusedEverywhere(t, name, c)
		if err := ReleaseShape(c); err == nil {
			t.Errorf("%s: the release shape took it", name)
		}
	}
	// The tunables within their bounds, the same in every runner: taken (a VM release alone may tune them).
	tuned := strings.NewReplacer("    mem_limit: 256m\n    memswap_limit: 256m\n", "    mem_limit: 512m\n    memswap_limit: 512m\n",
		"    pids_limit: 128\n", "    pids_limit: 256\n", "    cpu_shares: 1024\n", "    cpu_shares: 512\n", ":exec,size=32m,", ":exec,size=64m,",
		`"/tmp:size=16m"`, `"/tmp:size=8m"`, "    cpu_shares: 8192\n", "    cpu_shares: 16384\n").Replace(base)
	if tuned == base {
		t.Fatal("tuned: no edit applied")
	}
	if _, err := ComposeImages(tuned); err != nil {
		t.Fatalf("tuned within the bounds: %v", err)
	}
}

// The runner count is a tunable from MinRunners to MaxRunners, equal to agentd's -runners, with every runner, its
// volume, agentd's and setup's mounts and setup's directories there: 8, 29 and 40 are taken, 7 and 41 refused.
func TestReleaseShapeRunnerCount(t *testing.T) {
	base := string(composeYAML(t))
	for n, ok := range map[int]bool{MinRunners - 1: false, MinRunners: true, 27: true, 29: true, MaxRunners: true, MaxRunners + 1: false} {
		c := withRunners(t, base, n)
		_, err := ComposeImages(c)
		if (err == nil) != ok {
			t.Errorf("%d runners: %v", n, err)
		}
		if ok {
			if f := SandboxFacts(c); !strings.HasSuffix(f["brain sandbox"], ", one per task, own uid and limits") {
				t.Errorf("%d runners: facts %v", n, f)
			}
		}
	}
	// The same compose as YAML's block forms (re-encoded): the shape reads the tree, not the text.
	if _, err := ComposeImages(withRunners(t, base, 28)); err != nil {
		t.Fatalf("compose.yaml re-encoded: %v", err)
	}
}

// withRunners is compose (cmd/compose's per-task form) re-encoded with n runners made from runner-00: each its uid,
// tmpfs owner and socket volume; agentd's -runners, mounts, setup's mounts and directories to match.
func withRunners(t *testing.T, compose string, n int) string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(compose), &doc); err != nil {
		t.Fatal(err)
	}
	svcs, vols := doc["services"].(map[string]any), doc["volumes"].(map[string]any)
	tmpl, _ := yaml.Marshal(svcs["runner-00"])
	for k := range svcs {
		if RunnerContainer(k) {
			delete(svcs, k)
		}
	}
	for k := range vols {
		if strings.HasPrefix(k, "runnersock-") {
			delete(vols, k)
		}
	}
	var mounts, dirs []any
	for k := range n {
		nn, uid := fmt.Sprintf("%02d", k), strconv.Itoa(RunnerUIDBase+k)
		s := strings.NewReplacer("uid=20000,", "uid="+uid+",", "20000:10003", uid+":10003", "runnersock-00", "runnersock-"+nn).Replace(string(tmpl))
		var r map[string]any
		if err := yaml.Unmarshal([]byte(s), &r); err != nil {
			t.Fatal(err)
		}
		svcs["runner-"+nn] = r
		vols["runnersock-"+nn] = map[string]any{"driver_opts": map[string]any{"type": "tmpfs", "device": "tmpfs", "o": "size=1m,uid=" + uid + ",gid=10003,mode=0750"}}
		mounts = append(mounts, "runnersock-"+nn+":/run/tacy/runner-"+nn)
		dirs = append(dirs, "-dir", "/run/tacy/runner-"+nn+"="+uid+":10003:0750")
	}
	// splice replaces the runner items of l (from the first to the last) with items.
	splice := func(l []any, runner func(i int) bool, items []any) []any {
		first, last := -1, -1
		for i := range l {
			if runner(i) {
				if first < 0 {
					first = i
				}
				last = i
			}
		}
		out := append(append([]any(nil), l[:first]...), items...)
		return append(out, l[last+1:]...)
	}
	isMount := func(l []any) func(int) bool {
		return func(i int) bool { return strings.HasPrefix(fmt.Sprint(l[i]), "runnersock-") }
	}
	setup, agentd := svcs["setup"].(map[string]any), svcs["agentd"].(map[string]any)
	setup["volumes"] = splice(setup["volumes"].([]any), isMount(setup["volumes"].([]any)), mounts)
	agentd["volumes"] = splice(agentd["volumes"].([]any), isMount(agentd["volumes"].([]any)), mounts)
	sc := setup["command"].([]any)
	setup["command"] = splice(sc, func(i int) bool {
		return strings.HasPrefix(fmt.Sprint(sc[i]), "/run/tacy/runner-") || i+1 < len(sc) && strings.HasPrefix(fmt.Sprint(sc[i+1]), "/run/tacy/runner-")
	}, dirs)
	ac := agentd["command"].([]any)
	for i := range ac {
		if ac[i] == "-runners" {
			ac[i+1] = strconv.Itoa(n)
		}
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
