package verifier

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tacyhq/tacy/internal/tdx"
	"github.com/tacyhq/tacy/proto"
	"github.com/tacyhq/tacy/safety"
)

// Google's TDX firmware of 2026-10-02 (mrtdGoogle20261002) beside the 2026-07-31 build, on real quotes.
// testdata/gcp-066-c3-us-central1-c-fw20261002-{1,2}.json (c3-standard-4), gcp-066-c4-us-central1-f-fw20261002-{1,2}.json
// and gcp-066-c4-us-east4-b-fw20261002-1.json (c4-standard-2) are /attest answers (proto.Attestation) of fresh throwaway
// VMs in project tacy-test, 2026-12-15 00:16-00:35Z, booted from the release's own boot and data images (dstack 0.6.6,
// key provider none, an ephemeral data disk) with a one-shot attest app (not the agent VM) that writes its attestation
// to the serial console. The -diag- ones (three c3-standard-4, one c4-standard-2; 00:06-00:38Z) are the same app with
// two more read-only mounts (the raw firmware log), which the none-mode compose rules refuse: they pass the boot chain
// and stop at the app-compose rules. gcp-066-c3-us-central1-b-fw20260731-control-diag.json is a diag VM of the same run
// on a host with the 2026-07-31 build (the control). Intel's answers for both FMSPCs were recorded at gcpFW1002Now
// (testdata/intel-collateral-gcp-20261215.json); Google's endorsement of the 2026-10-02 build is
// internal/gcetcb/testdata/8fd75eca….binarypb, as Google's bucket served it the same day. Only c3-standard-4 is pinned
// on this build: the c4-standard-2 recordings (gcpFW1002C4) are evidence, refused until that shape's ACPI tables are
// compared between the builds.

var (
	gcpFW1002Clean = []string{"gcp-066-c3-us-central1-c-fw20261002-1.json", "gcp-066-c3-us-central1-c-fw20261002-2.json"}
	gcpFW1002Diag  = []string{"gcp-066-c3-us-central1-c-fw20261002-diag-1.json", "gcp-066-c3-us-central1-c-fw20261002-diag-2.json",
		"gcp-066-c3-us-central1-c-fw20261002-diag-3.json"}
	gcpFW1002C4 = []string{"gcp-066-c4-us-central1-f-fw20261002-1.json", "gcp-066-c4-us-central1-f-fw20261002-2.json",
		"gcp-066-c4-us-east4-b-fw20261002-1.json", "gcp-066-c4-us-central1-f-fw20261002-diag-1.json"}
	gcpFW0731Control = "gcp-066-c3-us-central1-b-fw20260731-control-diag.json"
	gcpFW1002Now     = time.Date(2026, 12, 15, 0, 42, 57, 0, time.UTC)
)

func gcpFW1002Collateral(t *testing.T) collateral20261121 {
	t.Helper()
	raw, err := os.ReadFile("../testdata/intel-collateral-gcp-20261215.json")
	if err != nil {
		t.Fatal(err)
	}
	var c collateral20261121
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// gcpMachinesOf are the recordings' hosts as one-host certificates (gcpMachines' stand-in for registry mode).
func gcpMachinesOf(t *testing.T, names ...string) *safety.MachineSet {
	t.Helper()
	s := &safety.MachineSet{Revoked: map[string]bool{}}
	for _, name := range names {
		q := gcpQuote(t, name)
		if slices.ContainsFunc(s.Machines, func(m safety.Machine) bool { return m.Doc.PPID == q.PPID }) {
			continue
		}
		s.Machines = append(s.Machines, safety.Machine{Doc: safety.MachineDoc{Type: safety.MachineType, Platform: "dstack",
			Host: safety.MachineHostGoogle, Mode: safety.MachineModePPID, PPID: q.PPID, FMSPC: q.FMSPC, Label: "gcp " + name},
			Hash: fmt.Sprintf("%064x", 1000+len(s.Machines)), Source: "test"})
	}
	return s
}

// gcpQuote is a recording's quote, parsed offline (for the registers and the PPID; Verify checks it).
func gcpQuote(t *testing.T, name string) *tdx.Quote {
	t.Helper()
	a, _, _, _ := loadNone(t, name)
	q, err := tdx.Parse(rawQuote(t, a))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// gcpEvents is a recording's event log.
func gcpEvents(t *testing.T, name string) []tdx.Event {
	t.Helper()
	a, _, _, _ := loadNone(t, name)
	var ql struct {
		EventLog json.RawMessage `json:"event_log"`
	}
	json.Unmarshal(a.Quote, &ql)
	ev, err := tdx.ParseEventLog(ql.EventLog)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// gcpFW1002Policy is gcpPolicy for the 2026-12-15 recordings: Intel's chain and TCB at gcpFW1002Now, the recording's
// own compose and app-compose as the pins, Google's endorsements from the recorded files, WithGCP (every set).
func gcpFW1002Policy(t *testing.T, name string) (*proto.Attestation, []byte, Policy, *googleFiles) {
	t.Helper()
	a, nonce, attested, compose := loadNone(t, name)
	c := gcpFW1002Collateral(t)
	g := &googleFiles{}
	p := Policy{Compose: []byte(compose), AppCompose: []byte(attested), GoogleGetter: g, Now: gcpFW1002Now,
		VerifyQuote: func(ctx context.Context, b []byte) (*tdx.Quote, error) {
			return tdx.VerifyWith(ctx, b, tdx.Options{Getter: c, Now: gcpFW1002Now})
		}, Machines: gcpMachinesOf(t, name)}
	return a, nonce, p.WithGCP(), g
}

// gcpSetsOfBuild are the GCP sets pinning build (one Google MRTD).
func gcpSetsOfBuild(build string) []BootMeasurement {
	var out []BootMeasurement
	for _, s := range GCPBootMeasurements {
		if slices.Contains(s.GoogleMRTDs, build) {
			out = append(out, s)
		}
	}
	return out
}

// The c3-standard-4 recordings on the 2026-10-02 build pass every check through WithGCP (the path clients and holders
// use), with Intel's chain and TCB UpToDate and one endorsement fetch, as the 2026-10-02 c3-standard-4 set; and with
// only the 2026-07-31 sets (every verifier before this pin) each is refused at RTMR0, with nothing fetched.
func TestRecordedGCPFirmware20261002(t *testing.T) {
	for _, name := range gcpFW1002Clean {
		t.Run(name, func(t *testing.T) {
			a, nonce, p, g := gcpFW1002Policy(t, name)
			res, err := Verify(context.Background(), a, nonce, p)
			if err != nil {
				t.Fatal(err)
			}
			if countCheck(res, GCPBootCheck) != 1 || len(res.Checks) != 22 || g.calls != 1 {
				t.Fatalf("%d GCP checks, %d checks, %d fetches", countCheck(res, GCPBootCheck), len(res.Checks), g.calls)
			}
			want := gcpSetOf(name)
			f := res.Facts
			if !strings.Contains(want.Name, ", Google firmware 2026-10-02") || f["boot measurements"] != want.Name ||
				f["OS image"] != "dstack-0.6.6 (GCP UKI)" || f["MRTD"] != mrtdGoogle20261002 || f["key mode"] != KeyProviderNone ||
				!strings.HasPrefix(f["TCB"], "UpToDate") || f[FactPlatformSet] != PlatformDstackGCP ||
				!strings.Contains(f["firmware"], "SVN 2, built 2026-10-02, cl 992320891") {
				t.Fatalf("facts %v", f)
			}
			for _, c := range res.Checks {
				if c.Name == GCPBootCheck && !strings.Contains(c.Detail, "UKI 440fa6cac8d3fc19… in RTMR1") {
					t.Fatalf("detail %q", c.Detail)
				}
			}

			a, nonce, p, g = gcpFW1002Policy(t, name)
			p.Boot = append(slices.Clone(BootMeasurements), gcpSetsOfBuild(mrtdGoogle20260731)...)
			res, err = Verify(context.Background(), a, nonce, p)
			if err == nil || !strings.HasPrefix(err.Error(), OSImageBootCheck+": ") || res.HPKEPublicKey != nil || g.calls != 0 ||
				!strings.Contains(err.Error(), "which differs in RTMR0 (another machine shape, or a Google firmware update?)") {
				t.Fatalf("with the 2026-07-31 sets only: %v (%d fetches)", err, g.calls)
			}
		})
	}
}

// The c3-standard-4 diag recordings (three more hosts on the 2026-10-02 build) and the control (a host on the
// 2026-07-31 build, the same day) pass the Google boot chain as their own set, Intel's chain included,
// and are then refused at the app-compose rules for their extra mounts: their registers are the sets', the rest of
// the check is the clean recordings'.
func TestGCPDiagFirmware20261002(t *testing.T) {
	for _, name := range append(slices.Clone(gcpFW1002Diag), gcpFW0731Control) {
		t.Run(name, func(t *testing.T) {
			a, nonce, p, g := gcpFW1002Policy(t, name)
			res, err := Verify(context.Background(), a, nonce, p)
			want := gcpSetOf(name)
			if err == nil || countCheck(res, GCPBootCheck) != 1 || g.calls != 1 || res.Facts["boot measurements"] != want.Name ||
				res.Facts["MRTD"] != want.GoogleMRTDs[0] || !strings.HasPrefix(res.Facts["TCB"], "UpToDate") ||
				!strings.HasPrefix(err.Error(), "app-compose") || res.HPKEPublicKey != nil {
				t.Fatalf("%v (%d fetches, facts %v)", err, g.calls, res.Facts)
			}
		})
	}
}

// gcpSetsDistinct is the rule that keeps every GCP set reachable: gcpBoot takes the first set whose RTMR0-2 match and
// then requires the quote's MRTD among that set's GoogleMRTDs, so a set sharing another's RTMR0-2 would hide it. So:
// each set pins exactly one Google build, and no two sets share an RTMR0 (two builds of one shape differ in it, its
// first event measuring the start of the firmware image; two shapes differ in it, the ACPI tables and memory).
func gcpSetsDistinct(sets []BootMeasurement) error {
	seen := map[string]string{}
	for _, s := range sets {
		if s.MRTD != MRTDGoogleEndorsed {
			continue
		}
		if len(s.GoogleMRTDs) != 1 {
			return fmt.Errorf("%s pins %d Google builds, want one", s.Name, len(s.GoogleMRTDs))
		}
		k := strings.ToLower(s.RTMR0)
		if other, ok := seen[k]; ok {
			return fmt.Errorf("%s and %s share RTMR0 %s", other, s.Name, short(s.RTMR0))
		}
		seen[k] = s.Name
	}
	return nil
}

// Every GCP set is reachable: the built-in sets keep the rule above, c3-standard-4 has one set per build (both
// accepted, c4-standard-2 only the 2026-07-31 one), and every pinned recording (both builds, diag and control included) reaches its own set through
// gcpBoot whichever order the sets are in, so neither build's set can shadow the other's. A list breaking the rule (a
// set with the 2026-10-02 c3-standard-4 registers but the 2026-07-31 MRTD, put first) shadows the new set, and the rule
// refuses that list.
func TestGCPSetsPerBuild(t *testing.T) {
	if err := gcpSetsDistinct(GCPBootMeasurements); err != nil {
		t.Fatal(err)
	}
	perShape := map[string][]string{}
	for _, s := range GCPBootMeasurements {
		shape := strings.Fields(strings.SplitN(s.Name, "GCP ", 2)[1])[0]
		perShape[shape] = append(perShape[shape], s.GoogleMRTDs[0])
	}
	both := []string{mrtdGoogle20260731, mrtdGoogle20261002}
	if !slices.Equal(perShape["c3-standard-4"], both) || !slices.Equal(perShape["c4-standard-2"], both[:1]) ||
		!slices.Equal(perShape["c3-standard-8"], both[:1]) || !slices.Equal(perShape["c3-standard-22"], both[:1]) || len(perShape) != 4 {
		t.Fatalf("builds per shape %v", perShape)
	}

	sets := Policy{}.WithGCP().Boot
	reversed := slices.Clone(sets)
	slices.Reverse(reversed)
	all := append(append(slices.Clone(gcpRecordings), gcpFW1002Clean...), gcpFW1002Diag...)
	for _, name := range append(all, gcpFW0731Control) {
		q, ev := gcpQuote(t, name), gcpEvents(t, name)
		for order, list := range map[string][]BootMeasurement{"as built": sets, "reversed": reversed} {
			g := &googleFiles{}
			_, set, _, err := gcpBoot(context.Background(), q, ev, list, []byte(`{"name":"none","id":""}`), false, g, gcpFW1002Now)
			if err != nil || set == nil || set.Name != gcpSetOf(name).Name || set.MRTD != hex.EncodeToString(q.MrTd) || g.calls != 1 {
				t.Fatalf("%s (%s): %v, set %v, %d fetches", name, order, err, set, g.calls)
			}
		}
	}

	// The hazard the rule prevents, shown.
	newC3 := gcpSetOf(gcpFW1002Clean[0])
	shadow := newC3
	shadow.Name, shadow.GoogleMRTDs = "a set shadowing "+newC3.Name, []string{mrtdGoogle20260731}
	bad := append([]BootMeasurement{shadow}, sets...)
	if err := gcpSetsDistinct(bad); err == nil || !strings.Contains(err.Error(), "share RTMR0") {
		t.Fatalf("the rule on a shadowing list: %v", err)
	}
	g := &googleFiles{}
	_, set, _, err := gcpBoot(context.Background(), gcpQuote(t, gcpFW1002Clean[0]), gcpEvents(t, gcpFW1002Clean[0]), bad,
		[]byte(`{"name":"none","id":""}`), false, g, gcpFW1002Now)
	if err == nil || set == nil || set.Name != shadow.Name || !strings.Contains(err.Error(), "isn't a Google firmware build pinned for") || g.calls != 0 {
		t.Fatalf("the shadowed set: %v", err)
	}
}

// A quote mixing the two builds is refused, before anything is fetched: the 2026-10-02 MRTD with a 2026-07-31 RTMR0
// (genuine 2026-11-21 quotes, c3-standard-4 and c4-standard-2, their MRTD swapped: their firmware logs still replay),
// and the 2026-07-31 MRTD with the 2026-10-02 c3-standard-4 RTMR0 (genuine 2026-12-15 quotes, likewise): each set pins
// only its own build's MRTD. (A c4-standard-2 RTMR0 of the new build matches no set at all: TestGCPFirmware20261002C4Refused.)
func TestGCPFirmwareMixRefused(t *testing.T) {
	newMRTD, _ := hex.DecodeString(mrtdGoogle20261002)
	oldMRTD, _ := hex.DecodeString(mrtdGoogle20260731)
	for _, c := range []struct {
		rec      string
		mrtd     []byte
		machines *safety.MachineSet
		want     string
	}{
		{"gcp-066-c3-us-central1-a.json", newMRTD, nil, "MRTD 8fd75eca6224a7ad… isn't a Google firmware build pinned for " +
			gcpSetOf("gcp-066-c3-").Name + " (pinned: f21e6b48743fe14c…)"},
		{"gcp-066-c4-us-central1-f.json", newMRTD, nil, "MRTD 8fd75eca6224a7ad… isn't a Google firmware build pinned for " +
			gcpSetOf("gcp-066-c4-").Name + " (pinned: f21e6b48743fe14c…)"},
		{gcpFW1002Clean[0], oldMRTD, gcpMachinesOf(t, gcpFW1002Clean[0]), "MRTD f21e6b48743fe14c… isn't a Google firmware build pinned for " +
			gcpSetOf(gcpFW1002Clean[0]).Name + " (pinned: 8fd75eca6224a7ad…)"},
		{gcpFW1002Clean[1], oldMRTD, gcpMachinesOf(t, gcpFW1002Clean[1]), "MRTD f21e6b48743fe14c… isn't a Google firmware build pinned for " +
			gcpSetOf(gcpFW1002Clean[1]).Name + " (pinned: 8fd75eca6224a7ad…)"},
	} {
		t.Run(c.rec, func(t *testing.T) {
			a, nonce, attested, compose := loadNone(t, c.rec)
			m := c.machines
			if m == nil {
				m = gcpMachines(t)
			}
			g := &googleFiles{}
			p := Policy{AllowStaleTCB: true, Compose: []byte(compose), AppCompose: []byte(attested), GoogleGetter: g, Now: gcpFW1002Now,
				Machines: m, VerifyQuote: changeQuote(func(q *tdx.Quote) { q.MrTd = slices.Clone(c.mrtd) })}.WithGCP()
			res, err := Verify(context.Background(), a, nonce, p)
			if err == nil || !strings.HasPrefix(err.Error(), GCPBootCheck+": ") || !strings.Contains(err.Error(), c.want) ||
				res.HPKEPublicKey != nil || g.calls != 0 {
				t.Fatalf("want %q, no fetch: %v (%d fetches)", c.want, err, g.calls)
			}
		})
	}
}

// Each 2026-10-02 c3-standard-4 recording is refused by every other GCP set alone (the other build of its shape, the
// other shapes, the bigger C3 shapes): at RTMR0, with nothing fetched. And a 2026-07-31 c3-standard-4 recording with
// only the 2026-10-02 set.
func TestGCPFirmware20261002OtherSetsRefused(t *testing.T) {
	for _, name := range gcpFW1002Clean {
		own := gcpSetOf(name)
		for _, only := range GCPBootMeasurements {
			if only.Name == own.Name {
				continue
			}
			a, nonce, p, g := gcpFW1002Policy(t, name)
			p.Boot = append(slices.Clone(BootMeasurements), only)
			_, err := Verify(context.Background(), a, nonce, p)
			if err == nil || !strings.HasPrefix(err.Error(), OSImageBootCheck+": ") || g.calls != 0 ||
				!strings.Contains(err.Error(), "closest is "+only.Name+", which differs in RTMR0 (another machine shape, or a Google firmware update?)") {
				t.Fatalf("%s with only %s: %v (%d fetches)", name, only.Name, err, g.calls)
			}
		}
	}
	for _, c := range []struct{ rec, only string }{{"gcp-066-c3-us-central1-a.json", gcpFW1002Clean[0]}, {"gcp-066-c3-us-east1-c.json", gcpFW1002Clean[1]}} {
		only := gcpSetOf(c.only)
		a, nonce, p, g := gcpPolicy(t, c.rec)
		p.Boot = append(slices.Clone(BootMeasurements), only)
		_, err := Verify(context.Background(), a, nonce, p)
		if err == nil || !strings.HasPrefix(err.Error(), OSImageBootCheck+": ") || g.calls != 0 ||
			!strings.Contains(err.Error(), "closest is "+only.Name+", which differs in RTMR0") {
			t.Fatalf("%s with only %s: %v (%d fetches)", c.rec, only.Name, err, g.calls)
		}
	}
}

// Google's endorsement stays required for the 2026-10-02 build, on a genuine quote: refused with its signature changed
// by one bit, with the 2026-07-31 build's genuine endorsement served for it, and with Google's bucket unreachable (one
// fetch each).
func TestGCPFirmware20261002Endorsement(t *testing.T) {
	sig := googleEndorsement(t, mrtdGoogle20261002)
	sig[len(sig)-20] ^= 1 // inside the signature, the message's last field
	for _, c := range []struct {
		name, want string
		g          *googleFiles
	}{
		{"its signature changed", "endorsement signature", &googleFiles{serve: sig}},
		{"the 2026-07-31 build's endorsement served for it", "doesn't list MRTD 8fd75eca", &googleFiles{serve: googleEndorsement(t, mrtdGoogle20260731)}},
		{"Google's bucket unreachable", "no Google endorsement", &googleFiles{err: errors.New("dial tcp: i/o timeout")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, nonce, p, _ := gcpFW1002Policy(t, gcpFW1002Clean[0])
			p.GoogleGetter = c.g
			res, err := Verify(context.Background(), a, nonce, p)
			if err == nil || !strings.HasPrefix(err.Error(), GCPBootCheck+": ") || !strings.Contains(err.Error(), c.want) ||
				res.HPKEPublicKey != nil || c.g.calls != 1 {
				t.Fatalf("want %q: %v (%d fetches)", c.want, err, c.g.calls)
			}
		})
	}
}

// What the 2026-10-02 build changed in RTMR0, on both shapes, from the genuine event logs: the same sixteen events, of
// which exactly four differ: event 1 (EV_EFI_PLATFORM_FIRMWARE_BLOB2), the sha384 of the first 128 KiB of the firmware
// image, and events 8-10 (EV_PLATFORM_CONFIG_FLAGS), the fw_cfg items etc/table-loader, etc/vanadium/acpi/rsdp and
// etc/vanadium/acpi/tables the host serves (testdata/gcp-fw20261002-evidence). RTMR1 and RTMR2's events are the same. The
// control (the 2026-07-31 build, recorded with the 2026-10-02 ones) has the 2026-07-31 recordings' RTMR0 events.
func TestGCPFirmware20261002RTMR0Events(t *testing.T) {
	imr := func(ev []tdx.Event, i int) []tdx.Event {
		var out []tdx.Event
		for _, e := range ev {
			if e.IMR == i {
				out = append(out, e)
			}
		}
		return out
	}
	for _, c := range []struct{ old, new string }{
		{"gcp-066-c3-us-central1-a.json", gcpFW1002Clean[0]}, {"gcp-066-c4-us-central1-f.json", gcpFW1002C4[0]},
	} {
		o, n := gcpEvents(t, c.old), gcpEvents(t, c.new)
		o0, n0 := imr(o, 0), imr(n, 0)
		if len(o0) != 16 || len(n0) != 16 {
			t.Fatalf("%s: %d and %d RTMR0 events", c.new, len(o0), len(n0))
		}
		var diff []int
		for i := range o0 {
			if o0[i].EventType != n0[i].EventType {
				t.Fatalf("%s: event %d's type %#x, was %#x", c.new, i, n0[i].EventType, o0[i].EventType)
			}
			if o0[i].Digest != n0[i].Digest {
				diff = append(diff, i)
			}
		}
		if !slices.Equal(diff, []int{1, 8, 9, 10}) || n0[1].EventType != 0x8000000a || n0[8].EventType != 0xa || n0[9].EventType != 0xa ||
			n0[10].EventType != 0xa {
			t.Fatalf("%s: RTMR0 events %v differ", c.new, diff)
		}
		for _, i := range []int{1, 2} {
			oi, ni := imr(o, i), imr(n, i)
			if len(oi) == 0 || len(oi) != len(ni) {
				t.Fatalf("%s: RTMR%d events %d and %d", c.new, i, len(oi), len(ni))
			}
			for k := range oi {
				if oi[k].Digest != ni[k].Digest || oi[k].EventType != ni[k].EventType {
					t.Fatalf("%s: RTMR%d event %d differs", c.new, i, k)
				}
			}
		}
	}
	o0, ctl := imr(gcpEvents(t, "gcp-066-c3-us-central1-a.json"), 0), imr(gcpEvents(t, gcpFW0731Control), 0)
	if len(o0) != len(ctl) {
		t.Fatal("control RTMR0 events")
	}
	for i := range o0 {
		if o0[i].Digest != ctl[i].Digest {
			t.Fatalf("control: RTMR0 event %d differs", i)
		}
	}
}

// The recorded collateral is what Intel served (a sanity check that the file isn't edited by hand): both platforms'
// TCB info (c3 and c4), QE identity, PCK CRL, root CA CRL.
func TestGCPCollateral20261215Recorded(t *testing.T) {
	c := gcpFW1002Collateral(t)
	for url, e := range c {
		if _, err := base64.StdEncoding.DecodeString(e.Body); err != nil || !strings.Contains(url, "intel.com") {
			t.Fatalf("%s: %v", url, err)
		}
	}
	if len(c) != 5 {
		t.Fatalf("%d URLs", len(c))
	}
}

// c4-standard-2 isn't pinned on the 2026-10-02 build (its ACPI tables weren't compared between the builds): each of its
// recordings on that build (three hosts, us-central1-f and us-east4-b) is refused through WithGCP at RTMR0, with nothing
// fetched and no key, as today. Their registers are the ones measured (MRTD 8fd75eca…, RTMR0 55d7af35…, RTMR1 and RTMR2
// as every GCP set), and a set made of them would pass the clean ones: what refuses them is only the missing set.
func TestGCPFirmware20261002C4Refused(t *testing.T) {
	const rtmr0 = "55d7af35ad5ac4fe023dd6756afd3811ee0014b831ce909a082a76c2b404085269068df898614685002cce8d2726c56d"
	candidate := gcpSetOf("gcp-066-c4-us-central1-f.json")
	candidate.Name, candidate.RTMR0, candidate.GoogleMRTDs = "candidate c4-standard-2, Google firmware 2026-10-02", rtmr0, []string{mrtdGoogle20261002}
	for _, s := range GCPBootMeasurements {
		if strings.EqualFold(s.RTMR0, rtmr0) {
			t.Fatalf("%s pins the 2026-10-02 c4-standard-2 RTMR0", s.Name)
		}
	}
	for _, name := range gcpFW1002C4 {
		t.Run(name, func(t *testing.T) {
			q := gcpQuote(t, name)
			if hex.EncodeToString(q.MrTd) != mrtdGoogle20261002 || hex.EncodeToString(q.Rtmrs[0]) != rtmr0 ||
				hex.EncodeToString(q.Rtmrs[1]) != candidate.RTMR1 || hex.EncodeToString(q.Rtmrs[2]) != candidate.RTMR2 {
				t.Fatal("not the measured c4-standard-2 registers")
			}
			a, nonce, p, g := gcpFW1002Policy(t, name)
			res, err := Verify(context.Background(), a, nonce, p)
			if err == nil || !strings.HasPrefix(err.Error(), OSImageBootCheck+": ") || !strings.Contains(err.Error(), "which differs in RTMR0") ||
				res.HPKEPublicKey != nil || g.calls != 0 || countCheck(res, GCPBootCheck) != 0 {
				t.Fatalf("%v (%d fetches)", err, g.calls)
			}
			if strings.Contains(name, "-diag-") {
				return
			}
			a, nonce, p, g = gcpFW1002Policy(t, name)
			p.Boot = append(p.Boot, candidate)
			if res, err := Verify(context.Background(), a, nonce, p); err != nil || res.Facts["boot measurements"] != candidate.Name || g.calls != 1 {
				t.Fatalf("with the candidate set: %v (%d fetches)", err, g.calls)
			}
		})
	}
}

// RTMR0 events 8-10 are the fw_cfg items the host serves the firmware: on c3-standard-4, the sha384 of
// etc/table-loader, etc/vanadium/acpi/rsdp and etc/vanadium/acpi/tables as read inside a VM on each build
// (testdata/gcp-fw20261002-evidence/out-c3b2: a 2026-07-31 host, out-c3c2: a 2026-10-02 host) are events 8, 9 and 10
// of every c3-standard-4 recording of that build, so the evidence's decoded tables are the ones RTMR0 measured.
func TestGCPFirmware20261002FwCfg(t *testing.T) {
	items := func(dir string) [3]string {
		raw, err := os.ReadFile("../testdata/gcp-fw20261002-evidence/" + dir + "/fwcfg.sha384")
		if err != nil {
			t.Fatal(err)
		}
		h := map[string]string{}
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			f := strings.Fields(l)
			if len(f) == 2 {
				h[f[1]] = f[0]
			}
		}
		out := [3]string{h["etc_table-loader"], h["etc_vanadium_acpi_rsdp"], h["etc_vanadium_acpi_tables"]}
		for _, d := range out {
			if len(d) != 96 {
				t.Fatalf("%s: %v", dir, h)
			}
		}
		return out
	}
	old, nw := items("out-c3b2"), items("out-c3c2")
	if old == nw {
		t.Fatal("the two builds' hosts serve the same items")
	}
	cases := map[string][3]string{"gcp-066-c3-us-central1-a.json": old, "gcp-066-c3-us-east1-c.json": old, gcpFW0731Control: old}
	for _, n := range append(slices.Clone(gcpFW1002Clean), gcpFW1002Diag...) {
		cases[n] = nw
	}
	for name, want := range cases {
		var ev []tdx.Event
		for _, e := range gcpEvents(t, name) {
			if e.IMR == 0 {
				ev = append(ev, e)
			}
		}
		if len(ev) != 16 || ev[8].Digest != want[0] || ev[9].Digest != want[1] || ev[10].Digest != want[2] {
			t.Fatalf("%s: RTMR0 events 8-10 aren't the fw_cfg items' sha384", name)
		}
	}
}
