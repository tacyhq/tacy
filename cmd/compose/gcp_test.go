package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tacyhq/tacy/verifier"
)

// TestGCPReleaseIsTheVerifiers: release.json's gcp section, built from dstack's tarball, names the verifier's Google
// sets for every shape (one per pinned firmware build: every verifier Google set), with RTMR1 and RTMR2 the image
// gives (skips without TACY_DSTACK_GCP_SRC).
func TestGCPReleaseIsTheVerifiers(t *testing.T) {
	src := os.Getenv("TACY_DSTACK_GCP_SRC")
	if src == "" {
		t.Skip("TACY_DSTACK_GCP_SRC unset")
	}
	r, err := gcpRelease(src, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.BootSets) != len(verifier.GCPBootMeasurements) || r.Schema != GCPSchema {
		t.Fatalf("%d sets, the verifier pins %d", len(r.BootSets), len(verifier.GCPBootMeasurements))
	}
	for _, s := range r.BootSets {
		if s.RTMR1 != r.Guest.Boot.RTMR1 || s.RTMR2 != r.Guest.Boot.RTMR2 || len(s.Zones) == 0 || s.BootDiskType == "" {
			t.Errorf("%+v", s)
		}
	}
	// The release's own section passes the endorsement check's offline part; a changed set doesn't.
	dir := t.TempDir()
	write := func(r *GCPRelease) string {
		b, _ := json.Marshal(map[string]any{"gcp": r})
		p := filepath.Join(dir, "release.json")
		os.WriteFile(p, b, 0o644)
		return p
	}
	r.BootSets[0].RTMR0 = strings.Repeat("0", 96)
	if err := gcpEndorsements(write(r)); err == nil || !strings.Contains(err.Error(), "isn't the verifier's") {
		t.Fatalf("a changed RTMR0: %v", err)
	}
}

// TestGCPShapesHaveSets: every shape a release offers has its verifier sets, one per Google firmware build pinned for
// it (both builds for c3-standard-4, the shape production uses; the 2026-07-31 one for c4-standard-2, whose 2026-10-02
// tables weren't compared, and for the bigger C3 shapes), each
// release set exactly the verifier's (its own build's MRTD and RTMR0), and every verifier GCP set is in a release
// (offline).
func TestGCPShapesHaveSets(t *testing.T) {
	const (
		jul = "f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3"
		oct = "8fd75eca6224a7adfb22d3c65d41cd0e8ba0e5d9a67d97f084fafa9aa2c1eff61829137cfd58e7e3cdaa7602c58912c5"
	)
	want := map[string][]string{"c3-standard-4": {jul, oct}, "c4-standard-2": {jul}, "c3-standard-8": {jul}, "c3-standard-22": {jul}}
	img := verifier.GCPBootMeasurements[0].OSImage
	n := 0
	for _, sh := range gcpShapes {
		sets, err := gcpShapeSets(verifier.GCPBootMeasurements, sh.shape, img)
		if err != nil || len(sh.zones) == 0 || sh.diskType == "" {
			t.Fatalf("%s: %v, %d zones", sh.shape, err, len(sh.zones))
		}
		var builds []string
		for _, s := range sets {
			if len(s.GoogleMRTDs) != 1 {
				t.Fatalf("%s pins %d builds, want its own one", s.Name, len(s.GoogleMRTDs))
			}
			builds = append(builds, s.GoogleMRTDs[0])
		}
		if !slices.Equal(builds, want[sh.shape]) {
			t.Errorf("%s: builds %v, want %v", sh.shape, builds, want[sh.shape])
		}
		n += len(sets)
	}
	if n != len(verifier.GCPBootMeasurements) {
		t.Fatalf("%d sets in the release's shapes, the verifier pins %d", n, len(verifier.GCPBootMeasurements))
	}
	if err := gcpEndorsements(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Fatal("a missing file passed")
	}
}

// gcpShapeSets refuses a list whose sets for one shape a quote couldn't tell apart, or that aren't Google sets.
func TestGCPShapeSetsRefused(t *testing.T) {
	img := verifier.GCPBootMeasurements[0].OSImage
	c3 := func() []verifier.BootMeasurement { // the c3-standard-4 sets, both builds
		var out []verifier.BootMeasurement
		for _, s := range verifier.GCPBootMeasurements {
			if strings.Contains(s.Name, " c3-standard-4 ") {
				s.GoogleMRTDs = slices.Clone(s.GoogleMRTDs)
				out = append(out, s)
			}
		}
		if len(out) != 2 {
			t.Fatalf("%d c3-standard-4 sets", len(out))
		}
		return out
	}
	for name, c := range map[string]struct {
		edit func(s []verifier.BootMeasurement)
		want string
	}{
		"the same RTMR0":              {func(s []verifier.BootMeasurement) { s[1].RTMR0 = strings.ToUpper(s[0].RTMR0) }, "with RTMR0"},
		"a set pinning both builds":   {func(s []verifier.BootMeasurement) { s[1].GoogleMRTDs = append(s[1].GoogleMRTDs, s[0].GoogleMRTDs[0]) }, "pins 2 Google builds"},
		"the same name":               {func(s []verifier.BootMeasurement) { s[1].Name = s[0].Name }, "named"},
		"another RTMR1":               {func(s []verifier.BootMeasurement) { s[1].RTMR1 = strings.Repeat("0", 96) }, "another RTMR1"},
		"another UKI":                 {func(s []verifier.BootMeasurement) { s[1].UKI = strings.Repeat("0", 96) }, "another RTMR1, RTMR2 or UKI"},
		"no pinned MRTD":              {func(s []verifier.BootMeasurement) { s[1].GoogleMRTDs = nil }, "no pinned Google MRTD"},
		"a literal MRTD (not Google)": {func(s []verifier.BootMeasurement) { s[0].MRTD = s[0].GoogleMRTDs[0] }, "no pinned Google MRTD"},
	} {
		s := c3()
		c.edit(s)
		if _, err := gcpShapeSets(s, "c3-standard-4", img); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
	if s, err := gcpShapeSets(c3(), "c3-standard-4", img); err != nil || len(s) != 2 {
		t.Fatalf("the two builds: %v", err)
	}
	// One build under two host configurations (another RTMR0, the same MRTD: hosts serving other ACPI tables) is two
	// distinguishable sets.
	s := c3()
	s[1].GoogleMRTDs, s[1].RTMR0 = slices.Clone(s[0].GoogleMRTDs), strings.Repeat("ab", 48)
	if got, err := gcpShapeSets(s, "c3-standard-4", img); err != nil || len(got) != 2 {
		t.Fatalf("one build, two RTMR0s: %v", err)
	}
	if _, err := gcpShapeSets(c3(), "c3-standard-4", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "no verifier GCP set") {
		t.Fatalf("another image: %v", err)
	}
}
