package verifier

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tacyhq/tacy/safety"
)

// The 24 h delay at clients (safety/trustdelay.go): what a signed list adds counts at a verifier only once that
// verifier has seen it listed for safety.TrustDelay; a withdrawal applies at once and an item listed again waits
// again; Google Cloud (dstack-gcp) counts at once unless this verifier took a list without it (the GCP tests below); a
// lowered floor keeps the old one for the delay; the emergency override (the pinned KMS id's signature) expedites only
// the items it names, and a bad one refuses the list.
func TestTrustDelay(t *testing.T) {
	admin := testAdmin(t)
	id := kmsKey(t)
	rc := bootWith(t, composeWithKMS(t, id), false, nil, keyEvent(false))
	passes := func(s *TrustState, at time.Time) error {
		p, info := s.Apply(rc.p, at)
		if info != nil && !info.OK {
			t.Fatalf("list refused at use: %s", info.Error)
		}
		p.Now = rc.p.Now
		_, err := Verify(context.Background(), rc.a, rc.nonce, p)
		return err
	}
	list := func(seq uint64, l safety.TrustList) []byte {
		l.Seq = seq
		return signedList(t, admin, l)
	}
	withID := safety.TrustList{KMSIDs: map[string]string{id: "Tacy KMS (test)"}}

	var s TrustState
	info := s.Take(list(5, withID), 0, listNow)
	if !info.OK || info.KMSIDs != 1 || len(info.Pending) != 1 || info.Pending[0].Item != safety.TrustItemKMSID+id ||
		!info.Pending[0].From.Equal(listNow.Add(safety.TrustDelay)) || info.Seen == "" {
		t.Fatalf("a new KMS id should be taken and pending for 24 h: %+v", info)
	}
	if err := passes(&s, listNow); err == nil || !strings.HasPrefix(err.Error(), "Tacy KMS:") {
		t.Fatalf("a KMS id listed a moment ago counted: %v", err)
	}
	if err := passes(&s, listNow.Add(safety.TrustDelay-time.Minute)); err == nil {
		t.Fatal("a KMS id listed 23 h 59 min ago counted")
	}
	if err := passes(&s, listNow.Add(safety.TrustDelay)); err != nil {
		t.Fatalf("a KMS id listed 24 h ago: %v", err)
	}
	seen := info.Seen

	// The device keeps the record; a new list a day later that still names it: counts.
	later := listNow.Add(safety.TrustDelay)
	var s2 TrustState
	if i := s2.TakeSeen(list(6, withID), 5, later, []byte(seen)); !i.OK || len(i.Pending) != 0 {
		t.Fatalf("a kept record: %+v", i)
	} else {
		seen = i.Seen
	}
	if err := passes(&s2, later); err != nil {
		t.Fatalf("kept record, still listed: %v", err)
	}
	// Withdrawn: at once.
	if i := s2.TakeSeen(list(7, safety.TrustList{}), 6, later, []byte(seen)); !i.OK {
		t.Fatal(i.Error)
	} else {
		seen = i.Seen
	}
	if err := passes(&s2, later); err == nil {
		t.Fatal("a withdrawn KMS id still counted")
	}
	// Listed again an hour later: waits a full day again.
	again := later.Add(time.Hour)
	if i := s2.TakeSeen(list(8, withID), 7, again, []byte(seen)); !i.OK || len(i.Pending) != 1 {
		t.Fatalf("listed again: %+v", i)
	} else {
		seen = i.Seen
	}
	if err := passes(&s2, again.Add(safety.TrustDelay-time.Minute)); err == nil {
		t.Fatal("an item withdrawn and listed again counted before a new day")
	}
	if err := passes(&s2, again.Add(safety.TrustDelay)); err != nil {
		t.Fatalf("listed again, a day on: %v", err)
	}

	// A record the device can't read: everything waits (never counts at once).
	var s3 TrustState
	if i := s3.TakeSeen(list(9, withID), 0, again, []byte("{not json")); !i.OK || len(i.Pending) != 1 {
		t.Fatalf("an unreadable record: %+v", i)
	}
}

// gcpOn: Google Cloud's sets are in p (dstack-gcp in force).
func gcpOn(p Policy) bool {
	for h := range GCPImages {
		if _, ok := p.ProdImages[h]; ok {
			return true
		}
	}
	return false
}

// pinTrustKMSID makes k the build's pinned KMS id for the test (the emergency override's signer).
func pinTrustKMSID(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	old := trustKMSID
	trustKMSID = k.Public().(ed25519.PublicKey)
	t.Cleanup(func() { trustKMSID = old })
	return k
}

// gcpList is a list naming dstack-gcp and releases, with an emergency override naming items when any are given.
func gcpList(t *testing.T, admin, kms ed25519.PrivateKey, seq uint64, google bool, releases []safety.TrustRelease, expedite ...string) []byte {
	t.Helper()
	l := safety.TrustList{Seq: seq, Platforms: []string{"dstack"}, Releases: releases}
	if google {
		l.Platforms = append(l.Platforms, PlatformDstackGCP)
	}
	if len(expedite) > 0 {
		em, err := safety.SignTrustEmergency(kms, safety.TrustEmergency{ListSeq: seq, Items: expedite, Reason: "Google Cloud host", IssuedAt: listNow})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.SetEmergency(em); err != nil {
			t.Fatal(err)
		}
	}
	return signedList(t, admin, l)
}

// Generation 4 (the per-task sandbox design §6): a device with no record counts dstack-gcp at once, like dstack, under today's list (seq
// 3, whose override names the platform: still verified against the pinned KMS id, and reported) and under the next
// list, which has no override (the one an approval signs); with it the releases its build bundles (releases.json, the
// policy's own) count at once, while a release only listed waits its day. The list's Google machine certificates
// count with the platform. A list without dstack-gcp turns Google off at once.
func TestTrustDelayGCPBuiltIn(t *testing.T) {
	admin, kms := testAdmin(t), pinTrustKMSID(t)
	if safety.PlatformDstackGCP != PlatformDstackGCP || safety.TrustItemGCP != safety.TrustItemPlatform+PlatformDstackGCP {
		t.Fatal("the platform's name differs between safety and the verifier")
	}
	serving := trustRelease("v0.23.0", strings.Repeat("a", 64), fakeBundle(5))
	next := trustRelease("v0.24.0", strings.Repeat("b", 64), fakeBundle(6))
	bundled := Policy{Releases: []safety.TrustRelease{serving}}
	has := func(p Policy, v string) bool {
		return slices.ContainsFunc(p.Releases, func(r safety.TrustRelease) bool { return r.Version == v })
	}
	for name, env := range map[string][]byte{
		"seq 3 with its override": gcpList(t, admin, kms, 3, true, []safety.TrustRelease{serving}, safety.TrustItemGCP),
		"seq 4 without one":       gcpList(t, admin, kms, 4, true, []safety.TrustRelease{serving, next}),
	} {
		var s TrustState
		info := s.Take(env, 0, listNow)
		if !info.OK || slices.ContainsFunc(info.Pending, func(p safety.TrustPending) bool { return p.Item == safety.TrustItemGCP }) {
			t.Fatalf("%s: dstack-gcp pending on a device with no record: %+v", name, info)
		}
		if (info.Emergency != "") != strings.HasPrefix(name, "seq 3") {
			t.Fatalf("%s: override reported %q", name, info.Emergency)
		}
		p, in := s.Apply(bundled, listNow)
		if in == nil || !in.OK || !gcpOn(p) || !has(p, "v0.23.0") || has(p, "v0.24.0") {
			t.Fatalf("%s: at once, Google %v, releases %v: %+v", name, gcpOn(p), p.Releases, in)
		}
		if p, _ := s.Apply(bundled, listNow.Add(safety.TrustDelay)); !gcpOn(p) || has(p, "v0.24.0") != strings.HasPrefix(name, "seq 4") {
			t.Fatalf("%s: a day later, releases %v", name, p.Releases)
		}
		seen := safety.ParseTrustSeen([]byte(info.Seen))
		if !seen.GCPWithdrawn.IsZero() || seen.Items[safety.TrustItemGCP].First.IsZero() {
			t.Fatalf("%s: the record: %s", name, info.Seen)
		}
		// Withdrawn: off at once, the release with it untouched.
		off := s.TakeSeen(gcpList(t, admin, kms, 5, false, []safety.TrustRelease{serving}), 0, listNow.Add(time.Minute), []byte(info.Seen))
		if p, _ := s.Apply(bundled, listNow.Add(time.Minute)); !off.OK || gcpOn(p) || !has(p, "v0.23.0") {
			t.Fatalf("%s: withdrawn, Google still on: %+v", name, off)
		}
	}
	// A list that adds only Google: nothing waits on a new device.
	var fresh TrustState
	if i := fresh.Take(gcpList(t, admin, kms, 4, true, nil), 0, listNow); !i.OK || len(i.Pending) != 0 {
		t.Fatalf("a new device waits for: %+v", i.Pending)
	}
}

// Its return after a withdrawal (the per-task sandbox design §6): a device that took a list without dstack-gcp counts
// the next one naming it like any addition, a day from when it sees it, however long after the withdrawal (the record's
// mark outlasts the item's 24 h memory), or at once by an override naming it; once counted, a later list carries it
// at once again, until the next withdrawal. A device whose record began on a list without it waits too.
func TestTrustDelayGCPReturn(t *testing.T) {
	admin, kms := testAdmin(t), pinTrustKMSID(t)
	on := func(s *TrustState, at time.Time) bool { p, _ := s.Apply(Policy{}, at); return gcpOn(p) }
	var s TrustState
	i := s.Take(gcpList(t, admin, kms, 3, true, nil), 0, listNow)
	if !on(&s, listNow) {
		t.Fatal("seq 3 names it: not on at once")
	}
	t1 := listNow.Add(time.Hour)
	i = s.TakeSeen(gcpList(t, admin, kms, 4, false, nil), 0, t1, []byte(i.Seen))
	if on(&s, t1) || !safety.ParseTrustSeen([]byte(i.Seen)).GCPWithdrawn.Equal(t1) {
		t.Fatalf("seq 4 withdraws it: %s", i.Seen)
	}
	// Named again three days on, after the item's own record of the withdrawal is gone: a day's wait.
	back := t1.Add(3 * safety.TrustDelay)
	i = s.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, back, []byte(i.Seen))
	if !i.OK || len(i.Pending) != 1 || i.Pending[0].Item != safety.TrustItemGCP || !i.Pending[0].From.Equal(back.Add(safety.TrustDelay)) {
		t.Fatalf("the return should wait a day: %+v", i)
	}
	if on(&s, back) || on(&s, back.Add(safety.TrustDelay-time.Minute)) || !on(&s, back.Add(safety.TrustDelay)) {
		t.Fatal("the return isn't a day's wait")
	}
	// A list taken once it counted clears the mark; the next list names it and counts at once.
	day := back.Add(safety.TrustDelay)
	i = s.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, day, []byte(i.Seen))
	if !safety.ParseTrustSeen([]byte(i.Seen)).GCPWithdrawn.IsZero() {
		t.Fatalf("the mark outlived the return: %s", i.Seen)
	}
	if i = s.TakeSeen(gcpList(t, admin, kms, 6, true, nil), 0, day.Add(time.Hour), []byte(i.Seen)); len(i.Pending) != 0 || !on(&s, day.Add(time.Hour)) {
		t.Fatalf("after the return: %+v", i)
	}

	// Withdrawn again, then back with an override naming it (the pinned KMS id's): at once, and the mark goes.
	t2 := day.Add(2 * time.Hour)
	i = s.TakeSeen(gcpList(t, admin, kms, 7, false, nil), 0, t2, []byte(i.Seen))
	i = s.TakeSeen(gcpList(t, admin, kms, 8, true, nil, safety.TrustItemGCP), 0, t2.Add(time.Minute), []byte(i.Seen))
	if !i.OK || len(i.Pending) != 0 || !on(&s, t2.Add(time.Minute)) || !safety.ParseTrustSeen([]byte(i.Seen)).GCPWithdrawn.IsZero() {
		t.Fatalf("the override should bring it back at once: %+v", i)
	}
	// Back without the override within the day it was withdrawn: still a day from the return.
	t3 := t2.Add(time.Hour)
	i = s.TakeSeen(gcpList(t, admin, kms, 9, false, nil), 0, t3, []byte(i.Seen))
	i = s.TakeSeen(gcpList(t, admin, kms, 10, true, nil), 0, t3.Add(time.Minute), []byte(i.Seen))
	if on(&s, t3.Add(time.Minute)) || on(&s, t3.Add(time.Minute+safety.TrustDelay-time.Second)) || !on(&s, t3.Add(time.Minute+safety.TrustDelay)) {
		t.Fatal("a return within the day of its withdrawal isn't a day's wait")
	}

	// A device whose first list didn't name it (it began during a withdrawal): Google's listing waits its day.
	var late TrustState
	j := late.Take(gcpList(t, admin, kms, 4, false, nil), 0, listNow)
	j = late.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, listNow.Add(time.Hour), []byte(j.Seen))
	if len(j.Pending) != 1 || on(&late, listNow.Add(time.Hour)) || !on(&late, listNow.Add(time.Hour+safety.TrustDelay)) {
		t.Fatalf("a device begun during a withdrawal: %+v", j)
	}
	// An older list served after a newer one changes nothing (a fallback to a kept list): no mark from seq 4 at seq 5.
	var kept TrustState
	k := kept.Take(gcpList(t, admin, kms, 5, true, nil), 0, listNow)
	k = kept.TakeSeen(gcpList(t, admin, kms, 4, false, nil), 0, listNow, []byte(k.Seen))
	if !safety.ParseTrustSeen([]byte(k.Seen)).GCPWithdrawn.IsZero() {
		t.Fatalf("an older list marked a withdrawal: %+v", k)
	}
}

// The record a generation-3 verifier kept (TestTrustDelayGCP: before generation 4 dstack-gcp waited a day on a device
// with no record, tacy af48e18's test of the same name), as generation 4 finds it when it copies that record once:
// dstack-gcp still waiting there counts at once; a withdrawal of it the record holds marks it, so its return waits,
// also once the withdrawn item is forgotten (no item at all in a record with a seq); first-seen times and kept
// revocations carry over. A record whose items can't be read keeps its mark.
func TestTrustDelayGCP(t *testing.T) {
	admin, kms := testAdmin(t), pinTrustKMSID(t)
	other := trustRelease("v0.30.0", strings.Repeat("c", 64), fakeBundle(7))
	// Generation 3 took seq 3 an hour ago with no override: dstack-gcp pending there for 23 more hours, the release too.
	gen3 := safety.TrustSeen{Seq: 3, Items: map[string]safety.TrustItemState{
		safety.TrustItemGCP:            {First: listNow.Add(-time.Hour)},
		safety.TrustReleaseItem(other): {First: listNow.Add(-time.Hour)},
	}, RevokedReleases: []string{"v0.21.0"}}
	env := gcpList(t, admin, kms, 3, true, []safety.TrustRelease{other})
	from := func(i TrustInfo, item string) time.Time {
		for _, p := range i.Pending {
			if p.Item == item {
				return p.From
			}
		}
		return time.Time{}
	}
	var s TrustState
	i := s.TakeSeen(env, 0, listNow, gen3.Marshal())
	if p, _ := s.Apply(Policy{}, listNow); !i.OK || !gcpOn(p) || !from(i, safety.TrustItemGCP).IsZero() ||
		!from(i, safety.TrustReleaseItem(other)).Equal(listNow.Add(safety.TrustDelay-time.Hour)) || !slices.Contains(i.RevokedReleases, "v0.21.0") {
		t.Fatalf("a generation-3 record: Google %v, %+v", gcpOn(p), i)
	}
	// Generation 3 saw seq 4 withdraw it two hours ago (the item withdrawn, no mark: it has none).
	gen3.Seq, gen3.Items[safety.TrustItemGCP] = 4, safety.TrustItemState{First: listNow.Add(-48 * time.Hour), Withdrawn: listNow.Add(-2 * time.Hour)}
	i = s.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, listNow, gen3.Marshal())
	if p, _ := s.Apply(Policy{}, listNow); gcpOn(p) || !from(i, safety.TrustItemGCP).Equal(listNow.Add(safety.TrustDelay)) ||
		!safety.ParseTrustSeen([]byte(i.Seen)).GCPWithdrawn.Equal(listNow.Add(-2*time.Hour)) {
		t.Fatalf("a generation-3 record's withdrawal: %+v", i)
	}
	// Generation 3 saw seq 4 withdraw it more than a day before the copy: the withdrawn item forgotten as designed, no
	// mark (go-live review v0.24.0 L1). A list naming Google again waits its day, as generation 3 would have.
	forgot := safety.TrustSeen{Seq: 4, Items: map[string]safety.TrustItemState{}, RevokedReleases: []string{"v0.21.0"}}
	i = s.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, listNow, forgot.Marshal())
	if p, _ := s.Apply(Policy{}, listNow); gcpOn(p) || !from(i, safety.TrustItemGCP).Equal(listNow.Add(safety.TrustDelay)) ||
		!safety.ParseTrustSeen([]byte(i.Seen)).GCPWithdrawn.Equal(listNow) {
		t.Fatalf("a generation-3 record whose withdrawn item was forgotten: Google %v, %+v", gcpOn(p), i)
	}
	if p, _ := s.Apply(Policy{}, listNow.Add(safety.TrustDelay)); !gcpOn(p) {
		t.Fatal("a day later Google still waits")
	}
	// A list without Google taken on such a record keeps the mark too (a withdrawal it already saw).
	i = s.TakeSeen(gcpList(t, admin, kms, 5, false, nil), 0, listNow, forgot.Marshal())
	if !safety.ParseTrustSeen([]byte(i.Seen)).GCPWithdrawn.Equal(listNow) {
		t.Fatalf("a list without Google on a forgotten withdrawal: %s", i.Seen)
	}
	// The mark is read on its own: a record with an unreadable item map keeps it.
	bad := `{"seq":5,"items":{"x":{"first":"not a time"}},"gcp_withdrawn":"2026-11-20T10:00:00Z"}`
	if got := safety.ParseTrustSeen([]byte(bad)); !got.GCPWithdrawn.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) || len(got.Items) != 0 {
		t.Fatalf("an unreadable record's mark: %+v", got)
	}
}

// Two records of one verifier merged (the chat Worker's isolates), one of which missed the withdrawal: dstack-gcp
// listed in the newer since before the other's mark counts no earlier than a day after the mark.
func TestTrustDelayGCPMergedRecord(t *testing.T) {
	admin, kms := testAdmin(t), pinTrustKMSID(t)
	mark := listNow.Add(-time.Hour)
	merged := safety.TrustSeen{Seq: 5, Items: map[string]safety.TrustItemState{safety.TrustItemGCP: {First: listNow.Add(-72 * time.Hour)}}, GCPWithdrawn: mark}
	var s TrustState
	i := s.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, listNow, merged.Marshal())
	if p, _ := s.Apply(Policy{}, listNow); gcpOn(p) || len(i.Pending) != 1 || !i.Pending[0].From.Equal(mark.Add(safety.TrustDelay)) {
		t.Fatalf("a merged record: %+v", i)
	}
	if p, _ := s.Apply(Policy{}, mark.Add(safety.TrustDelay)); !gcpOn(p) {
		t.Fatal("not on a day after the mark")
	}
}

// Releases, boot sets, OS images, services, pre-launch scripts, KMS roots and a TCB grace wait too; a release entry
// reaches the client's bundle lookup (ReleaseEntries) only once it counts; a boot set waits with its OS image.
func TestTrustDelayEveryAddition(t *testing.T) {
	admin := testAdmin(t)
	img := strings.Repeat("c", 64)
	l := safety.TrustList{Seq: 2,
		OSImages:         map[string]string{img: "dstack-0.6.9 (test)"},
		BootMeasurements: []safety.TrustBoot{{Name: "0.6.9", OSImage: img, MRTD: strings.Repeat("1", 96), RTMR0: strings.Repeat("2", 96), RTMR1: strings.Repeat("3", 96), RTMR2: strings.Repeat("4", 96), Source: "test"}},
		PreLaunch:        map[string]string{strings.Repeat("d", 64): "pre (test)"},
		KMSRoots:         map[string]string{strings.Repeat("e", 64): "root (test)"},
		Services:         []string{"holderprobe"},
		Releases:         []safety.TrustRelease{trustRelease("v0.30.0", strings.Repeat("a", 64), fakeBundle(5))},
		TCBGrace:         &safety.TCBGrace{Until: listNow.Add(7 * 24 * time.Hour), Statuses: []string{"OutOfDate"}},
	}
	env := signedList(t, admin, l)
	var s TrustState
	info := s.Take(env, 0, listNow)
	if !info.OK || len(info.ReleaseEntries) != 0 || len(info.Pending) != 7 {
		t.Fatalf("every addition should wait: %+v", info)
	}
	p, _ := s.Apply(Policy{}, listNow)
	if _, ok := p.ProdImages[img]; ok || len(p.Boot) != len(BootMeasurements) || p.PreLaunch[strings.Repeat("d", 64)] != "" ||
		p.KMSRoots[strings.Repeat("e", 64)] != "" || slices.Contains(p.Services, "holderprobe") || len(p.Releases) != 0 || p.AllowStaleTCB {
		t.Fatalf("pending additions applied: %+v", p)
	}
	day := listNow.Add(safety.TrustDelay)
	again := s.TakeSeen(env, 0, day, []byte(info.Seen))
	if len(again.ReleaseEntries) != 1 || len(again.Pending) != 0 {
		t.Fatalf("a day later: %+v", again)
	}
	q, _ := s.Apply(Policy{}, day)
	if _, ok := q.ProdImages[img]; !ok || len(q.Boot) != len(BootMeasurements)+1 || !slices.Contains(q.Services, "holderprobe") || len(q.Releases) != 1 ||
		!q.AllowStaleTCB {
		t.Fatalf("a day later, not applied: %+v", q)
	}

	// The boot set counts but its OS image was withdrawn and listed again: the set waits with it.
	seen := safety.ParseTrustSeen([]byte(again.Seen))
	st := seen.Items[safety.TrustItemOS+img]
	st.First = day
	seen.Items[safety.TrustItemOS+img] = st
	var b TrustState
	b.TakeSeen(env, 0, day, seen.Marshal())
	if r, _ := b.Apply(Policy{}, day); len(r.Boot) != len(BootMeasurements) {
		t.Fatal("a boot set counted while its OS image waits")
	}
}

// A lowered vm_release_floor keeps the old floor in force for the delay; a raise applies at once.
func TestTrustDelayFloor(t *testing.T) {
	admin := testAdmin(t)
	var s TrustState
	i := ripen(t, &s, signedList(t, admin, safety.TrustList{Seq: 2, VMReleaseFloor: "v0.22.0"}), 0)
	if p, _ := s.Apply(Policy{}, listNow); p.ReleaseFloor != "v0.22.0" {
		t.Fatalf("floor: %q", p.ReleaseFloor)
	}
	low := s.TakeSeen(signedList(t, admin, safety.TrustList{Seq: 3, VMReleaseFloor: "v0.21.0"}), 2, listNow, []byte(i.Seen))
	if p, _ := s.Apply(Policy{}, listNow.Add(safety.TrustDelay-time.Minute)); p.ReleaseFloor != "v0.22.0" || len(low.Pending) != 1 {
		t.Fatalf("a lowered floor applied at once: %q %+v", p.ReleaseFloor, low.Pending)
	}
	if p, _ := s.Apply(Policy{}, listNow.Add(safety.TrustDelay)); p.ReleaseFloor != "v0.21.0" {
		t.Fatalf("a lowered floor, a day later: %q", p.ReleaseFloor)
	}
	s.TakeSeen(signedList(t, admin, safety.TrustList{Seq: 4, VMReleaseFloor: "v0.23.0"}), 3, listNow, []byte(low.Seen))
	if p, _ := s.Apply(Policy{}, listNow); p.ReleaseFloor != "v0.23.0" {
		t.Fatalf("a raised floor didn't apply at once: %q", p.ReleaseFloor)
	}
}

// The emergency override, as the holders take it (kms/split emergency.go): signed by the build's pinned KMS id, for
// this list's seq, naming items this list adds; those count at once (and stay counted in later lists), the others
// still wait. Signed by any other key (a KMS id the list itself adds included), for another seq, or naming an item
// the list doesn't add: the whole list is refused.
func TestTrustDelayEmergency(t *testing.T) {
	admin := testAdmin(t)
	_, kmsPriv, _ := ed25519.GenerateKey(rand.Reader)
	old := trustKMSID
	trustKMSID = kmsPriv.Public().(ed25519.PublicKey)
	t.Cleanup(func() { trustKMSID = old })

	fix := trustRelease("v0.30.1", strings.Repeat("a", 64), fakeBundle(5))
	other := strings.Repeat("c", 64)
	base := safety.TrustList{Type: safety.TrustListType, Seq: 6, IssuedAt: listNow.Add(-time.Hour), Releases: []safety.TrustRelease{fix},
		OSImages: map[string]string{other: "dstack-0.6.9 (test)"}}
	withEm := func(signer ed25519.PrivateKey, seq uint64, items ...string) []byte {
		l := base
		l.Optional = nil
		em, err := safety.SignTrustEmergency(signer, safety.TrustEmergency{ListSeq: seq, Items: items, Reason: "CVE fix", IssuedAt: listNow})
		if err != nil {
			t.Fatal(err)
		}
		if err := l.SetEmergency(em); err != nil {
			t.Fatal(err)
		}
		return signedList(t, admin, l)
	}
	item := safety.TrustReleaseItem(fix)

	var s TrustState
	info := s.Take(withEm(kmsPriv, 6, item), 0, listNow)
	if !info.OK || info.Emergency != "CVE fix" || len(info.ReleaseEntries) != 1 || len(info.Pending) != 1 || info.Pending[0].Item != safety.TrustItemOS+other {
		t.Fatalf("the override should expedite the fix only: %+v", info)
	}
	if p, _ := s.Apply(Policy{}, listNow); len(p.Releases) != 1 {
		t.Fatal("the expedited release isn't in force")
	}
	// The next list (no override) keeps the fix counted.
	base.Seq = 7
	next := s.TakeSeen(signedList(t, admin, base), 6, listNow.Add(time.Hour), []byte(info.Seen))
	if len(next.ReleaseEntries) != 1 {
		t.Fatalf("the expedited release waits again in the next list: %+v", next)
	}
	base.Seq = 6

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	for name, env := range map[string][]byte{
		"signed by another key":        withEm(stranger, 6, item),
		"for another list":             withEm(kmsPriv, 5, item),
		"naming an item not in it":     withEm(kmsPriv, 6, safety.TrustItemOS+strings.Repeat("f", 64)),
		"naming an item not in it (2)": withEm(kmsPriv, 6, "release:"+strings.Repeat("0", 64)),
	} {
		var r TrustState
		if i := r.Take(env, 0, listNow); i.OK {
			t.Errorf("%s: taken", name)
		}
	}
	// A KMS id the list adds can't sign an override: only the build's pinned one.
	var added TrustState
	l := base
	_, listed, _ := ed25519.GenerateKey(rand.Reader)
	l.KMSIDs = map[string]string{safety.KeyString(listed.Public().(ed25519.PublicKey)): "added (test)"}
	em, _ := safety.SignTrustEmergency(listed, safety.TrustEmergency{ListSeq: 6, Items: []string{item}, Reason: "x", IssuedAt: listNow})
	l.SetEmergency(em)
	if i := added.Take(signedList(t, admin, l), 0, listNow); i.OK {
		t.Fatal("an override signed by a KMS id the list adds was taken")
	}
	// No pinned KMS id: no override verifies.
	trustKMSID = nil
	var none TrustState
	if i := none.Take(withEm(kmsPriv, 6, item), 0, listNow); i.OK {
		t.Fatal("an override taken with no pinned KMS id")
	}
}

// Fail closed on platforms (kept from the v1 Google host removal with dstack-gcp known again): a list naming a platform this
// verifier has no checks for is refused at once, not held pending for 24 h; the list taken before stays in force.
// dstack-gcp is taken (its 24 h delay: the dstack-gcp test above).
func TestTrustListUnknownPlatformRefused(t *testing.T) {
	admin := testAdmin(t)
	var s TrustState
	first := s.Take(signedList(t, admin, safety.TrustList{Seq: 3, Platforms: []string{"dstack"}}), 0, listNow)
	if !first.OK || len(first.Pending) != 0 {
		t.Fatalf("a dstack-only list: %+v", first)
	}
	for _, plats := range [][]string{{"dstack", "tdx-other"}, {"tdx-other"}, {"dstack", "dstack-gcp", "tdx-other"}} {
		info := s.TakeSeen(signedList(t, admin, safety.TrustList{Seq: 4, Platforms: plats}), 3, listNow, []byte(first.Seen))
		if info.OK || !strings.Contains(info.Error, `unknown platform "tdx-other"`) || info.Seen != "" {
			t.Fatalf("platforms %v: %+v", plats, info)
		}
		_, in := s.Apply(Policy{}, listNow.Add(safety.TrustDelay))
		if in == nil || !in.OK || in.Seq != 3 {
			t.Fatalf("platforms %v: the list taken before isn't the one in force: %+v", plats, in)
		}
	}
	gcp := s.TakeSeen(signedList(t, admin, safety.TrustList{Seq: 4, Platforms: []string{"dstack", "dstack-gcp"}}), 3, listNow, []byte(first.Seen))
	if !gcp.OK {
		t.Fatalf("dstack-gcp is a known platform: %+v", gcp)
	}
}

// go-live review v0.24.0 L1, its probe made a test: a record a generation-3 verifier wrote after it saw dstack-gcp
// withdrawn more than a day ago (the withdrawn item forgotten, no gcp_withdrawn member: generation 3 has none), copied
// once to generation 4 (trust-list.ts STORE_KEY from LEGACY_STORE_KEY; the Worker's K_SEEN from K_SEEN_LEGACY), whose
// first list names Google again. Google waits its day, as on generation 3; before the fix it counted at once.
func TestTrustDelayGCPLegacyRecordForgotWithdrawal(t *testing.T) {
	admin, kms := testAdmin(t), pinTrustKMSID(t)
	var s TrustState
	i := s.Take(gcpList(t, admin, kms, 3, true, nil), 0, listNow)
	t1 := listNow.Add(time.Hour)
	i = s.TakeSeen(gcpList(t, admin, kms, 4, false, nil), 0, t1, []byte(i.Seen))
	// What a generation-3 verifier's record looks like two days later: no gcp_withdrawn, the withdrawn item forgotten.
	var raw map[string]any
	if err := json.Unmarshal([]byte(i.Seen), &raw); err != nil {
		t.Fatal(err)
	}
	delete(raw, "gcp_withdrawn")
	delete(raw["items"].(map[string]any), safety.TrustItemGCP)
	legacy, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	back := t1.Add(3 * safety.TrustDelay)
	var s2 TrustState
	i2 := s2.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, back, legacy)
	if p, _ := s2.Apply(Policy{}, back); gcpOn(p) {
		t.Fatalf("Google counted at once on a copied generation-3 record whose last list withdrew it (generation 3 waits a day); record %s, pending %+v", legacy, i2.Pending)
	}
	if len(i2.Pending) != 1 || i2.Pending[0].Item != safety.TrustItemGCP || !i2.Pending[0].From.Equal(back.Add(safety.TrustDelay)) {
		t.Fatalf("pending: %+v", i2.Pending)
	}
	if p, _ := s2.Apply(Policy{}, back.Add(safety.TrustDelay)); !gcpOn(p) {
		t.Fatal("a day after the return Google still waits")
	}
}

// The review of the L1 fix: a record of a list from before Google was ever listed (seq 1 or 2) never saw Google
// withdrawn, so generation 4 counts Google at once there, as for a device with no record. L1 stays closed from seq 3
// (TestTrustDelayGCPLegacyRecordForgotWithdrawal).
func TestTrustDelayGCPRecordBeforeGoogleListed(t *testing.T) {
	admin, kms := testAdmin(t), pinTrustKMSID(t)
	t0 := listNow.Add(-30 * 24 * time.Hour)
	for _, seq := range []uint64{1, 2} {
		// What a generation-3 verifier kept for that list: its seq and items, no Google item, no gcp_withdrawn mark.
		legacy := safety.TrustSeen{Seq: seq, Items: map[string]safety.TrustItemState{"release:ab": {First: t0}}}.Marshal()
		var s TrustState
		i := s.TakeSeen(gcpList(t, admin, kms, 5, true, nil), 0, listNow, legacy)
		if i.Error != "" {
			t.Fatalf("seq %d record: list refused: %s", seq, i.Error)
		}
		if p, _ := s.Apply(Policy{}, listNow); !gcpOn(p) {
			t.Fatalf("seq %d record: Google waits (pending %+v); a record from before Google was listed is like no record", seq, i.Pending)
		}
	}
}
