package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// The gVisor release the agent VM runs: Google's release build for x86_64, pinned by the tarball's SHA-256 and each
// binary's (docs/22: Google's release for now, built by us once releases are signed OCI images). The
// release build (cmd/compose) downloads and checks it and puts the binaries in runnerd's image, which the compose
// pins by digest; runnerd checks them again before it runs one. An upgrade is new hashes by review, the real-gVisor
// CI job, a throwaway CVM, then a release.
const (
	GVisorRelease   = "20261012.0"
	GVisorURL       = "https://storage.googleapis.com/gvisor/releases/release/" + GVisorRelease + "/x86_64/gvisor.tar.bz2"
	GVisorTarSHA256 = "180dd277f657c1478f09490e8a9a595f7378257510b43d1d3694a769aef9ed02"
)

// GVisorFiles are the binaries taken from the tarball (runsc and the sidecars it runs from gvisor-bin/), by path in
// the tarball, with their SHA-256.
var GVisorFiles = [][2]string{
	{"runsc", "56996c546dbafd5716e1d09e307a131d97eb3b6483c22a1178631751f3e0392f"},
	{"gvisor-bin/gvisor_sentry", "1755e10a4c9d1db4973c0155497348db3737543b4c2e6a9f663a271ee71433d5"},
	{"gvisor-bin/gvisor-sentry-prewarmer", "46d5c028723ac5fbe40b863f95100f15a00d2aa0cd39c69d892500a988c930bd"},
	{"gvisor-bin/runsc-fd-parking", "03af90d07ea466c10ecc3e3ba839b2a59540959dd3286aea3886917cba850c11"},
}

// CheckPins checks that a gVisor release and runsc hash (what the compose names, so the verifier shows them) are the
// pinned ones.
func CheckPins(release, runscSHA256 string) error {
	if release != GVisorRelease || GVisorFiles[0][0] != "runsc" || runscSHA256 != GVisorFiles[0][1] {
		return fmt.Errorf("gVisor %s with runsc %s isn't the pinned %s with runsc %s", release, runscSHA256, GVisorRelease, GVisorFiles[0][1])
	}
	return nil
}

// CheckGVisor checks that dir holds exactly the pinned binaries.
func CheckGVisor(dir string) error {
	for _, f := range GVisorFiles {
		if err := CheckSHA256(filepath.Join(dir, f[0]), f[1]); err != nil {
			return err
		}
	}
	return nil
}

// CheckBrainRoot checks the brain's root as runnerd takes it from its image (the per-task sandbox design §3): a directory holding only
// the brain binary ("brain", sum its pin), both owned by root and writable by no one else, so nothing running as the
// runner's uid (runnerd, runsc, a process that left gVisor) can change what a later brain runs. The image is mounted
// read-only too (compose: read_only).
func CheckBrainRoot(dir, sum string) error { return checkRoot(dir, sum, 0) }

// checkRoot is CheckBrainRoot with the owner as a parameter (tests can't make root's files).
func checkRoot(dir, sum string, owner uint32) error {
	owned := func(p string, want os.FileMode) error {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !ok:
			return fmt.Errorf("%s: no owner", p)
		case fi.Mode().Type() != want:
			return fmt.Errorf("%s: type %v, want %v", p, fi.Mode().Type(), want)
		case st.Uid != owner:
			return fmt.Errorf("%s: owned by uid %d, want %d", p, st.Uid, owner)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s: mode %v: writable by group or others", p, fi.Mode().Perm())
		case fi.Mode().Perm()&0o005 != 0o005:
			return fmt.Errorf("%s: mode %v: others must read and execute it (the sandbox's user)", p, fi.Mode().Perm())
		}
		return nil
	}
	if err := owned(dir, os.ModeDir); err != nil {
		return fmt.Errorf("brain root: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("brain root: %w", err)
	}
	if len(entries) != 1 || entries[0].Name() != "brain" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return fmt.Errorf("brain root: %s holds %q, want only brain", dir, names)
	}
	bin := filepath.Join(dir, "brain")
	if err := owned(bin, 0); err != nil {
		return fmt.Errorf("brain root: %w", err)
	}
	return CheckSHA256(bin, sum)
}

// CheckSHA256 checks a file's SHA-256.
func CheckSHA256(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s: sha256 %s isn't the pinned %s", path, got, want)
	}
	return nil
}
