package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The brain's root from the image (the per-task sandbox design §3): only the pinned brain binary, in a directory, both owned by root and
// writable by no one else. Tests can't make root's files, so the owner is this process's uid here; CheckBrainRoot
// wants 0, and refuses anything this uid owns, as the runner's uid owns its tmpfs.
func TestCheckBrainRoot(t *testing.T) {
	me := uint32(os.Getuid())
	body := []byte("the brain")
	h := sha256.Sum256(body)
	sum := hex.EncodeToString(h[:])
	root := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "brain-root")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "brain"), body, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o755) })
		return dir
	}
	ok := root(t)
	if err := checkRoot(ok, sum, me); err != nil {
		t.Fatalf("a good root: %v", err)
	}
	if me != 0 {
		if err := CheckBrainRoot(ok, sum); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("a root the runner's uid owns: %v", err)
		}
	}
	cases := map[string]func(dir string) string{
		"another binary": func(string) string { return strings.Repeat("0", 64) },
		"a second file": func(dir string) string {
			os.WriteFile(filepath.Join(dir, "other"), nil, 0o444)
			return sum
		},
		"a writable binary": func(dir string) string {
			os.Chmod(filepath.Join(dir, "brain"), 0o757)
			return sum
		},
		"a group-writable directory": func(dir string) string {
			os.Chmod(dir, 0o775)
			return sum
		},
		"a link for the binary": func(dir string) string {
			target := filepath.Join(filepath.Dir(dir), "real")
			os.WriteFile(target, body, 0o555)
			os.Remove(filepath.Join(dir, "brain"))
			os.Symlink(target, filepath.Join(dir, "brain"))
			return sum
		},
		"a binary others can't run": func(dir string) string {
			os.Chmod(filepath.Join(dir, "brain"), 0o550)
			return sum
		},
	}
	for name, edit := range cases {
		dir := root(t)
		if err := checkRoot(dir, edit(dir), me); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
