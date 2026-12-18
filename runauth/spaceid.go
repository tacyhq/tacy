package runauth

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"sync/atomic"
)

// Space ids that commit to their owner (the per-task sandbox design §5). A personal space id made by a client of this generation is
//
//	"s_" ‖ base32( tag (15 bits) ‖ the first 113 bits of SHA-256("tacy/v2/space-id" ‖ 0x00 ‖ identity key) )
//
// where the tag is the fixed prefix SpaceIDTag (the id's first three characters after "s_") and the identity key is
// the owner's raw Ed25519 public key (32 bytes). It has every id's length and alphabet (IsID), so every check, AAD and
// stored column takes it. The identity key, not a seal key: it signs every call and never changes for a personal
// account, while the space's seal key changes with every data key rotation.
//
// On the shared chat VM, check refuses a request naming a tagged space unless the identity that signed it has the
// key the id is made from (ErrSpaceIDMismatch), for every signed call: runs, searches, pictures, schedule,
// connection and notification calls and the reseal. Nobody else can then pin, fill or squat it. Ids without the tag
// (every id made before) keep the first-use rule (CheckPin). A firm's VM doesn't check (SetFirmVM): firm space ids
// are random, so 1 in 32,768 begins with the tag.
//
// Vectors: testdata/v2-space-id.json (the chat's test/golden/v2-space-id.json, made with node:crypto).
const (
	SpaceIDLabel = "tacy/v2/space-id"
	// SpaceIDTag is the tagged ids' first three characters: 15 bits no personal space id made before this release
	// begins with (checked against the chat's D1 before the Worker refuses tag-prefixed ids at enrolment).
	SpaceIDTag = "tcy"
)

// ErrSpaceIDMismatch: the request names a tagged space id that isn't the one its identity's key makes.
var ErrSpaceIDMismatch = errors.New("space_id_mismatch: the space id isn't the one the signing identity's key makes")

// spaceTagBits is SpaceIDTag as its 15-bit number (t=19, c=2, y=24 in the base32 alphabet).
var spaceTagBits = func() uint64 {
	var n uint64
	for _, c := range SpaceIDTag {
		n = n<<5 | uint64(strings.IndexRune(b32Alphabet, c))
	}
	return n
}()

const b32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

// firmVM turns the tagged-id check off (SetFirmVM). Its zero value checks: only agentd on a firm's VM turns it off.
var firmVM atomic.Bool

// SetFirmVM says this process serves a firm's VM (agentd without -personal-spaces): check then doesn't look at
// tagged ids. Firm spaces are checked against their signed policy and the firm's key log instead.
func SetFirmVM(on bool) { firmVM.Store(on) }

// TaggedSpace reports whether space is a canonical space id that begins with the tag.
func TaggedSpace(space string) bool {
	return IsID(space, "s") && strings.HasPrefix(space[2:], SpaceIDTag)
}

// spaceIDOf is the tagged space id of a raw Ed25519 public key.
func spaceIDOf(raw []byte) string {
	h := sha256.Sum256(append([]byte(SpaceIDLabel+"\x00"), raw...))
	hi, lo := binary.BigEndian.Uint64(h[0:8]), binary.BigEndian.Uint64(h[8:16])
	// The 128-bit id: the tag in its top 15 bits, then the hash's first 113 bits.
	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], spaceTagBits<<49|hi>>15)
	binary.BigEndian.PutUint64(b[8:16], hi<<49|lo>>15)
	return IDFrom("s", b)
}

// SpaceIDFor is the tagged space id of the identity key "ed25519:<base64>" (the owner's personal space).
func SpaceIDFor(identityKey string) (string, error) {
	raw, err := strictKey("ed25519", identityKey)
	if err != nil {
		return "", err
	}
	return spaceIDOf(raw), nil
}

// CheckHolderKey is check's rule for tagged ids at a door that checks a signature against a holder record's key
// rather than a signed call (the hand-off's collected results, a connection forget): ErrSpaceIDMismatch when space is
// tagged and key (a raw Ed25519 public key) isn't the one it is made from, as a holder record a release before the
// check left under someone's tagged id is (go-live review L6).
func CheckHolderKey(space string, key []byte) error { return checkSpaceID(space, key) }

// checkSpaceID is check's rule for tagged ids: raw is the request's identity key, already parsed.
func checkSpaceID(space string, raw []byte) error {
	if firmVM.Load() || !TaggedSpace(space) {
		return nil
	}
	if spaceIDOf(raw) != space {
		return ErrSpaceIDMismatch
	}
	return nil
}
