// Package keys is the key authority for services that sign asset URLs: it
// owns generation, windowed rotation, and persistence of the HMAC signing
// keys, and mirrors the verification keys to the CloudFront KeyValueStore
// the edge verifier reads (see the kvs subpackage).
//
// It is imported as keys:
//
//	import "github.com/ttab/elephant-assets-keys"
//
// One implementation is shared by every signing service, so that a signer
// and the edge can never disagree about which key material is valid, and so
// that the rotation schedule is reviewed once rather than per service. The
// service supplies the storage (a *pgxpool.Pool and the key-encryption key)
// and decides which KeyValueStore entries it owns; everything else is here.
package keys

import (
	"fmt"
	"slices"

	"github.com/ttab/elephant-assets-client/signing"
)

// Set is the full key set for a service: active, upcoming, and
// not-yet-retired keys for both uses. The type lives in the client module's
// signing package so that signing services share the key selection logic.
type Set = signing.Set

// kidExists reports whether a kid is already allocated in the set.
func kidExists(s *Set, kid string) bool {
	return slices.ContainsFunc(s.Keys, func(k signing.Key) bool {
		return k.KID == kid
	})
}

// allocateKID returns the next free kid for a year following the
// {year}{seq} convention (2026a, 2026b, …), with a "pub" prefix for public
// keys.
func allocateKID(s *Set, year int, use signing.KeyUse) (string, error) {
	prefix := ""
	if use == signing.KeyUsePublic {
		prefix = "pub"
	}

	for a := range 26 {
		kid := fmt.Sprintf("%s%d%c", prefix, year, 'a'+a)
		if !kidExists(s, kid) {
			return kid, nil
		}
	}

	// 26 rotations in a year means something is broken; refuse rather
	// than inventing a new convention on the fly.
	return "", fmt.Errorf("no free kid for year %d", year)
}
