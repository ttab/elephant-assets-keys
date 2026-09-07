package keys

import (
	"fmt"
	"time"

	"github.com/ttab/elephant-assets-client/signing"
)

// Policy drives the mechanical rotation schedule.
type Policy struct {
	// Lifetime is the validity window of a delivery key.
	Lifetime time.Duration
	// Lead is how far before the current key's not_after the successor
	// must exist (pre-distribution: published to the RPC and edge store
	// well before its not_before).
	Lead time.Duration
	// Retention is how long after not_after a delivery key stays in the set
	// (and the edge store): the maximum token lifetime plus margin.
	Retention time.Duration
	// PublicLifetime is the validity window of a public key.
	PublicLifetime time.Duration
	// PublicRotateEvery is how often a fresh public key is minted. Public
	// keys have long, overlapping windows: the newest one signs (so a
	// freshly minted permanent URL gets nearly the full lifetime ahead of
	// it), while older still-valid keys keep verifying the URLs already
	// signed with them. A permanent public URL is therefore guaranteed to
	// keep working for at least PublicLifetime-PublicRotateEvery after it is
	// minted, and that floor does not shrink as the years pass.
	PublicRotateEvery time.Duration
	// PublicRetention is how long a public key stays served past its
	// not_after. Zero: a permanent URL's life is bounded by its signing
	// key's window, so the key is dropped exactly when its window closes.
	PublicRetention time.Duration
}

// DefaultPolicy: 90-day delivery keys, successor published 14 days ahead,
// retired 45 days after their window closes (30-day max token lifetime plus
// margin). Public keys are valid for 10 years with a fresh one minted every
// year, so a permanent public URL is guaranteed to keep working for at least
// 9 years after it is minted.
//
// A service that mints no permanent public URLs still gets the public key —
// it costs one row — and can ignore it.
func DefaultPolicy() Policy {
	return Policy{
		Lifetime:          90 * 24 * time.Hour,
		Lead:              14 * 24 * time.Hour,
		Retention:         45 * 24 * time.Hour,
		PublicLifetime:    10 * 365 * 24 * time.Hour,
		PublicRotateEvery: 365 * 24 * time.Hour,
	}
}

// retentionFor is how long a key of the given use stays served past its
// not_after.
func (p Policy) retentionFor(use signing.KeyUse) time.Duration {
	if use == signing.KeyUsePublic {
		return p.PublicRetention
	}

	return p.Retention
}

// VerificationKeys returns the keys that should be published to the edge
// store and the signing RPC at time now: every key that still holds secret
// material and is within its per-use serving horizon. Delivery keys linger
// Retention past their window (to verify tokens signed near the end, whose
// exp can reach that far); public keys are served for their whole window and
// dropped when it closes, since a permanent URL's life is bounded by its
// signing key's window rather than by a token expiry.
func VerificationKeys(set *Set, now time.Time, policy Policy) []signing.Key {
	var out []signing.Key

	for _, k := range set.Keys {
		if len(k.Secret) == 0 {
			continue
		}

		if now.After(k.NotAfter.Add(policy.retentionFor(k.Use))) {
			continue
		}

		out = append(out, k)
	}

	return out
}

// EnsureRotation advances the key set to what the policy requires at time
// now: an active delivery key, a pre-distributed successor when the active
// window closes within the lead time, an active public key, and no keys
// past their retention horizon. It is idempotent and reports whether the
// set changed.
//
// On the first run against an empty set it bootstraps the service's keys, so
// there is no separate bootstrap step to forget.
func EnsureRotation(set *Set, now time.Time, policy Policy) (bool, error) {
	changed := false

	// Retire keys past their per-use retention horizon. Retired keys stay
	// in the set as tombstones — kid and window without secret material —
	// so a kid is never reallocated with different key material.
	for i := range set.Keys {
		k := &set.Keys[i]

		if len(k.Secret) == 0 {
			continue
		}

		if now.After(k.NotAfter.Add(policy.retentionFor(k.Use))) {
			k.Secret = nil
			changed = true
		}
	}

	// Ensure an active delivery key.
	current, ok := set.ActiveFor(now, signing.KeyUseDelivery)
	if !ok {
		k, err := generate(set, signing.KeyUseDelivery,
			now, now.Add(policy.Lifetime))
		if err != nil {
			return changed, err
		}

		set.Keys = append(set.Keys, k)
		current = k
		changed = true
	}

	// Pre-distribute the successor when the active window closes within
	// the lead time.
	if now.Add(policy.Lead).After(current.NotAfter) {
		_, upcoming := set.ActiveFor(current.NotAfter, signing.KeyUseDelivery)
		if !upcoming {
			k, err := generate(set, signing.KeyUseDelivery,
				current.NotAfter, current.NotAfter.Add(policy.Lifetime))
			if err != nil {
				return changed, err
			}

			set.Keys = append(set.Keys, k)
			changed = true
		}
	}

	// Roll the public key. Mint a fresh one every PublicRotateEvery so the
	// newest key — the one signers use, since ActiveFor prefers the most
	// recently opened window — always has nearly its full lifetime ahead of
	// it. Older, still-valid public keys stay in the set so the permanent
	// URLs already signed with them keep verifying until their own window
	// closes. Retiring is left to the tombstone pass above.
	active, ok := set.ActiveFor(now, signing.KeyUsePublic)
	if !ok || now.Sub(active.NotBefore) >= policy.PublicRotateEvery {
		k, err := generate(set, signing.KeyUsePublic,
			now, now.Add(policy.PublicLifetime))
		if err != nil {
			return changed, err
		}

		set.Keys = append(set.Keys, k)
		changed = true
	}

	return changed, nil
}

// RetireKey withdraws one key immediately: its secret material is dropped
// and its window is closed at now, so nothing signs with it, nothing
// verifies a token that carries it, and VerificationKeys stops returning it
// — which is what makes the next edge store sync delete its entry. The kid
// stays in the set as a tombstone so that it is never reallocated.
//
// This is the answer to leaked key material, the one thing the mechanical
// schedule cannot express: EnsureRotation only retires a key once its
// window has closed and its retention has run out. Call EnsureRotation
// afterwards to mint the replacement, and publish the set so that the edge
// stops accepting the withdrawn key.
//
// It reports whether the set changed, so retiring an already retired key is
// not a failure. An unknown kid is: a typo in a key id would otherwise look
// like successful containment.
func RetireKey(set *Set, kid string, now time.Time) (bool, error) {
	for i := range set.Keys {
		k := &set.Keys[i]

		if k.KID != kid {
			continue
		}

		if len(k.Secret) == 0 && !k.NotAfter.After(now) {
			return false, nil
		}

		k.Secret = nil

		if k.NotAfter.After(now) {
			k.NotAfter = now
		}

		return true, nil
	}

	return false, fmt.Errorf("no signing key with the id %q", kid)
}

func generate(
	set *Set, use signing.KeyUse,
	notBefore time.Time, notAfter time.Time,
) (signing.Key, error) {
	kid, err := allocateKID(set, notBefore.UTC().Year(), use)
	if err != nil {
		return signing.Key{}, err
	}

	key, err := signing.GenerateKey(kid, use, notBefore, notAfter)
	if err != nil {
		return signing.Key{}, fmt.Errorf("generate %s: %w", kid, err)
	}

	return key, nil
}
