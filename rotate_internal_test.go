package keys

import (
	"testing"
	"time"

	"github.com/ttab/elephant-assets-client/signing"
)

const (
	kidA    = "2026a"
	kidPubA = "pub2026a"
)

func testPolicy() Policy {
	return DefaultPolicy()
}

func countPublic(set *Set) int {
	n := 0

	for _, k := range set.Keys {
		if k.Use == signing.KeyUsePublic {
			n++
		}
	}

	return n
}

func TestEnsureRotationBootstrap(t *testing.T) {
	set := &Set{}
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)

	changed, err := EnsureRotation(set, now, testPolicy())
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if !changed {
		t.Error("expected bootstrap to change the set")
	}

	delivery, ok := set.ActiveFor(now, signing.KeyUseDelivery)
	if !ok {
		t.Fatal("expected an active delivery key")
	}

	if delivery.KID != kidA {
		t.Errorf("expected kid 2026a, got %q", delivery.KID)
	}

	public, ok := set.ActiveFor(now, signing.KeyUsePublic)
	if !ok {
		t.Fatal("expected an active public key")
	}

	if public.KID != kidPubA {
		t.Errorf("expected kid pub2026a, got %q", public.KID)
	}

	// Idempotent: a second run changes nothing.
	changed, err = EnsureRotation(set, now, testPolicy())
	if err != nil {
		t.Fatalf("rotate again: %v", err)
	}

	if changed {
		t.Error("expected the second run to be a no-op")
	}
}

func TestEnsureRotationPreDistributesSuccessor(t *testing.T) {
	set := &Set{}
	policy := testPolicy()
	start := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)

	_, err := EnsureRotation(set, start, policy)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Just before the lead window: nothing should happen.
	quiet := start.Add(policy.Lifetime - policy.Lead - 24*time.Hour)

	changed, err := EnsureRotation(set, quiet, policy)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if changed {
		t.Error("expected no change outside the lead window")
	}

	// Inside the lead window: the successor must appear, starting
	// exactly when the current key expires.
	near := start.Add(policy.Lifetime - policy.Lead + 24*time.Hour)

	changed, err = EnsureRotation(set, near, policy)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if !changed {
		t.Fatal("expected the successor to be pre-distributed")
	}

	current, _ := set.ActiveFor(near, signing.KeyUseDelivery)

	successor, ok := set.ActiveFor(current.NotAfter, signing.KeyUseDelivery)
	if !ok {
		t.Fatal("expected a key covering the moment the current one expires")
	}

	if !successor.NotBefore.Equal(current.NotAfter) {
		t.Errorf("successor starts at %v, want %v",
			successor.NotBefore, current.NotAfter)
	}

	if successor.KID == current.KID {
		t.Error("successor must be a distinct key")
	}

	// The signer keeps using the current key until the window flips.
	active, _ := set.ActiveFor(near, signing.KeyUseDelivery)
	if active.KID != current.KID {
		t.Errorf("active key flipped early: %q", active.KID)
	}

	// After the flip the successor signs.
	flipped, _ := set.ActiveFor(current.NotAfter.Add(time.Hour),
		signing.KeyUseDelivery)
	if flipped.KID != successor.KID {
		t.Errorf("expected %q after the flip, got %q",
			successor.KID, flipped.KID)
	}
}

func TestEnsureRotationRetires(t *testing.T) {
	set := &Set{}
	policy := testPolicy()
	start := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)

	_, err := EnsureRotation(set, start, policy)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	first, _ := set.ActiveFor(start, signing.KeyUseDelivery)

	// Far past the first key's retention horizon.
	later := first.NotAfter.Add(policy.Retention + 24*time.Hour)

	_, err = EnsureRotation(set, later, policy)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	// The retired key stays as a tombstone: kid allocated forever,
	// secret material gone.
	if !kidExists(set, first.KID) {
		t.Errorf("expected %q to remain as a tombstone", first.KID)
	}

	for _, k := range set.Keys {
		if k.KID == first.KID && len(k.Secret) != 0 {
			t.Errorf("expected %q secret to be destroyed", first.KID)
		}
	}

	// The replacement must not reuse the retired kid.
	replacement, ok := set.ActiveFor(later, signing.KeyUseDelivery)
	if !ok {
		t.Fatal("expected an active delivery key")
	}

	if replacement.KID == first.KID {
		t.Errorf("kid %q was reused with new key material", first.KID)
	}

	// The public key must survive.
	if _, ok := set.ActiveFor(later, signing.KeyUsePublic); !ok {
		t.Error("public key must not be retired")
	}
}

func TestVerificationKeysIncludeUpcomingAndRecent(t *testing.T) {
	policy := testPolicy()
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)

	secret := signing.Secret("0123456789abcdef0123456789abcdef")

	set := &Set{Keys: []signing.Key{
		{
			KID: kidA, Use: signing.KeyUseDelivery, Secret: secret,
			NotBefore: now.Add(-90 * 24 * time.Hour),
			NotAfter:  now.Add(-10 * 24 * time.Hour),
		},
		{
			KID: "2026b", Use: signing.KeyUseDelivery, Secret: secret,
			NotBefore: now.Add(-10 * 24 * time.Hour),
			NotAfter:  now.Add(80 * 24 * time.Hour),
		},
		{
			KID: "2026c", Use: signing.KeyUseDelivery, Secret: secret,
			NotBefore: now.Add(80 * 24 * time.Hour),
			NotAfter:  now.Add(170 * 24 * time.Hour),
		},
		{
			KID: "2025x", Use: signing.KeyUseDelivery, Secret: secret,
			NotBefore: now.Add(-300 * 24 * time.Hour),
			NotAfter:  now.Add(-200 * 24 * time.Hour),
		},
	}}

	kids := map[string]bool{}
	for _, k := range VerificationKeys(set, now, policy) {
		kids[k.KID] = true
	}

	// Recently expired (within retention), current, and upcoming keys
	// are all served to the edge; long-expired keys are not.
	for _, want := range []string{kidA, "2026b", "2026c"} {
		if !kids[want] {
			t.Errorf("expected %q in verification keys", want)
		}
	}

	if kids["2025x"] {
		t.Error("long-expired key must not be served")
	}
}

// TestPublicKeyRotation exercises the staggered public-key roll: a fresh
// public key is minted every PublicRotateEvery, the newest one signs, and
// older still-valid keys keep being served until their window closes.
func TestPublicKeyRotation(t *testing.T) {
	set := &Set{}
	policy := testPolicy()
	start := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)

	_, err := EnsureRotation(set, start, policy)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	first, _ := set.ActiveFor(start, signing.KeyUsePublic)
	if first.KID != kidPubA {
		t.Fatalf("expected first public key %q, got %q", kidPubA, first.KID)
	}

	// Just short of the rotation interval: no new public key (a delivery
	// key may still roll over, so count public keys rather than the changed
	// flag).
	quiet := start.Add(policy.PublicRotateEvery - 24*time.Hour)

	_, err = EnsureRotation(set, quiet, policy)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if n := countPublic(set); n != 1 {
		t.Errorf("public key rotated before the interval elapsed: %d public keys", n)
	}

	// Past the interval: a fresh, distinct public key is minted and takes
	// over signing, while the first key stays valid and served.
	next := start.Add(policy.PublicRotateEvery + 24*time.Hour)

	_, err = EnsureRotation(set, next, policy)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	active, _ := set.ActiveFor(next, signing.KeyUsePublic)
	if active.KID == first.KID {
		t.Error("expected the newer public key to take over signing")
	}

	// The freshly minted signing key must have nearly its full lifetime
	// ahead of it — this is the floor on a permanent URL's guaranteed life.
	floor := policy.PublicLifetime - policy.PublicRotateEvery
	if remaining := active.NotAfter.Sub(next); remaining < floor {
		t.Errorf("active public key has %v left, want at least %v",
			remaining, floor)
	}

	// The first key is still served (its window has not closed).
	served := map[string]bool{}
	for _, k := range VerificationKeys(set, next, policy) {
		served[k.KID] = true
	}

	if !served[first.KID] || !served[active.KID] {
		t.Errorf("expected both public keys served, got %v", served)
	}

	// Once the first key's window closes it is retired and no longer served.
	expired := first.NotAfter.Add(time.Hour)

	_, err = EnsureRotation(set, expired, policy)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if !kidExists(set, first.KID) {
		t.Errorf("expected %q to remain as a tombstone", first.KID)
	}

	for _, k := range VerificationKeys(set, expired, policy) {
		if k.KID == first.KID {
			t.Error("expired public key must not be served")
		}
	}
}

// TestRetireKey covers the emergency withdrawal of leaked key material:
// the key stops signing and verifying immediately, drops out of the
// verification set the edge store mirrors, and its kid stays allocated.
func TestRetireKey(t *testing.T) {
	now := time.Date(2026, 9, 4, 10, 0, 0, 0, time.UTC)
	policy := testPolicy()

	set := &Set{}

	_, err := EnsureRotation(set, now, policy)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	active, ok := set.ActiveFor(now, signing.KeyUseDelivery)
	if !ok {
		t.Fatal("no active delivery key after bootstrap")
	}

	changed, err := RetireKey(set, active.KID, now)
	if err != nil {
		t.Fatalf("retire %s: %v", active.KID, err)
	}

	if !changed {
		t.Error("retiring an active key reported no change")
	}

	if _, ok := set.ActiveFor(now, signing.KeyUseDelivery); ok {
		t.Error("the retired key is still the active one")
	}

	for _, k := range VerificationKeys(set, now, policy) {
		if k.KID == active.KID {
			t.Errorf("the retired key %q is still published", k.KID)
		}
	}

	if !kidExists(set, active.KID) {
		t.Errorf("the kid %q was not kept as a tombstone", active.KID)
	}

	// Retiring it again is a no-op rather than a failure: the operator
	// running the command twice has nothing left to contain.
	changed, err = RetireKey(set, active.KID, now)
	if err != nil {
		t.Fatalf("retire %s again: %v", active.KID, err)
	}

	if changed {
		t.Error("retiring an already retired key reported a change")
	}

	// Rotation mints the replacement under a new kid.
	_, err = EnsureRotation(set, now, policy)
	if err != nil {
		t.Fatalf("rotate after retirement: %v", err)
	}

	replacement, ok := set.ActiveFor(now, signing.KeyUseDelivery)
	if !ok {
		t.Fatal("rotation did not mint a replacement key")
	}

	if replacement.KID == active.KID {
		t.Errorf("the replacement reused the retired kid %q", active.KID)
	}

	// An unknown kid is an error: a typo must not read as containment.
	_, err = RetireKey(set, "no-such-key", now)
	if err == nil {
		t.Error("retiring an unknown key id should fail")
	}
}
