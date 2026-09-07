package kvs

import "testing"

const (
	deliveryKeyEntry = "key:2026a"
	publicKeyEntry   = "keyuse:pub2026a"
	pinEntry         = "pin:mm/abc"
)

// TestOwnedExcept covers the deny-list reading, which is how a service that
// writes most of the store draws the line: elephant-assets owns the key,
// keyuse, namespaces, classes and variants entries, and its take-down flow
// owns pin: and deny:.
func TestOwnedExcept(t *testing.T) {
	owned := OwnedExcept("pin:", "deny:")

	mine := []string{
		deliveryKeyEntry, publicKeyEntry,
		"namespaces", "classes", "variants",
	}
	theirs := []string{pinEntry, "deny:aud:evilcorp"}

	for _, k := range mine {
		if !owned(k) {
			t.Errorf("expected %q to be publisher-owned", k)
		}
	}

	for _, k := range theirs {
		if owned(k) {
			t.Errorf("expected %q to be foreign", k)
		}
	}
}

// TestOwnedPrefixes covers the allow-list reading: elephant-hub writes only
// key: and deny:aud: and must leave everything else in the store — including
// anything a later flow adds — alone.
func TestOwnedPrefixes(t *testing.T) {
	owned := OwnedPrefixes("key:", "deny:aud:")

	mine := []string{deliveryKeyEntry, "deny:aud:tt"}
	theirs := []string{
		publicKeyEntry, "classes", pinEntry,
		"deny:version:se.tt.x", "denied:aud:tt", "",
	}

	for _, k := range mine {
		if !owned(k) {
			t.Errorf("expected %q to be publisher-owned", k)
		}
	}

	for _, k := range theirs {
		if owned(k) {
			t.Errorf("expected %q to be foreign", k)
		}
	}
}

// TestNewPublisherWithoutOwnership: an unspecified ownership rule must not be
// read as "owns everything", since Sync would then delete every entry it was
// not told about.
func TestNewPublisherWithoutOwnership(t *testing.T) {
	p := NewPublisher(nil, "arn:aws:cloudfront::0:key-value-store/x", nil)

	for _, k := range []string{deliveryKeyEntry, pinEntry, "anything"} {
		if p.owned(k) {
			t.Errorf("a nil ownership rule must own nothing, but owns %q", k)
		}
	}
}

func TestTakeBatches(t *testing.T) {
	items := []int{1, 2, 3, 4, 5}

	first := take(&items, 2)
	if len(first) != 2 || first[0] != 1 || first[1] != 2 {
		t.Fatalf("unexpected first batch: %v", first)
	}

	// A batch larger than what's left returns the remainder.
	rest := take(&items, 10)
	if len(rest) != 3 || len(items) != 0 {
		t.Fatalf("unexpected remainder %v, %d left", rest, len(items))
	}

	// A full batch leaves no room for a second kind of change.
	if got := take(&items, 0); got != nil {
		t.Errorf("expected no batch for a zero size, got %v", got)
	}
}
