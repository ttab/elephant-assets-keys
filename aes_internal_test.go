package keys

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ttab/elephant-assets-client/signing"
)

func TestAESRoundTrip(t *testing.T) {
	var key [EncryptionKeySize]byte
	copy(key[:], "0123456789abcdef0123456789abcdef")

	secret := signing.Secret("some-32-byte-hmac-key-material!!")

	encrypted, err := encrypt(secret, key)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if encrypted == string(secret) {
		t.Fatal("ciphertext equals plaintext")
	}

	decrypted, err := decrypt(encrypted, key)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(secret) {
		t.Errorf("round trip mismatch: %q", decrypted)
	}

	// A different key must not decrypt.
	var other [EncryptionKeySize]byte
	copy(other[:], "ffffffffffffffffffffffffffffffff")

	if _, err := decrypt(encrypted, other); err == nil {
		t.Error("decrypt with the wrong key should fail")
	}
}

// TestParseEncryptionKey covers the encodings the two services configure
// their key-encryption key in. Both must reach the same 32 bytes, since a
// service that reads its own secret through the wrong branch would decrypt
// nothing it had written.
func TestParseEncryptionKey(t *testing.T) {
	var want [EncryptionKeySize]byte
	copy(want[:], "0123456789abcdef0123456789abcdef")

	tests := []struct {
		name  string
		value string
	}{
		{"hex", hex.EncodeToString(want[:])},
		{"hex upper case", strings.ToUpper(hex.EncodeToString(want[:]))},
		{"base64 std", base64.StdEncoding.EncodeToString(want[:])},
		{"base64 raw std", base64.RawStdEncoding.EncodeToString(want[:])},
		{"base64 raw url", base64.RawURLEncoding.EncodeToString(want[:])},
		{
			"surrounded by whitespace",
			" " + base64.StdEncoding.EncodeToString(want[:]) + "\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseEncryptionKey(test.value)
			if err != nil {
				t.Fatalf("parse %s: %v", test.name, err)
			}

			if got != want {
				t.Errorf("parsed %x, want %x", got, want)
			}
		})
	}

	bad := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"too short", base64.StdEncoding.EncodeToString(want[:16])},
		{"too long", hex.EncodeToString(append(want[:], 0))},
		{"not an encoding", "this is not a key"},
	}

	for _, test := range bad {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseEncryptionKey(test.value)
			if err == nil {
				t.Errorf("expected %q to be refused", test.value)
			}
		})
	}
}
