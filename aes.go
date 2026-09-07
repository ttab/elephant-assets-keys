package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// EncryptionKeySize is the length in bytes of the key that seals secret key
// material at rest.
const EncryptionKeySize = 32

// ParseEncryptionKey decodes the key-encryption key a service reads from its
// environment (elephant-assets: PASSWORD_ENCRYPTION_KEY, elephant-hub:
// ASSET_KEY_ENCRYPTION_KEY) into the key NewPostgresStore takes.
//
// Both a base64 and a hex encoding of the EncryptionKeySize raw bytes are
// accepted, because the two services were configured with different
// encodings before they shared this code, and a deployed secret is not worth
// re-cutting over spelling. The two cannot be confused: 64 base64 characters
// decode to 48 bytes, so a value that both parses as hex and has the right
// length is hex.
func ParseEncryptionKey(value string) ([EncryptionKeySize]byte, error) {
	var key [EncryptionKeySize]byte

	value = strings.TrimSpace(value)
	if value == "" {
		return key, errors.New("no key-encryption key set")
	}

	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != EncryptionKeySize {
		decoded, err = decodeBase64(value)
		if err != nil {
			return key, errors.New(
				"the key-encryption key is neither base64 nor hex")
		}
	}

	if len(decoded) != EncryptionKeySize {
		return key, fmt.Errorf(
			"the key-encryption key must be %d bytes, got %d",
			EncryptionKeySize, len(decoded))
	}

	copy(key[:], decoded)

	return key, nil
}

// decodeBase64 accepts every base64 alphabet and padding combination, so a
// secret pasted out of one tool is not rejected by another.
func decodeBase64(value string) ([]byte, error) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}

	for _, enc := range encodings {
		decoded, err := enc.DecodeString(value)
		if err == nil {
			return decoded, nil
		}
	}

	return nil, errors.New("invalid base64")
}

// encrypt seals plaintext with AES-GCM under a 32-byte key, returning a
// versioned base64url string. The scheme matches elephant-index's stored
// credential encryption.
func encrypt(plaintext []byte, key [EncryptionKeySize]byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())

	_, err = io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, plaintext, nil)

	return "v1." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// decrypt reverses encrypt.
func decrypt(encrypted string, key [EncryptionKeySize]byte) ([]byte, error) {
	version, encoded, ok := strings.Cut(encrypted, ".")
	if !ok {
		return nil, errors.New("invalid format")
	}

	if version != "v1" {
		return nil, fmt.Errorf("unsupported version %q", version)
	}

	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	sealed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid encrypted payload: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(sealed) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertext := sealed[:nonceSize], sealed[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: %w", err)
	}

	return plaintext, nil
}

func newGCM(key [EncryptionKeySize]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	return gcm, nil
}
