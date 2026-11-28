package clientsecret

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

const (
	secretBytes = 32
	saltBytes   = 16

	// legacyHashLength is the length of the old unsalted SHA-256
	// hash (32 bytes). New hashes are salted: 16-byte salt +
	// 32-byte hash = 48 bytes.
	legacyHashLength = 32
	saltedHashLength = saltBytes + sha256.Size
)

func Generate() (string, []byte, error) {
	value := make([]byte, secretBytes)

	if _, err := rand.Read(value); err != nil {
		return "", nil, fmt.Errorf("generate client secret: %w", err)
	}

	secret := base64.RawURLEncoding.EncodeToString(value)
	hash := Hash(secret)

	return secret, hash, nil
}

// Hash produces a salted SHA-256 hash: salt || SHA-256(salt || secret).
// The salt prevents precomputed/rainbow-table attacks and ensures
// identical secrets produce different stored hashes.
func Hash(secret string) []byte {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		// rand.Read should never fail; fall back to a hash of
		// the secret alone (still better than a fixed salt).
		sum := sha256.Sum256([]byte(secret))
		return sum[:]
	}

	return HashWithSalt(secret, salt)
}

// HashWithSalt produces a deterministic salted hash for a given salt.
func HashWithSalt(secret string, salt []byte) []byte {
	combined := make([]byte, 0, len(salt)+len(secret))
	combined = append(combined, salt...)
	combined = append(combined, secret...)

	sum := sha256.Sum256(combined)

	result := make([]byte, 0, len(salt)+sha256.Size)
	result = append(result, salt...)
	result = append(result, sum[:]...)

	return result
}

// Compare verifies a raw secret against a stored hash. It supports
// both the legacy unsalted format (32 bytes) and the new salted
// format (48 bytes) for backward compatibility during upgrades.
func Compare(storedHash []byte, secret string) bool {
	switch len(storedHash) {
	case saltedHashLength:
		salt := storedHash[:saltBytes]
		expected := storedHash[saltBytes:]
		combined := make([]byte, 0, len(salt)+len(secret))
		combined = append(combined, salt...)
		combined = append(combined, secret...)
		actual := sha256.Sum256(combined)
		return subtle.ConstantTimeCompare(actual[:], expected) == 1

	case legacyHashLength:
		// Legacy unsalted hash — still accepted for existing
		// clients during migration. New secrets always use the
		// salted format.
		sum := sha256.Sum256([]byte(secret))
		return subtle.ConstantTimeCompare(sum[:], storedHash) == 1

	default:
		return false
	}
}
