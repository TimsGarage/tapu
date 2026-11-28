package clientsecret_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/timsgarage/tapu/internal/clientsecret"
)

func TestGenerate(t *testing.T) {
	first, firstHash, err := clientsecret.Generate()
	if err != nil {
		t.Fatalf("Generate() returned an error: %v", err)
	}

	second, secondHash, err := clientsecret.Generate()
	if err != nil {
		t.Fatalf("Generate() returned an error: %v", err)
	}

	if first == second {
		t.Fatal("expected unique client secrets")
	}

	if bytes.Equal(firstHash, secondHash) {
		t.Fatal("expected unique client secret hashes")
	}

	if !clientsecret.Compare(firstHash, first) {
		t.Fatal("stored hash does not match the generated secret")
	}

	if clientsecret.Compare(firstHash, second) {
		t.Fatal("stored hash matched a different secret")
	}
}

func TestCompareLegacyHash(t *testing.T) {
	// Legacy unsalted SHA-256 hashes (32 bytes) must still verify
	// for backward compatibility during upgrades.
	secret := "test-secret-value"
	sum := sha256.Sum256([]byte(secret))
	legacyHash := sum[:]

	if !clientsecret.Compare(legacyHash, secret) {
		t.Fatal("legacy hash should verify correctly")
	}

	if clientsecret.Compare(legacyHash, "wrong-secret") {
		t.Fatal("legacy hash should reject wrong secret")
	}
}

func TestHashIsSalted(t *testing.T) {
	// Same secret hashed twice should produce different stored
	// hashes because each call generates a fresh random salt.
	secret := "same-secret"
	hash1 := clientsecret.Hash(secret)
	hash2 := clientsecret.Hash(secret)

	if bytes.Equal(hash1, hash2) {
		t.Fatal("expected different salted hashes for the same secret")
	}

	if !clientsecret.Compare(hash1, secret) {
		t.Fatal("first salted hash should verify")
	}

	if !clientsecret.Compare(hash2, secret) {
		t.Fatal("second salted hash should verify")
	}
}
