package oauth_test

import (
	"bytes"
	"testing"

	"github.com/timsgarage/tapu/internal/oauth"
)

func TestGenerateRefreshToken(t *testing.T) {
	first, firstHash, err := oauth.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("GenerateRefreshToken() returned an error: %v", err)
	}

	second, secondHash, err := oauth.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("GenerateRefreshToken() returned an error: %v", err)
	}

	if first == second {
		t.Fatal("expected unique refresh tokens")
	}

	if bytes.Equal(firstHash, secondHash) {
		t.Fatal("expected unique refresh-token hashes")
	}

	if !oauth.ValidRefreshToken(first) {
		t.Fatal("expected generated refresh token to be valid")
	}

	if !bytes.Equal(firstHash, oauth.HashRefreshToken(first)) {
		t.Fatal("expected hash to match the raw token")
	}
}

func TestValidRefreshTokenRejectsMalformed(t *testing.T) {
	for _, raw := range []string{
		"",
		"short",
		"!!!!not-base64!!!!",
		"dG9vLXNob3J0", // valid base64, wrong length
	} {
		if oauth.ValidRefreshToken(raw) {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
}
