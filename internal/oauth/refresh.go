package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

const refreshTokenBytes = 32

// GenerateRefreshToken returns the raw token (sent to the client exactly
// once) and its hash (stored server-side).
func GenerateRefreshToken() (
	rawToken string,
	tokenHash []byte,
	err error,
) {
	value := make([]byte, refreshTokenBytes)

	if _, err := rand.Read(value); err != nil {
		return "", nil, fmt.Errorf(
			"generate refresh token: %w",
			err,
		)
	}

	rawToken = base64.RawURLEncoding.EncodeToString(value)
	tokenHash = HashRefreshToken(rawToken)

	return rawToken, tokenHash, nil
}

func HashRefreshToken(rawToken string) []byte {
	sum := sha256.Sum256([]byte(rawToken))
	return sum[:]
}

func ValidRefreshToken(rawToken string) bool {
	decoded, err := base64.RawURLEncoding.Strict().
		DecodeString(rawToken)

	return err == nil && len(decoded) == refreshTokenBytes
}
