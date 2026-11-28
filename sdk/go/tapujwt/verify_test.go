package tapujwt

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// setupIssuer spins up a fake JWKS endpoint and returns the issuer URL and
// the private key used to sign test tokens.
func setupIssuer(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(JWKSPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"use": "sig",
				"alg": "EdDSA",
				"kid": "test-key",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return server.URL, priv
}

func signToken(t *testing.T, priv ed25519.PrivateKey, issuer, audience, tokenType string, expires time.Time) string {
	t.Helper()
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "user-1",
			Audience:  jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(expires),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		TokenType: tokenType,
		ClientID:  "test-client",
		Username:  "alice",
		Scope:     "openid profile",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = "test-key"
	signed, err := token.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func newTestVerifier(t *testing.T, issuer, audience string) *Verifier {
	t.Helper()
	v, err := NewVerifier(Config{IssuerURL: issuer, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyValid(t *testing.T) {
	issuer, priv := setupIssuer(t)
	v := newTestVerifier(t, issuer, "latios")

	raw := signToken(t, priv, issuer, "latios", "access_token", time.Now().Add(time.Hour))
	claims, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("expected valid token, got: %v", err)
	}
	if claims.Subject != "user-1" || claims.Username != "alice" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if !claims.HasScope("profile") || claims.HasScope("admin") {
		t.Fatalf("HasScope broken: %+v", claims)
	}
}

func TestVerifyWrongAudience(t *testing.T) {
	issuer, priv := setupIssuer(t)
	v := newTestVerifier(t, issuer, "latios")

	raw := signToken(t, priv, issuer, "other", "access_token", time.Now().Add(time.Hour))
	if _, err := v.Verify(context.Background(), raw); err == nil {
		t.Fatal("expected audience mismatch")
	}
}

func TestVerifyExpired(t *testing.T) {
	issuer, priv := setupIssuer(t)
	v := newTestVerifier(t, issuer, "latios")

	raw := signToken(t, priv, issuer, "latios", "access_token", time.Now().Add(-time.Hour))
	if _, err := v.Verify(context.Background(), raw); err == nil {
		t.Fatal("expected expiry error")
	}
}

func TestVerifyWrongIssuer(t *testing.T) {
	_, priv := setupIssuer(t)
	v := newTestVerifier(t, "https://auth.example.com", "latios")

	raw := signToken(t, priv, "https://evil.example.com", "latios", "access_token", time.Now().Add(time.Hour))
	if _, err := v.Verify(context.Background(), raw); err == nil {
		t.Fatal("expected issuer mismatch")
	}
}

func TestVerifyNotAccessToken(t *testing.T) {
	issuer, priv := setupIssuer(t)
	v := newTestVerifier(t, issuer, "latios")

	raw := signToken(t, priv, issuer, "latios", "id_token", time.Now().Add(time.Hour))
	if _, err := v.Verify(context.Background(), raw); err == nil {
		t.Fatal("expected not-access-token error")
	}
}

func TestVerifyEmptyAndMissingIssuer(t *testing.T) {
	issuer, _ := setupIssuer(t)
	v := newTestVerifier(t, issuer, "latios")

	if _, err := v.Verify(context.Background(), ""); err != ErrMissingToken {
		t.Fatalf("expected ErrMissingToken, got %v", err)
	}
	if _, err := NewVerifier(Config{}); err != ErrMissingIssuer {
		t.Fatalf("expected ErrMissingIssuer, got %v", err)
	}
}
