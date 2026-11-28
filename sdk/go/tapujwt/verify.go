package tapujwt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	// ErrMissingIssuer is returned by NewVerifier when no issuer is given.
	ErrMissingIssuer = errors.New("tapujwt: IssuerURL is required")
	// ErrMissingToken is returned by Verify when the token is empty.
	ErrMissingToken = errors.New("tapujwt: token is required")
	// ErrMissingKeyID is returned when the token header has no kid.
	ErrMissingKeyID = errors.New("tapujwt: token is missing a key ID (kid)")
	// ErrInvalidToken is returned when the token fails signature,
	// issuer or expiry validation.
	ErrInvalidToken = errors.New("tapujwt: token is invalid or expired")
	// ErrNotAccessToken is returned when token_type is not "access_token".
	ErrNotAccessToken = errors.New("tapujwt: token is not an access token")
	// ErrAudienceMismatch is returned when the token audience does not
	// contain the expected audience.
	ErrAudienceMismatch = errors.New("tapujwt: token audience does not match the expected audience")
)

// Config holds the settings for a Verifier.
type Config struct {
	// IssuerURL is the base URL of the Tapu IAM server,
	// e.g. "https://auth.example.com".
	IssuerURL string

	// Audience is the expected audience (service audience) of access
	// tokens. Tokens without this audience are rejected. Leave empty to
	// skip audience validation.
	Audience string

	// HTTPClient is used to fetch the JWKS. If nil, a default client with
	// a 10-second timeout is used.
	HTTPClient *http.Client

	// JWKSRefreshTTL controls how often the JWKS is re-fetched.
	// Defaults to 5 minutes.
	JWKSRefreshTTL time.Duration
}

// Verifier validates Tapu-issued EdDSA access tokens against the issuer's
// JWKS. It is framework-agnostic (plain net/http, no gin) and safe for
// concurrent use.
type Verifier struct {
	issuer   string
	audience string
	keySet   *KeySet
}

// NewVerifier creates a Verifier for the given issuer.
func NewVerifier(cfg Config) (*Verifier, error) {
	issuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if issuer == "" {
		return nil, ErrMissingIssuer
	}
	return &Verifier{
		issuer:   issuer,
		audience: strings.TrimSpace(cfg.Audience),
		keySet:   NewKeySet(issuer+JWKSPath, cfg.HTTPClient, cfg.JWKSRefreshTTL),
	}, nil
}

// KeySet returns the underlying key set (useful for tests and custom flows).
func (v *Verifier) KeySet() *KeySet {
	return v.keySet
}

// Verify validates a raw access token and returns its claims. It enforces
// the EdDSA signing method, the configured issuer, a present expiry, that
// the token is an access token, and (if configured) the audience.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (*Claims, error) {
	if rawToken == "" {
		return nil, ErrMissingToken
	}

	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(token *jwt.Token) (any, error) {
			kid, _ := token.Header["kid"].(string)
			if kid == "" {
				return nil, ErrMissingKeyID
			}
			return v.keySet.Get(ctx, kid)
		},
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(v.issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	if claims.TokenType != "access_token" {
		return nil, ErrNotAccessToken
	}

	if v.audience != "" && !slices.Contains(claims.Audience, v.audience) {
		return nil, ErrAudienceMismatch
	}

	return claims, nil
}
