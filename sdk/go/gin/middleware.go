package tapugin

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// contextKey is the key used to store verified claims in the Gin context.
const contextKey = "tapu-claims"

// Config holds the settings for the Tapu authentication middleware.
type Config struct {
	// IssuerURL is the base URL of the Tapu IAM server,
	// e.g. "https://auth.example.com".
	IssuerURL string

	// Audience is the expected audience (service audience) of
	// access tokens. Tokens with a different audience are rejected.
	// Leave empty to skip audience validation.
	Audience string

	// HTTPClient is used to fetch the JWKS. If nil, a default
	// client with a 10-second timeout is used.
	HTTPClient *http.Client

	// JWKSRefreshTTL controls how often the JWKS is re-fetched.
	// Defaults to 5 minutes.
	JWKSRefreshTTL time.Duration

	// DevMode bypasses real Tapu verification for local development.
	// When true, any Bearer token is accepted and DevClaims are returned.
	// The middleware refuses to start in dev mode if APP_ENV=production.
	// NEVER enable this in production.
	DevMode bool

	// DevClaims are returned for every request in DevMode.
	// Defaults to a single dev user if left zero.
	DevClaims *Claims
}

// DevIssuer is the issuer value used for all dev-mode tokens/claims.
// It is intentionally distinct from any real Tapu issuer so dev
// tokens can never be mistaken for production tokens.
const DevIssuer = "tapu-dev.local"

// DefaultDevClaims returns the claims used in DevMode when no custom
// DevClaims are configured.
func DefaultDevClaims(audience string) *Claims {
	return &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    DevIssuer,
			Subject:   "00000000-0000-0000-0000-000000000001",
			Audience:  jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        "dev-token",
		},
		TokenType: "access_token",
		ClientID:  "dev-client",
		Username:  "dev-user",
		Scope:     "openid profile",
	}
}

// Middleware creates a Tapu authentication middleware for Gin.
//
// Usage:
//
//	mw, err := tapugin.NewMiddleware(tapugin.Config{
//	    IssuerURL: "https://auth.example.com",
//	    Audience:  "my-api",
//	})
//	if err != nil { log.Fatal(err) }
//
//	router := gin.Default()
//	router.Use(mw.AuthRequired())
//	// or for specific route groups:
//	api := router.Group("/api")
//	api.Use(mw.AuthRequired())
func NewMiddleware(cfg Config) (*Middleware, error) {
	if cfg.DevMode {
		if err := checkDevModeAllowed(); err != nil {
			return nil, err
		}
	}

	issuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if issuer == "" && !cfg.DevMode {
		return nil, errMissingIssuer
	}

	audience := strings.TrimSpace(cfg.Audience)

	// In dev mode, default the issuer to the dev issuer so tokens are
	// clearly distinguishable from real Tapu tokens.
	if cfg.DevMode && issuer == "" {
		issuer = DevIssuer
	}

	m := &Middleware{
		issuer:    issuer,
		audience:  audience,
		devMode:   cfg.DevMode,
		devClaims: cfg.DevClaims,
	}

	if cfg.DevMode {
		if m.devClaims == nil {
			m.devClaims = DefaultDevClaims(audience)
		}
		return m, nil
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	refreshTTL := cfg.JWKSRefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = 5 * time.Minute
	}

	m.keySet = newKeySet(
		issuer+"/.well-known/jwks.json",
		httpClient,
		refreshTTL,
	)

	return m, nil
}

// checkDevModeAllowed refuses to enable dev mode when APP_ENV=production.
// This is a hard safety guard: dev mode must never run in production.
func checkDevModeAllowed() error {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	if env == "production" || env == "prod" {
		return errDevModeInProduction
	}
	return nil
}

// Middleware verifies Tapu-issued access tokens and stores the
// resulting claims in the Gin context.
type Middleware struct {
	issuer    string
	audience  string
	keySet    *keySet
	devMode   bool
	devClaims *Claims
}

// AuthRequired returns a Gin middleware that requires a valid
// Tapu Bearer access token. On failure it responds with 401 JSON.
func (m *Middleware) AuthRequired() gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, err := m.verify(c.Request)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "invalid_token",
				"message": err.Error(),
			})
			return
		}

		c.Set(contextKey, claims)
		c.Next()
	}
}

// AuthOptional returns a Gin middleware that verifies the token if
// present but does not reject unauthenticated requests. Claims are
// stored in the context only when a valid token is provided.
func (m *Middleware) AuthOptional() gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, err := m.verify(c.Request)
		if err == nil {
			c.Set(contextKey, claims)
		}
		c.Next()
	}
}

// RequireScope returns a Gin middleware that must be used after
// AuthRequired. It rejects requests whose token scope does not
// include the given scope with 403.
func (m *Middleware) RequireScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, ok := ClaimsFromContext(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "unauthenticated",
			})
			return
		}

		if !claims.HasScope(scope) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":          "insufficient_scope",
				"required_scope": scope,
			})
			return
		}

		c.Next()
	}
}

// VerifyToken validates a raw Bearer token string and returns its
// claims. In DevMode, any non-empty token is accepted and DevClaims
// are returned.
func (m *Middleware) VerifyToken(ctx context.Context, rawToken string) (*Claims, error) {
	if m.devMode {
		if rawToken == "" {
			return nil, errMissingToken
		}
		// Return a copy with fresh timestamps so dev sessions don't
		// appear expired.
		claims := *m.devClaims
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(24 * time.Hour))
		claims.IssuedAt = jwt.NewNumericDate(time.Now())
		return &claims, nil
	}
	if rawToken == "" {
		return nil, errMissingToken
	}

	claims := &Claims{}

	parsed, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(token *jwt.Token) (any, error) {
			kid, _ := token.Header["kid"].(string)
			if kid == "" {
				return nil, errMissingKeyID
			}
			return m.keySet.get(ctx, kid)
		},
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(m.issuer),
		jwt.WithExpirationRequired(),
	)

	if err != nil || !parsed.Valid {
		return nil, errInvalidToken
	}

	if claims.TokenType != "access_token" {
		return nil, errNotAccessToken
	}

	if m.audience != "" {
		found := false
		for _, aud := range claims.Audience {
			if aud == m.audience {
				found = true
				break
			}
		}
		if !found {
			return nil, errAudienceMismatch
		}
	}

	return claims, nil
}

// verify extracts and validates a Bearer access token from the request.
func (m *Middleware) verify(r *http.Request) (*Claims, error) {
	rawToken := bearerToken(r)
	if rawToken == "" {
		return nil, errMissingToken
	}

	if m.devMode {
		claims := *m.devClaims
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(24 * time.Hour))
		claims.IssuedAt = jwt.NewNumericDate(time.Now())
		return &claims, nil
	}

	claims := &Claims{}

	parsed, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(token *jwt.Token) (any, error) {
			kid, _ := token.Header["kid"].(string)
			if kid == "" {
				return nil, errMissingKeyID
			}
			return m.keySet.get(context.Background(), kid)
		},
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(m.issuer),
		jwt.WithExpirationRequired(),
	)

	if err != nil || !parsed.Valid {
		return nil, errInvalidToken
	}

	if claims.TokenType != "access_token" {
		return nil, errNotAccessToken
	}

	if m.audience != "" {
		found := false
		for _, aud := range claims.Audience {
			if aud == m.audience {
				found = true
				break
			}
		}
		if !found {
			return nil, errAudienceMismatch
		}
	}

	return claims, nil
}

func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	parts := strings.Fields(auth)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return parts[1]
	}
	return ""
}

// ClaimsFromContext retrieves the verified Tapu claims from the
// Gin context. Returns false if AuthRequired was not applied or
// the token was invalid.
func ClaimsFromContext(c *gin.Context) (*Claims, bool) {
	raw, ok := c.Get(contextKey)
	if !ok {
		return nil, false
	}
	claims, ok := raw.(*Claims)
	return claims, ok
}

// SubjectFromContext is a convenience helper that returns the
// token subject (Tapu user UUID) from the Gin context.
func SubjectFromContext(c *gin.Context) (string, bool) {
	claims, ok := ClaimsFromContext(c)
	if !ok {
		return "", false
	}
	return claims.Subject, true
}

// UsernameFromContext is a convenience helper that returns the
// username from the Gin context (empty if the profile scope was
// not granted).
func UsernameFromContext(c *gin.Context) (string, bool) {
	claims, ok := ClaimsFromContext(c)
	if !ok {
		return "", false
	}
	return claims.Username, true
}
