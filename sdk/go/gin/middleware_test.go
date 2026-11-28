package tapugin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// testKeyPair generates a fresh Ed25519 key pair for testing.
func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kid := uuid.NewString()
	return pub, priv, kid
}

// mockJWKSServer serves a JWKS document with the given public key.
func mockJWKSServer(t *testing.T, pub ed25519.PublicKey, kid string) *httptest.Server {
	t.Helper()
	doc := jwksDocument{
		Keys: []jwkKey{{
			KeyType:   "OKP",
			Curve:     "Ed25519",
			Use:       "sig",
			Algorithm: "EdDSA",
			KeyID:     kid,
			X:         base64.RawURLEncoding.EncodeToString(pub),
		}},
	}
	body, _ := json.Marshal(doc)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
}

// signToken creates a signed access token for testing.
func signToken(t *testing.T, priv ed25519.PrivateKey, kid, issuer, audience string, scope string, expired bool) string {
	t.Helper()
	now := time.Now().UTC()
	exp := now.Add(5 * time.Minute)
	if expired {
		exp = now.Add(-5 * time.Minute)
	}

	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   uuid.NewString(),
			Audience:  jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        uuid.NewString(),
		},
		TokenType: "access_token",
		ClientID:  "test-client",
		Username:  "testuser",
		Scope:     scope,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = kid
	token.Header["typ"] = "at+jwt"

	signed, err := token.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func setupTest(t *testing.T) (*Middleware, ed25519.PrivateKey, string, string, func()) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	pub, priv, kid := testKeyPair(t)
	jwksServer := mockJWKSServer(t, pub, kid)
	issuer := jwksServer.URL

	mw, err := NewMiddleware(Config{
		IssuerURL:      issuer,
		Audience:       "my-api",
		JWKSRefreshTTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	return mw, priv, kid, issuer, jwksServer.Close
}

func TestAuthRequired_ValidToken(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, issuer, "my-api", "openid profile", false)

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) {
		claims, ok := ClaimsFromContext(c)
		if !ok {
			t.Error("expected claims in context")
			c.Status(500)
			return
		}
		if claims.TokenType != "access_token" {
			t.Errorf("unexpected token type: %s", claims.TokenType)
		}
		if !claims.HasScope("profile") {
			t.Error("expected profile scope")
		}
		subject, _ := SubjectFromContext(c)
		username, _ := UsernameFromContext(c)
		c.JSON(200, gin.H{"subject": subject, "username": username})
	})

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAuthRequired_NoToken(t *testing.T) {
	mw, _, _, _, cleanup := setupTest(t)
	defer cleanup()

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 401 {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAuthRequired_ExpiredToken(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, issuer, "my-api", "openid", true)

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 401 {
		t.Fatalf("expected 401 for expired token, got %d", w.Code)
	}
}

func TestAuthRequired_WrongAudience(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, issuer, "other-api", "openid", false)

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 401 {
		t.Fatalf("expected 401 for wrong audience, got %d", w.Code)
	}
}

func TestAuthRequired_WrongIssuer(t *testing.T) {
	mw, priv, kid, _, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, "https://evil.example.com", "my-api", "openid", false)

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 401 {
		t.Fatalf("expected 401 for wrong issuer, got %d", w.Code)
	}
}

func TestAuthRequired_NotAccessToken(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	// Sign a token with token_type=id_token
	now := time.Now().UTC()
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   uuid.NewString(),
			Audience:  jwt.ClaimStrings{"my-api"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		TokenType: "id_token",
		Scope:     "openid",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = kid
	signed, err := token.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+signed)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 401 {
		t.Fatalf("expected 401 for id_token, got %d", w.Code)
	}
}

func TestRequireScope(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, issuer, "my-api", "openid profile", false)

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/admin", mw.RequireScope("admin"), func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 403 {
		t.Fatalf("expected 403 for missing scope, got %d", w.Code)
	}
}

func TestRequireScope_Sufficient(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, issuer, "my-api", "openid profile admin", false)

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/admin", mw.RequireScope("admin"), func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestAuthOptional_NoToken(t *testing.T) {
	mw, _, _, _, cleanup := setupTest(t)
	defer cleanup()

	r := gin.New()
	r.Use(mw.AuthOptional())
	r.GET("/test", func(c *gin.Context) {
		_, authenticated := ClaimsFromContext(c)
		c.JSON(200, gin.H{"authenticated": authenticated})
	})

	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var body map[string]bool
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["authenticated"] {
		t.Fatal("expected authenticated=false without token")
	}
}

func TestAuthOptional_WithToken(t *testing.T) {
	mw, priv, kid, issuer, cleanup := setupTest(t)
	defer cleanup()

	token := signToken(t, priv, kid, issuer, "my-api", "openid profile", false)

	r := gin.New()
	r.Use(mw.AuthOptional())
	r.GET("/test", func(c *gin.Context) {
		claims, authenticated := ClaimsFromContext(c)
		subject := ""
		if authenticated {
			subject = claims.Subject
		}
		c.JSON(200, gin.H{"authenticated": authenticated, "subject": subject})
	})

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var body map[string]any
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["authenticated"] != true {
		t.Fatal("expected authenticated=true with valid token")
	}
}

func TestNewMiddleware_MissingIssuer(t *testing.T) {
	_, err := NewMiddleware(Config{})
	if err == nil {
		t.Fatal("expected error for missing IssuerURL")
	}
}

func TestClaimsHasScope(t *testing.T) {
	c := &Claims{Scope: "openid profile admin"}
	if !c.HasScope("profile") {
		t.Error("expected HasScope(profile) = true")
	}
	if !c.HasScope("admin") {
		t.Error("expected HasScope(admin) = true")
	}
	if c.HasScope("superuser") {
		t.Error("expected HasScope(superuser) = false")
	}

	empty := &Claims{}
	if empty.HasScope("openid") {
		t.Error("expected HasScope on empty scope = false")
	}
}
