package tapugin

import (
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestDevMode_AcceptsAnyToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	os.Unsetenv("APP_ENV")

	mw, err := NewMiddleware(Config{
		DevMode:  true,
		Audience: "my-api",
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) {
		subject, ok := SubjectFromContext(c)
		if !ok {
			t.Error("expected subject in context")
			c.Status(500)
			return
		}
		c.JSON(200, gin.H{"sub": subject})
	})

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer any-token-works-in-dev")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200 in dev mode, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDevMode_RejectsMissingToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	os.Unsetenv("APP_ENV")

	mw, _ := NewMiddleware(Config{DevMode: true})

	r := gin.New()
	r.Use(mw.AuthRequired())
	r.GET("/test", func(c *gin.Context) { c.Status(200) })

	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != 401 {
		t.Fatalf("expected 401 without token even in dev mode, got %d", w.Code)
	}
}

func TestDevMode_BlockedInProduction(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("APP_ENV", "production")

	_, err := NewMiddleware(Config{DevMode: true})
	if err == nil {
		t.Fatal("expected error when DevMode=true and APP_ENV=production")
	}
}

func TestDevMode_VerifyToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	os.Unsetenv("APP_ENV")

	mw, _ := NewMiddleware(Config{DevMode: true, Audience: "my-api"})

	claims, err := mw.VerifyToken(t.Context(), "dev-bearer-token")
	if err != nil {
		t.Fatalf("VerifyToken in dev mode: %v", err)
	}
	if claims.Issuer != DevIssuer {
		t.Errorf("expected dev issuer %q, got %q", DevIssuer, claims.Issuer)
	}
	if claims.Username != "dev-user" {
		t.Errorf("expected dev-user, got %q", claims.Username)
	}
}

func TestDevMode_CustomClaims(t *testing.T) {
	gin.SetMode(gin.TestMode)
	os.Unsetenv("APP_ENV")

	custom := DefaultDevClaims("custom-api")
	custom.Username = "alice"
	custom.Subject = "11111111-2222-3333-4444-555555555555"

	mw, _ := NewMiddleware(Config{DevMode: true, DevClaims: custom})

	claims, err := mw.VerifyToken(t.Context(), "anything")
	if err != nil {
		t.Fatal(err)
	}
	if claims.Username != "alice" {
		t.Errorf("expected alice, got %q", claims.Username)
	}
	if claims.Subject != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("unexpected subject: %q", claims.Subject)
	}
}
