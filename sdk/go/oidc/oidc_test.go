package oidc

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/timsgarage/tapu/sdk/go/tapujwt"
)

// fakeStats tracks the fake token endpoint's refresh-grant state: which
// refresh tokens were issued, which were consumed (rotated), and how many
// refresh grants were served.
type fakeStats struct {
	mu           sync.Mutex
	refreshCalls int
	revokeCalls  int
	revokedTokens []string
	issued       map[string]bool
	used         map[string]bool
	counter      int
}

func (s *fakeStats) RefreshCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshCalls
}

func (s *fakeStats) RevokeCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.revokedTokens...)
}

// fakeTapu serves JWKS + token endpoint and records the authorize redirect.
func fakeTapu(t *testing.T) (issuer string, priv ed25519.PrivateKey, stats *fakeStats) {
	t.Helper()

	stats = &fakeStats{
		issued: map[string]bool{},
		used:   map[string]bool{},
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(tapujwt.JWKSPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
				"kid": "k1", "x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		grant := r.PostFormValue("grant_type")
		var refreshToken string
		switch grant {
		case "authorization_code":
			refreshToken = "refresh-0"
			stats.mu.Lock()
			stats.issued[refreshToken] = true
			stats.mu.Unlock()
		case "refresh_token":
			presented := r.PostFormValue("refresh_token")
			stats.mu.Lock()
			stats.refreshCalls++
			ok := stats.issued[presented] && !stats.used[presented]
			if ok {
				stats.used[presented] = true
				stats.counter++
				refreshToken = fmt.Sprintf("refresh-%d", stats.counter)
				stats.issued[refreshToken] = true
			}
			stats.mu.Unlock()
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
		default:
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		// issue a real signed access token
		claims := &tapujwt.Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    issuerURL(r.Host, r.TLS != nil),
				Subject:   "user-1",
				Audience:  jwt.ClaimStrings{"my-api"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			TokenType: "access_token",
			Scope:     "openid profile",
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		tok.Header["kid"] = "k1"
		signed, _ := tok.SignedString(priv)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token":       signed,
			"token_type":         "Bearer",
			"expires_in":         3600,
			"refresh_token":      refreshToken,
			"refresh_expires_in": 3600,
		})
	})
	mux.HandleFunc("/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		stats.mu.Lock()
		stats.revokeCalls++
		stats.revokedTokens = append(stats.revokedTokens, r.PostFormValue("token"))
		stats.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return server.URL, priv, stats
}

func issuerURL(host string, tls bool) string {
	scheme := "http"
	if tls {
		scheme = "https"
	}
	return scheme + "://" + host
}

func newTestClient(t *testing.T, issuer string) *Client {
	t.Helper()
	c, err := NewClient(Config{
		IssuerURL:   issuer,
		ClientID:    "my-backend",
		Audience:    "my-api",
		RedirectURI: "https://app.example.com/auth/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoginHandlerRedirectsToAuthorize(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c := newTestClient(t, issuer)

	req := httptest.NewRequest(http.MethodGet, "/auth/login?redirect=/latios/", nil)
	w := httptest.NewRecorder()
	c.LoginHandler(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc.String(), issuer+"/oauth/authorize?") {
		t.Fatalf("unexpected redirect: %s", loc)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatal("missing PKCE params")
	}
	if q.Get("audience") != "my-api" || q.Get("client_id") != "my-backend" {
		t.Fatal("missing client/audience params")
	}
	// state cookie set
	cookies := w.Result().Cookies()
	found := false
	for _, ck := range cookies {
		if ck.Name == stateCookieName {
			found = true
		}
	}
	if !found {
		t.Fatal("state cookie not set")
	}
}

func TestCallbackExchangesCodeAndSetsCookie(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c := newTestClient(t, issuer)

	// simulate login to obtain a valid state cookie
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login?redirect=/dash", nil)
	loginW := httptest.NewRecorder()
	c.LoginHandler(loginW, loginReq)
	var stateCookie *http.Cookie
	for _, ck := range loginW.Result().Cookies() {
		if ck.Name == stateCookieName {
			stateCookie = ck
		}
	}
	state := strings.SplitN(stateCookie.Value, "|", 3)[0]

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+state, nil)
	cbReq.AddCookie(stateCookie)
	cbW := httptest.NewRecorder()
	c.CallbackHandler(cbW, cbReq)

	if cbW.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d (body: %s)", cbW.Code, cbW.Body.String())
	}
	if loc := cbW.Header().Get("Location"); loc != "/dash" {
		t.Fatalf("expected redirect to /dash, got %s", loc)
	}
	var authCookie *http.Cookie
	for _, ck := range cbW.Result().Cookies() {
		if ck.Name == c.CookieName() {
			authCookie = ck
		}
	}
	if authCookie == nil || authCookie.Value == "" {
		t.Fatal("session cookie not set")
	}
	if !authCookie.HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}

	// the issued token must verify
	claims, err := c.Verify(cbReq.Context(), authCookie.Value)
	if err != nil {
		t.Fatalf("verify issued token: %v", err)
	}
	if claims.Subject != "user-1" {
		t.Fatalf("unexpected subject %q", claims.Subject)
	}
}

func TestCallbackStateMismatch(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c := newTestClient(t, issuer)

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state=wrong", nil)
	cbReq.AddCookie(&http.Cookie{Name: stateCookieName, Value: "right|verifier|/"})
	cbW := httptest.NewRecorder()
	c.CallbackHandler(cbW, cbReq)

	if cbW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on state mismatch, got %d", cbW.Code)
	}
}

func TestLogoutClearsCookie(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c := newTestClient(t, issuer)

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	w := httptest.NewRecorder()
	c.LogoutHandler(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}
	for _, ck := range w.Result().Cookies() {
		if ck.Name == c.CookieName() && ck.Value != "" {
			t.Fatal("cookie not cleared")
		}
	}
}

func TestSanitizeRedirect(t *testing.T) {
	cases := map[string]string{
		"":                 "/",
		"/dash":            "/dash",
		"https://evil.com": "/",
		"//evil.com":       "/",
	}
	for in, want := range cases {
		if got := SanitizeRedirect(in); got != want {
			t.Errorf("SanitizeRedirect(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(Config{}); err == nil {
		t.Fatal("expected error for empty config")
	}
	if _, err := NewClient(Config{IssuerURL: "https://a", ClientID: "c", Audience: "a"}); err == nil {
		t.Fatal("expected error for missing RedirectURI")
	}
}
