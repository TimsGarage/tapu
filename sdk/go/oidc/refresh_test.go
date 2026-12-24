package oidc

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/timsgarage/tapu/sdk/go/tapujwt"
)

// loginCallback runs the login + callback flow against the fake and returns
// the session cookies it set.
func loginCallback(t *testing.T, c *Client) (access, refresh *http.Cookie) {
	t.Helper()

	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login?redirect=/dash", nil)
	loginW := httptest.NewRecorder()
	c.LoginHandler(loginW, loginReq)

	var stateCookie *http.Cookie
	for _, ck := range loginW.Result().Cookies() {
		if ck.Name == stateCookieName {
			stateCookie = ck
		}
	}
	if stateCookie == nil {
		t.Fatal("state cookie not set")
	}
	state := strings.SplitN(stateCookie.Value, "|", 3)[0]

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+state, nil)
	cbReq.AddCookie(stateCookie)
	cbW := httptest.NewRecorder()
	c.CallbackHandler(cbW, cbReq)
	if cbW.Code != http.StatusFound {
		t.Fatalf("callback failed: %d %s", cbW.Code, cbW.Body.String())
	}

	for _, ck := range cbW.Result().Cookies() {
		switch ck.Name {
		case c.CookieName():
			access = ck
		case c.CookieName() + "_refresh":
			refresh = ck
		}
	}
	return access, refresh
}

// expiredAccessToken signs an already-expired access token, as the session
// cookie would hold after the access token TTL passed.
func expiredAccessToken(t *testing.T, priv ed25519.PrivateKey, issuer string) string {
	t.Helper()

	claims := &tapujwt.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "user-1",
			Audience:  jwt.ClaimStrings{"my-api"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
		},
		TokenType: "access_token",
		Scope:     "openid profile",
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = "k1"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestCallbackSetsRefreshCookie(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c := newTestClient(t, issuer)

	access, refresh := loginCallback(t, c)
	if access == nil || access.Value == "" {
		t.Fatal("access cookie not set")
	}
	if refresh == nil || refresh.Value != "refresh-0" {
		t.Fatalf("refresh cookie not set: %+v", refresh)
	}
	if !refresh.HttpOnly {
		t.Fatal("refresh cookie must be HttpOnly")
	}
}

func TestSessionTokenReturnsValidAccessToken(t *testing.T) {
	issuer, _, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	access, _ := loginCallback(t, c)

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.AddCookie(access)
	w := httptest.NewRecorder()

	token, err := c.SessionToken(w, req)
	if err != nil {
		t.Fatalf("SessionToken: %v", err)
	}
	if token != access.Value {
		t.Fatal("expected the existing access token back")
	}
	if stats.RefreshCalls() != 0 {
		t.Fatal("valid token must not trigger a refresh")
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("no cookies should be rewritten for a valid token")
	}
}

func TestSessionTokenRefreshesExpiredAccessToken(t *testing.T) {
	issuer, priv, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	_, refresh := loginCallback(t, c)

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.AddCookie(&http.Cookie{
		Name:  c.CookieName(),
		Value: expiredAccessToken(t, priv, issuer),
	})
	req.AddCookie(refresh)
	w := httptest.NewRecorder()

	token, err := c.SessionToken(w, req)
	if err != nil {
		t.Fatalf("SessionToken: %v", err)
	}
	if token == "" {
		t.Fatal("expected a refreshed access token")
	}
	if stats.RefreshCalls() != 1 {
		t.Fatalf("expected 1 refresh call, got %d", stats.RefreshCalls())
	}
	if _, err := c.Verify(req.Context(), token); err != nil {
		t.Fatalf("refreshed token must verify: %v", err)
	}

	// the new pair must be written back as cookies
	var newAccess, newRefresh *http.Cookie
	for _, ck := range w.Result().Cookies() {
		switch ck.Name {
		case c.CookieName():
			newAccess = ck
		case c.CookieName() + "_refresh":
			newRefresh = ck
		}
	}
	if newAccess == nil || newAccess.Value != token {
		t.Fatal("new access cookie not set")
	}
	if newRefresh == nil || newRefresh.Value != "refresh-1" {
		t.Fatalf("rotated refresh cookie not set: %+v", newRefresh)
	}
}

func TestSessionTokenRejectedRefreshReturnsEmpty(t *testing.T) {
	issuer, priv, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.AddCookie(&http.Cookie{
		Name:  c.CookieName(),
		Value: expiredAccessToken(t, priv, issuer),
	})
	req.AddCookie(&http.Cookie{
		Name:  c.CookieName() + "_refresh",
		Value: "refresh-never-issued",
	})
	w := httptest.NewRecorder()

	token, err := c.SessionToken(w, req)
	if err != nil {
		t.Fatalf("rejected grant is not a transport error: %v", err)
	}
	if token != "" {
		t.Fatal("expected empty token for a dead session")
	}
	if stats.RefreshCalls() != 1 {
		t.Fatalf("expected 1 refresh call, got %d", stats.RefreshCalls())
	}
}

func TestSessionTokenConcurrentRefreshUsesCache(t *testing.T) {
	issuer, priv, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	_, refresh := loginCallback(t, c)

	newRequest := func() (*httptest.ResponseRecorder, *http.Request) {
		req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
		req.AddCookie(&http.Cookie{
			Name:  c.CookieName(),
			Value: expiredAccessToken(t, priv, issuer),
		})
		// both requests still carry the ORIGINAL refresh token, like two
		// in-flight requests whose responses crossed on the wire
		req.AddCookie(refresh)
		return httptest.NewRecorder(), req
	}

	w1, r1 := newRequest()
	token1, err := c.SessionToken(w1, r1)
	if err != nil || token1 == "" {
		t.Fatalf("first refresh: token=%q err=%v", token1, err)
	}

	// the server has now rotated refresh-0; a second request carrying it
	// would be rejected — the cache must bridge it instead
	w2, r2 := newRequest()
	token2, err := c.SessionToken(w2, r2)
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if token2 != token1 {
		t.Fatal("concurrent request must converge on the cached token pair")
	}
	if stats.RefreshCalls() != 1 {
		t.Fatalf("cache must avoid a second refresh call, got %d", stats.RefreshCalls())
	}
}

func TestLogoutClearsRefreshCookie(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c := newTestClient(t, issuer)

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	w := httptest.NewRecorder()
	c.LogoutHandler(w, req)

	cleared := map[string]bool{}
	for _, ck := range w.Result().Cookies() {
		if ck.Value == "" && ck.Expires.Before(time.Now()) {
			cleared[ck.Name] = true
		}
	}
	if !cleared[c.CookieName()] {
		t.Fatal("access cookie not cleared")
	}
	if !cleared[c.CookieName()+"_refresh"] {
		t.Fatal("refresh cookie not cleared")
	}
}

func TestSecureCookiesConfig(t *testing.T) {
	issuer, _, _ := fakeTapu(t)
	c, err := NewClient(Config{
		IssuerURL:     issuer,
		ClientID:      "my-backend",
		Audience:      "my-api",
		RedirectURI:   "https://app.example.com/auth/callback",
		SecureCookies: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// plain-HTTP request (r.TLS == nil), as behind a TLS-terminating proxy
	access, refresh := loginCallback(t, c)
	if access == nil || refresh == nil {
		t.Fatal("cookies not set")
	}
	if !access.Secure || !refresh.Secure {
		t.Fatal("SecureCookies=true must mark cookies Secure even without r.TLS")
	}
}

func TestLogoutRevokesRefreshTokenServerSide(t *testing.T) {
	issuer, _, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	_, refresh := loginCallback(t, c)
	if refresh == nil {
		t.Fatal("refresh cookie not set")
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(refresh)
	w := httptest.NewRecorder()
	c.LogoutHandler(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}
	revoked := stats.RevokeCalls()
	if len(revoked) != 1 || revoked[0] != refresh.Value {
		t.Fatalf("expected revoke call with the refresh token, got %v", revoked)
	}
}

func TestLogoutWithoutRefreshCookieSkipsRevoke(t *testing.T) {
	issuer, _, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	w := httptest.NewRecorder()
	c.LogoutHandler(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}
	if len(stats.RevokeCalls()) != 0 {
		t.Fatal("no revoke call expected without a refresh cookie")
	}
}

func TestSessionTokenRefreshesWhenAccessCookieMissing(t *testing.T) {
	// Regression guard for the production disconnect bug: browsers delete the
	// access cookie when its Expires (== token TTL) passes, so after expiry
	// requests carry ONLY the refresh cookie. SessionToken used to return ""
	// immediately in that case and never attempt the refresh — every session
	// died at the first token expiry. This test fails on that code.
	issuer, _, stats := fakeTapu(t)
	c := newTestClient(t, issuer)

	_, refresh := loginCallback(t, c)
	if refresh == nil {
		t.Fatal("refresh cookie not set")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.AddCookie(refresh) // no access cookie at all
	w := httptest.NewRecorder()

	token, err := c.SessionToken(w, req)
	if err != nil {
		t.Fatalf("SessionToken: %v", err)
	}
	if token == "" {
		t.Fatal("expected a refreshed token when only the refresh cookie is present")
	}
	if stats.RefreshCalls() != 1 {
		t.Fatalf("expected 1 refresh call, got %d", stats.RefreshCalls())
	}
	if _, err := c.Verify(req.Context(), token); err != nil {
		t.Fatalf("refreshed token must verify: %v", err)
	}
	var newAccess *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == c.CookieName() {
			newAccess = ck
		}
	}
	if newAccess == nil || newAccess.Value != token {
		t.Fatal("new access cookie not written to the response")
	}
}
