// Package oidc implements the OAuth 2.0 Authorization Code + PKCE (S256)
// client flow against a Tapu IAM server for stdlib net/http backends.
//
// It provides three ready-made handlers (login redirect, callback with
// code exchange, logout) plus a session-cookie helper and token
// verification via the shared tapujwt module. Mount them on any
// http.ServeMux:
//
//	client, _ := oidc.NewClient(oidc.Config{
//	    IssuerURL:   "https://auth.example.com",
//	    ClientID:    "my-backend",
//	    Audience:    "my-backend",
//	    RedirectURI: "https://app.example.com/auth/callback",
//	})
//	mux.Handle("GET /auth/login", http.HandlerFunc(client.LoginHandler))
//	mux.Handle("GET /auth/callback", http.HandlerFunc(client.CallbackHandler))
//	mux.Handle("POST /auth/logout", http.HandlerFunc(client.LogoutHandler))
//
//	// per request:
//	claims, err := client.Verify(r.Context(), oidc.TokenFromRequest(r, client.CookieName))
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/timsgarage/tapu/sdk/go/tapujwt"
)

const stateCookieName = "tapu_oauth_state"

// Config holds the settings for the OIDC client.
type Config struct {
	// IssuerURL is the base URL of the Tapu IAM server (required).
	IssuerURL string

	// ClientID is the OAuth client registered in Tapu (required).
	ClientID string

	// Audience is the service audience the access token must carry (required).
	Audience string

	// ClientSecret is set for confidential clients (HTTP Basic auth at the
	// token endpoint). Leave empty for public clients (PKCE only).
	ClientSecret string

	// RedirectURI must match a redirect URI registered for the client.
	RedirectURI string

	// CookieName is the name of the HttpOnly session cookie that stores the
	// access token. Defaults to "tapu_auth".
	CookieName string

	// SecureCookies forces the Secure attribute on all cookies, for
	// deployments behind a TLS-terminating proxy where r.TLS is always nil.
	// Leave false to derive Secure from r.TLS.
	SecureCookies bool

	// Scope defaults to "openid profile".
	Scope string

	// HTTPClient is used for the token exchange. If nil, a default client
	// with a 10-second timeout is used.
	HTTPClient *http.Client

	// JWKSRefreshTTL controls JWKS re-fetching for the verifier.
	// Defaults to 5 minutes.
	JWKSRefreshTTL time.Duration
}

// Client is an OIDC auth-code + PKCE client against a Tapu server.
// Safe for concurrent use.
type Client struct {
	cfg        Config
	verifier   *tapujwt.Verifier
	httpClient *http.Client

	// refreshMu guards refreshCache. The cache bridges concurrent requests
	// that still carry the same (already rotated) refresh token: the first
	// refresh wins server-side rotation, the rest reuse the cached result.
	refreshMu    sync.Mutex
	refreshCache map[string]cachedSession
}

// cachedSession is a freshly refreshed token pair, kept briefly so
// concurrent requests holding the previous refresh token converge on the
// same new pair instead of failing rotation.
type cachedSession struct {
	tokens   tokenResponse
	storedAt time.Time
}

// refreshCacheTTL bounds how long a rotated refresh token maps to its
// replacement. Long enough to bridge concurrent requests and out-of-order
// browser cookie updates (the race that used to death-spiral sessions into
// a logout), short enough that a stolen old token gains nothing.
const refreshCacheTTL = 10 * time.Minute

// NewClient creates the client and the token verifier.
func NewClient(cfg Config) (*Client, error) {
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if cfg.IssuerURL == "" {
		return nil, fmt.Errorf("oidc: IssuerURL is required")
	}
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("oidc: ClientID is required")
	}
	if cfg.Audience == "" {
		return nil, fmt.Errorf("oidc: Audience is required")
	}
	if cfg.RedirectURI == "" {
		return nil, fmt.Errorf("oidc: RedirectURI is required")
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "tapu_auth"
	}
	if cfg.Scope == "" {
		cfg.Scope = "openid profile"
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	verifier, err := tapujwt.NewVerifier(tapujwt.Config{
		IssuerURL:      cfg.IssuerURL,
		Audience:       cfg.Audience,
		HTTPClient:     httpClient,
		JWKSRefreshTTL: cfg.JWKSRefreshTTL,
	})
	if err != nil {
		return nil, err
	}

	return &Client{
		cfg:          cfg,
		verifier:     verifier,
		httpClient:   httpClient,
		refreshCache: make(map[string]cachedSession),
	}, nil
}

// CookieName returns the session cookie name.
func (c *Client) CookieName() string { return c.cfg.CookieName }

// secureCookie reports whether cookies must carry the Secure attribute.
func (c *Client) secureCookie(r *http.Request) bool {
	return c.cfg.SecureCookies || r.TLS != nil
}

// Verify validates a raw access token and returns its claims.
func (c *Client) Verify(ctx context.Context, rawToken string) (*tapujwt.Claims, error) {
	return c.verifier.Verify(ctx, rawToken)
}

// TokenFromRequest extracts the access token from the session cookie or
// the Authorization Bearer header.
func TokenFromRequest(r *http.Request, cookieName string) string {
	if cookie, err := r.Cookie(cookieName); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	header := r.Header.Get("Authorization")
	if strings.HasPrefix(header, "Bearer ") {
		return strings.TrimPrefix(header, "Bearer ")
	}
	return ""
}

// LoginHandler redirects the user to the Tapu authorize endpoint.
// Mount as GET, optionally taking ?redirect=<path>.
func (c *Client) LoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	state, err := randomBase64URL(24)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	verifier, err := randomBase64URL(48)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	redirect := SanitizeRedirect(r.URL.Query().Get("redirect"))

	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    state + "|" + verifier + "|" + redirect,
		Path:     "/",
		HttpOnly: true,
		Secure:   c.secureCookie(r),
		Expires:  time.Now().Add(10 * time.Minute),
		SameSite: http.SameSiteLaxMode,
	})

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("scope", c.cfg.Scope)
	q.Set("state", state)
	q.Set("audience", c.cfg.Audience)
	q.Set("code_challenge", pkceChallenge(verifier))
	q.Set("code_challenge_method", "S256")

	http.Redirect(w, r, c.cfg.IssuerURL+"/oauth/authorize?"+q.Encode(), http.StatusFound)
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	IDToken          string `json:"id_token"`
	Scope            string `json:"scope"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
}

// refreshCookieName derives the HttpOnly cookie that stores the refresh
// token next to the access-token session cookie.
func (c *Client) refreshCookieName() string {
	return c.cfg.CookieName + "_refresh"
}

// CallbackHandler handles the redirect back from Tapu, exchanges the code
// for tokens and sets the access token as HttpOnly session cookie.
// Mount as GET.
func (c *Client) CallbackHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stateCookie, err := r.Cookie(stateCookieName)
	if err != nil {
		http.Error(w, "Missing OAuth state", http.StatusBadRequest)
		return
	}
	parts := strings.SplitN(stateCookie.Value, "|", 3)
	if len(parts) != 3 {
		http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
		return
	}
	expectedState, verifier, redirect := parts[0], parts[1], parts[2]

	if r.URL.Query().Get("state") != expectedState {
		http.Error(w, "OAuth state mismatch", http.StatusBadRequest)
		return
	}

	if oauthErr := r.URL.Query().Get("error"); oauthErr != "" {
		log.Printf("[OIDC] authorize returned error: %s (%s)", oauthErr, r.URL.Query().Get("error_description"))
		http.Error(w, "Authorization failed: "+oauthErr, http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "Missing authorization code", http.StatusBadRequest)
		return
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURI)
	form.Set("code_verifier", verifier)
	if c.cfg.ClientSecret == "" {
		form.Set("client_id", c.cfg.ClientID) // public client
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost,
		c.cfg.IssuerURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret) // confidential client
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("[OIDC] token exchange failed: %v", err)
		http.Error(w, "Token exchange failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[OIDC] token endpoint returned status %d", resp.StatusCode)
		http.Error(w, "Token exchange rejected", http.StatusUnauthorized)
		return
	}

	var tokens tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil || tokens.AccessToken == "" {
		http.Error(w, "Invalid token response", http.StatusBadGateway)
		return
	}

	c.setSessionCookies(w, r, tokens)
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Expires:  time.Unix(0, 0),
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, SanitizeRedirect(redirect), http.StatusFound)
}

// setSessionCookies writes the access-token cookie and, when present, the
// refresh-token cookie for a token endpoint response.
func (c *Client) setSessionCookies(
	w http.ResponseWriter,
	r *http.Request,
	tokens tokenResponse,
) {
	expires := time.Now().Add(24 * time.Hour)
	if tokens.ExpiresIn > 0 {
		expires = time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     c.cfg.CookieName,
		Value:    tokens.AccessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   c.secureCookie(r),
		Expires:  expires,
		SameSite: http.SameSiteLaxMode,
	})

	if tokens.RefreshToken != "" {
		refresh := &http.Cookie{
			Name:     c.refreshCookieName(),
			Value:    tokens.RefreshToken,
			Path:     "/",
			HttpOnly: true,
			Secure:   c.secureCookie(r),
			SameSite: http.SameSiteLaxMode,
		}
		if tokens.RefreshExpiresIn > 0 {
			refresh.Expires = time.Now().Add(
				time.Duration(tokens.RefreshExpiresIn) * time.Second,
			)
		}
		http.SetCookie(w, refresh)
	}
}

// SessionToken returns a usable access token for the request, transparently
// refreshing it through the refresh-token cookie when the access token has
// expired. Refreshed cookies are written to w so the browser stores the new
// pair. It returns "" when there is no usable session (missing cookies,
// expired or revoked refresh token) — the caller should treat that as
// unauthenticated. A non-nil error means the refresh itself failed
// (transport or server error), not that the session is invalid.
//
// Only cookie-based sessions are refreshed; explicit Authorization Bearer
// headers are returned untouched.
func (c *Client) SessionToken(
	w http.ResponseWriter,
	r *http.Request,
) (string, error) {
	if header := r.Header.Get("Authorization"); strings.HasPrefix(header, "Bearer ") {
		return strings.TrimPrefix(header, "Bearer "), nil
	}

	cookie, err := r.Cookie(c.cfg.CookieName)
	if err == nil && cookie.Value != "" {
		if _, err := c.Verify(r.Context(), cookie.Value); err == nil {
			return cookie.Value, nil
		}
	}
	// No usable access cookie — either missing (browsers delete it when its
	// Expires passes, which matches the token TTL) or expired/invalid. Fall
	// through to the refresh cookie either way: returning early here used to
	// kill every session at the first token expiry, because the refresh was
	// never attempted once the browser had deleted the access cookie.
	refreshCookie, err := r.Cookie(c.refreshCookieName())
	if err != nil || refreshCookie.Value == "" {
		return "", nil
	}

	tokens, err := c.refreshSession(r, refreshCookie.Value)
	if err != nil {
		return "", err
	}
	if tokens == nil {
		return "", nil
	}

	c.setSessionCookies(w, r, *tokens)
	return tokens.AccessToken, nil
}

// refreshSession exchanges a refresh token for a new token pair. It returns
// nil, nil when the grant was rejected (invalid_grant): the session is dead.
func (c *Client) refreshSession(
	r *http.Request,
	refreshToken string,
) (*tokenResponse, error) {
	if cached, ok := c.cachedRefreshedSession(refreshToken); ok {
		return &cached, nil
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if c.cfg.ClientSecret == "" {
		form.Set("client_id", c.cfg.ClientID) // public client
	}

	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		c.cfg.IssuerURL+"/oauth/token",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: refresh request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusBadRequest {
		// invalid_grant: rejected, expired, rotated or revoked refresh token.
		// A concurrent request may already have rotated this same token, so
		// consult the cache once more before giving up.
		if cached, ok := c.cachedRefreshedSession(refreshToken); ok {
			return &cached, nil
		}
		return nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(
			"oidc: refresh endpoint returned status %d",
			resp.StatusCode,
		)
	}

	var tokens tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil ||
		tokens.AccessToken == "" {
		return nil, fmt.Errorf("oidc: invalid refresh response")
	}

	c.storeRefreshedSession(refreshToken, tokens)
	return &tokens, nil
}

// revokeRefreshToken asks the issuer to revoke the token's family
// (RFC 7009). Errors are logged and swallowed: logout must succeed locally
// even when the issuer is unreachable.
func (c *Client) revokeRefreshToken(r *http.Request, refreshToken string) {
	form := url.Values{}
	form.Set("token", refreshToken)
	if c.cfg.ClientSecret == "" {
		form.Set("client_id", c.cfg.ClientID) // public client
	}

	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		c.cfg.IssuerURL+"/oauth/revoke",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		log.Printf("[OIDC] build revoke request: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("[OIDC] revoke request failed: %v", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[OIDC] revoke endpoint returned status %d", resp.StatusCode)
	}
}

func (c *Client) cachedRefreshedSession(
	refreshToken string,
) (tokenResponse, bool) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	cached, ok := c.refreshCache[refreshToken]
	if !ok || time.Since(cached.storedAt) > refreshCacheTTL {
		return tokenResponse{}, false
	}

	return cached.tokens, true
}

func (c *Client) storeRefreshedSession(
	refreshToken string,
	tokens tokenResponse,
) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	// Bound the cache: drop expired entries before inserting.
	for key, cached := range c.refreshCache {
		if time.Since(cached.storedAt) > refreshCacheTTL {
			delete(c.refreshCache, key)
		}
	}

	c.refreshCache[refreshToken] = cachedSession{
		tokens:   tokens,
		storedAt: time.Now(),
	}
}
// LogoutHandler revokes the refresh token server-side (best effort) and
// clears the session cookies. Mount as POST.
func (c *Client) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Best effort: a network failure must not block the local logout.
	if refreshCookie, err := r.Cookie(c.refreshCookieName()); err == nil &&
		refreshCookie.Value != "" {
		c.revokeRefreshToken(r, refreshCookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     c.cfg.CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Expires:  time.Unix(0, 0),
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     c.refreshCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Expires:  time.Unix(0, 0),
		SameSite: http.SameSiteLaxMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

// SanitizeRedirect only allows same-site absolute paths.
func SanitizeRedirect(redirect string) string {
	if redirect == "" {
		return "/"
	}
	if !strings.HasPrefix(redirect, "/") || strings.HasPrefix(redirect, "//") {
		return "/"
	}
	return redirect
}

func randomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
