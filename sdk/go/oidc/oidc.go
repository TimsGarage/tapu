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
}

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

	return &Client{cfg: cfg, verifier: verifier, httpClient: httpClient}, nil
}

// CookieName returns the session cookie name.
func (c *Client) CookieName() string { return c.cfg.CookieName }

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
		Secure:   r.TLS != nil,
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
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	IDToken     string `json:"id_token"`
	Scope       string `json:"scope"`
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

	expires := time.Now().Add(24 * time.Hour)
	if tokens.ExpiresIn > 0 {
		expires = time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     c.cfg.CookieName,
		Value:    tokens.AccessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		Expires:  expires,
		SameSite: http.SameSiteLaxMode,
	})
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

// LogoutHandler clears the session cookie. Mount as POST.
func (c *Client) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     c.cfg.CookieName,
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
