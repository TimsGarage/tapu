package tapugin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// jwksDocument mirrors the JSON structure served by Tapu's
// /.well-known/jwks.json endpoint.
type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	X         string `json:"x"`
}

// keySet manages a cached set of Ed25519 public keys fetched from
// the Tapu JWKS endpoint. It refreshes keys periodically and on-demand
// when an unknown kid is encountered.
type keySet struct {
	jwksURL    string
	httpClient *http.Client

	mu         sync.RWMutex
	keys       map[string]ed25519.PublicKey // kid -> public key
	fetchedAt  time.Time
	refreshTTL time.Duration
}

func newKeySet(
	jwksURL string,
	httpClient *http.Client,
	refreshTTL time.Duration,
) *keySet {
	return &keySet{
		jwksURL:    jwksURL,
		httpClient: httpClient,
		keys:       make(map[string]ed25519.PublicKey),
		refreshTTL: refreshTTL,
	}
}

// get returns the public key for the given key ID. If the key is
// unknown or the cache is stale, it refreshes from the JWKS endpoint.
func (ks *keySet) get(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	ks.mu.RLock()
	key, ok := ks.keys[kid]
	stale := time.Since(ks.fetchedAt) > ks.refreshTTL
	ks.mu.RUnlock()

	if ok && !stale {
		return key, nil
	}

	if err := ks.refresh(ctx); err != nil {
		// If we have a cached key, return it even if refresh failed.
		ks.mu.RLock()
		key, ok = ks.keys[kid]
		ks.mu.RUnlock()
		if ok {
			return key, nil
		}
		return nil, fmt.Errorf("refresh JWKS: %w", err)
	}

	ks.mu.RLock()
	key, ok = ks.keys[kid]
	ks.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("unknown key ID %q", kid)
	}

	return key, nil
}

func (ks *keySet) refresh(ctx context.Context) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	// Double-check after acquiring write lock — another goroutine
	// may have refreshed while we waited.
	if time.Since(ks.fetchedAt) <= ks.refreshTTL && len(ks.keys) > 0 {
		return nil
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		ks.jwksURL,
		nil,
	)
	if err != nil {
		return fmt.Errorf("create JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := ks.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"JWKS endpoint returned status %d",
			resp.StatusCode,
		)
	}

	var doc jwksDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return fmt.Errorf("decode JWKS: %w", err)
	}

	keys := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.KeyType != "OKP" || k.Curve != "Ed25519" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys[k.KeyID] = ed25519.PublicKey(raw)
	}

	if len(keys) == 0 {
		return fmt.Errorf("JWKS contained no usable Ed25519 keys")
	}

	ks.keys = keys
	ks.fetchedAt = time.Now()
	return nil
}
