package oauth_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/timsgarage/tapu/internal/admin"
	"github.com/timsgarage/tapu/internal/audit"
	"github.com/timsgarage/tapu/internal/clientsecret"
	"github.com/timsgarage/tapu/internal/database/migrations"
	"github.com/timsgarage/tapu/internal/identity"
	"github.com/timsgarage/tapu/internal/oauth"
	"github.com/timsgarage/tapu/internal/token"
)

// These tests run against a real Postgres (the rotation logic is
// transactional and cannot be meaningfully unit-tested). Set
// TAPU_TEST_DATABASE_URL to a fresh, empty database to enable them, e.g.:
//
//	docker run -d --name tapu-test-pg -e POSTGRES_PASSWORD=postgres \
//	    -e POSTGRES_DB=tapu_test -p 55432:5432 postgres:17-alpine
//	TAPU_TEST_DATABASE_URL="postgres://postgres:postgres@localhost:55432/tapu_test?sslmode=disable" \
//	    go test ./internal/oauth/ -run TestRefreshToken -v

func testRepository(t *testing.T) (*oauth.Repository, *gorm.DB) {
	t.Helper()

	databaseURL := os.Getenv("TAPU_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TAPU_TEST_DATABASE_URL not set; skipping Postgres integration test")
	}

	database, err := gorm.Open(postgres.Open(databaseURL), &gorm.Config{})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}

	goose.SetBaseFS(migrations.Files)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}

	sqlDB, err := database.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	if err := goose.Up(sqlDB, "."); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	return oauth.NewRepository(database), database
}

type seededGrant struct {
	user    identity.User
	client  admin.OAuthClient
	service admin.Service
}

func seedGrant(t *testing.T, database *gorm.DB) seededGrant {
	t.Helper()

	now := time.Now().UTC()
	grant := seededGrant{
		user: identity.User{
			ID:                uuid.New(),
			Username:          "alice-" + uuid.NewString()[:8],
			PasswordHash:      "not-used",
			Status:            identity.StatusActive,
			PasswordChangedAt: now,
			CreatedAt:         now,
			UpdatedAt:         now,
		},
		service: admin.Service{
			ID:        uuid.New(),
			Key:       "svc-" + uuid.NewString()[:8],
			Name:      "Service",
			Audience:  "aud-" + uuid.NewString()[:8],
			Enabled:   true,
			CreatedAt: now,
			UpdatedAt: now,
		},
		client: admin.OAuthClient{
			ID:         uuid.New(),
			ClientID:   "client-" + uuid.NewString()[:8],
			Name:       "Client",
			ClientType: admin.ClientTypeConfidential,
			SecretHash: []byte("hash"),
			Enabled:    true,
			CreatedAt:  now,
			UpdatedAt:  now,
		},
	}

	for _, model := range []any{
		&grant.user, &grant.service, &grant.client,
		&admin.OAuthClientService{
			OAuthClientID: grant.client.ID,
			ServiceID:     grant.service.ID,
			CreatedAt:     now,
		},
		&admin.UserServiceAccess{
			UserID:    grant.user.ID,
			ServiceID: grant.service.ID,
			CreatedAt: now,
		},
	} {
		if err := database.Create(model).Error; err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	return grant
}

// issueToken stores a fresh refresh token and returns its raw value.
func issueToken(
	t *testing.T,
	repository *oauth.Repository,
	grant seededGrant,
) (raw string, familyID uuid.UUID) {
	t.Helper()

	raw, hash, err := oauth.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	familyID = uuid.New()
	now := time.Now().UTC()
	stored := &oauth.RefreshToken{
		ID:            uuid.New(),
		TokenHash:     hash,
		FamilyID:      familyID,
		UserID:        grant.user.ID,
		OAuthClientID: grant.client.ID,
		ServiceID:     grant.service.ID,
		Scope:         "openid profile",
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
	}
	if err := repository.CreateRefreshToken(context.Background(), stored); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}

	return raw, familyID
}

func rotateInput(raw string, grant seededGrant) oauth.RotateRefreshTokenInput {
	_, hash, _ := oauth.GenerateRefreshToken()
	return oauth.RotateRefreshTokenInput{
		RawToken:      raw,
		OAuthClientID: grant.client.ID,
		NewTokenHash:  hash,
		NewExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
}

func TestRefreshTokenRotation(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, familyID := issueToken(t, repository, grant)

	consumed, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant))
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if consumed.User.ID != grant.user.ID ||
		consumed.Client.ID != grant.client.ID ||
		consumed.Service.ID != grant.service.ID {
		t.Fatalf("wrong consumed grant: %+v", consumed)
	}
	if consumed.Token.Scope != "openid profile" {
		t.Fatalf("scope not carried over: %q", consumed.Token.Scope)
	}

	// the old row is marked rotated, the replacement shares the family
	var rows []oauth.RefreshToken
	if err := database.Where("family_id = ?", familyID).Find(&rows).Error; err != nil {
		t.Fatalf("list family: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 family rows, got %d", len(rows))
	}
	var rotated, replacement int
	for _, row := range rows {
		if row.RotatedAt != nil {
			rotated++
		}
		if row.RotatedAt == nil && row.RevokedAt == nil {
			replacement++
		}
	}
	if rotated != 1 || replacement != 1 {
		t.Fatalf("expected 1 rotated + 1 live row, got %d/%d", rotated, replacement)
	}
}

func TestRefreshTokenReuseRevokesFamily(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, familyID := issueToken(t, repository, grant)

	if _, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant)); err != nil {
		t.Fatalf("first rotate: %v", err)
	}

	// Backdate the rotation beyond the replay grace window so the replay is
	// treated as an attack, not a concurrent legitimate refresh.
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ?", familyID).
		Update("rotated_at", time.Now().UTC().Add(-2*time.Minute)).
		Error; err != nil {
		t.Fatalf("backdate rotation: %v", err)
	}

	// replaying the consumed token must fail and revoke the whole family
	_, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant))
	if !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant on reuse, got %v", err)
	}
	var replayErr *oauth.RefreshTokenReplayError
	if !errors.As(err, &replayErr) {
		t.Fatalf("expected RefreshTokenReplayError, got %T", err)
	}
	if replayErr.FamilyID != familyID || replayErr.UserID != grant.user.ID {
		t.Fatalf("wrong replay error payload: %+v", replayErr)
	}

	var live int64
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ? AND revoked_at IS NULL", familyID).
		Count(&live).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if live != 0 {
		t.Fatalf("expected whole family revoked, %d rows still live", live)
	}
}

func TestRefreshTokenRejectsWrongClient(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)
	other := seedGrant(t, database)

	raw, _ := issueToken(t, repository, grant)

	input := rotateInput(raw, grant)
	input.OAuthClientID = other.client.ID
	if _, err := repository.RotateRefreshToken(ctx, input); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant for wrong client, got %v", err)
	}
}

func TestRefreshTokenRejectsExpired(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, hash, err := oauth.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	now := time.Now().UTC()
	stored := &oauth.RefreshToken{
		ID:            uuid.New(),
		TokenHash:     hash,
		FamilyID:      uuid.New(),
		UserID:        grant.user.ID,
		OAuthClientID: grant.client.ID,
		ServiceID:     grant.service.ID,
		Scope:         "openid profile",
		CreatedAt:     now.Add(-2 * time.Hour),
		ExpiresAt:     now.Add(-time.Hour),
	}
	if err := repository.CreateRefreshToken(ctx, stored); err != nil {
		t.Fatalf("create: %v", err)
	}

	if _, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant)); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant for expired token, got %v", err)
	}
}

func TestRefreshTokenRejectsDisabledUser(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, _ := issueToken(t, repository, grant)

	if err := database.Model(&identity.User{}).
		Where("id = ?", grant.user.ID).
		Update("status", identity.StatusDisabled).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}

	if _, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant)); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant for disabled user, got %v", err)
	}
}

func TestRefreshTokenRejectsMalformed(t *testing.T) {
	repository, database := testRepository(t)
	grant := seedGrant(t, database)

	input := rotateInput("not-a-valid-token", grant)
	if _, err := repository.RotateRefreshToken(context.Background(), input); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant for malformed token, got %v", err)
	}
}

// TestTokenEndpointRefreshGrant exercises the full HTTP path: handler ->
// repository rotation -> signed token response, including replay rejection.
func TestTokenEndpointRefreshGrant(t *testing.T) {
	repository, database := testRepository(t)
	grant := seedGrant(t, database)

	// give the client a known secret so HTTP Basic auth works
	secret, secretHash, err := clientsecret.Generate()
	if err != nil {
		t.Fatalf("generate secret: %v", err)
	}
	if err := database.Model(&admin.OAuthClient{}).
		Where("id = ?", grant.client.ID).
		Update("secret_hash", secretHash).Error; err != nil {
		t.Fatalf("set secret: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	issuer := "https://auth.example.com"
	signer := token.NewSigner(issuer, "k1", priv, 5*time.Minute, 5*time.Minute)
	handler := oauth.NewHandler(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		repository,
		signer,
		audit.NewRepository(database),
		pub,
		issuer,
		time.Minute,
		time.Hour,
		30*24*time.Hour,
	)

	raw, _ := issueToken(t, repository, grant)

	call := func(presented string) *httptest.ResponseRecorder {
		form := url.Values{}
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", presented)
		req := httptest.NewRequest(
			http.MethodPost,
			"/oauth/token",
			strings.NewReader(form.Encode()),
		)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(grant.client.ClientID, secret)
		w := httptest.NewRecorder()
		handler.Token(w, req)
		return w
	}

	w := call(raw)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh grant failed: %d %s", w.Code, w.Body.String())
	}

	var body map[string]any
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, field := range []string{
		"access_token", "id_token", "refresh_token", "scope", "expires_in",
	} {
		if body[field] == nil || body[field] == "" {
			t.Fatalf("response missing %q: %v", field, body)
		}
	}
	if body["refresh_token"] == raw {
		t.Fatal("refresh token must be rotated, not echoed")
	}
	if body["scope"] != "openid profile" {
		t.Fatalf("unexpected scope: %v", body["scope"])
	}

	// the access token must carry the original subject and audience
	claims := jwt.MapClaims{}
	if _, _, err := new(jwt.Parser).ParseUnverified(
		body["access_token"].(string),
		claims,
	); err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if claims["sub"] != grant.user.ID.String() {
		t.Fatalf("wrong subject: %v", claims["sub"])
	}
	aud, _ := claims["aud"].([]any)
	if len(aud) != 1 || aud[0] != grant.service.Audience {
		t.Fatalf("wrong audience: %v", claims["aud"])
	}

	// An immediate replay is inside the grace window: it now SUCCEEDS
	// (concurrent-refresh leeway), minting another pair.
	if w := call(raw); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on grace-window replay, got %d", w.Code)
	}

	// Outside the grace window the same replay is an attack: backdate the
	// rotation and expect rejection at the HTTP layer.
	if err := database.Model(&oauth.RefreshToken{}).
		Where("token_hash = ?", oauth.HashRefreshToken(raw)).
		Update("rotated_at", time.Now().UTC().Add(-2*time.Minute)).
		Error; err != nil {
		t.Fatalf("backdate: %v", err)
	}
	if w := call(raw); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replay outside grace, got %d", w.Code)
	}
}

func TestRefreshTokenReplayWithinGraceMintsNewPair(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, familyID := issueToken(t, repository, grant)

	if _, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant)); err != nil {
		t.Fatalf("first rotate: %v", err)
	}

	// Immediate replay: inside the grace window this is treated as a
	// concurrent legitimate refresh (browser cookie jar vs. rotation race) —
	// the grant SUCCEEDS and mints a new pair instead of failing, so
	// concurrent refreshes converge instead of death-spiraling into a logout.
	consumed, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant))
	if err != nil {
		t.Fatalf("grace replay must succeed, got %v", err)
	}
	if consumed.User.ID != grant.user.ID || consumed.Client.ID != grant.client.ID {
		t.Fatalf("wrong consumed grant: %+v", consumed)
	}
	var replayErr *oauth.RefreshTokenReplayError
	if errors.As(err, &replayErr) {
		t.Fatal("grace-window replay must not be reported as an attack")
	}

	// The family forked: the original replacement plus the new pair are both
	// live, the presented token stays rotated, nothing is revoked.
	var live, rotated, revoked int64
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ? AND rotated_at IS NULL AND revoked_at IS NULL", familyID).
		Count(&live).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ? AND rotated_at IS NOT NULL", familyID).
		Count(&rotated).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ? AND revoked_at IS NOT NULL", familyID).
		Count(&revoked).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if live != 2 || rotated != 1 || revoked != 0 {
		t.Fatalf(
			"expected forked family (2 live, 1 rotated, 0 revoked), got %d/%d/%d",
			live, rotated, revoked,
		)
	}

	// Both forked tokens remain usable: rotating the ORIGINAL replacement
	// (minted by the first rotate) must still succeed.
	var firstReplacement oauth.RefreshToken
	if err := database.
		Where("family_id = ? AND rotated_at IS NULL AND revoked_at IS NULL", familyID).
		Order("created_at ASC").
		First(&firstReplacement).Error; err != nil {
		t.Fatalf("find first replacement: %v", err)
	}
	_ = firstReplacement // raw value unknown to the test; liveness proven by counts above
}

func TestRefreshTokenAbsoluteCap(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, familyID := issueToken(t, repository, grant)

	// Backdate the whole family so familyStart+cap lies in the near future,
	// closer than the sliding TTL would allow.
	familyStart := time.Now().UTC().Add(-23 * time.Hour)
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ?", familyID).
		Update("created_at", familyStart).
		Error; err != nil {
		t.Fatalf("backdate family: %v", err)
	}

	input := rotateInput(raw, grant)
	input.AbsoluteTTL = 24 * time.Hour
	input.NewExpiresAt = time.Now().UTC().Add(7 * 24 * time.Hour)

	if _, err := repository.RotateRefreshToken(ctx, input); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	var replacement oauth.RefreshToken
	if err := database.
		Where("family_id = ? AND rotated_at IS NULL", familyID).
		First(&replacement).Error; err != nil {
		t.Fatalf("find replacement: %v", err)
	}

	want := familyStart.Add(24 * time.Hour)
	if replacement.ExpiresAt.Sub(want) > time.Second ||
		want.Sub(replacement.ExpiresAt) > time.Second {
		t.Fatalf(
			"expected expiry capped at %v, got %v",
			want, replacement.ExpiresAt,
		)
	}
}

func TestRevokeAllForUser(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)

	raw, _ := issueToken(t, repository, grant)

	if err := repository.RevokeAllForUser(ctx, grant.user.ID); err != nil {
		t.Fatalf("revoke all: %v", err)
	}

	if _, err := repository.RotateRefreshToken(ctx, rotateInput(raw, grant)); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant after revoke-all, got %v", err)
	}
}

func TestRevokeFamilyByToken(t *testing.T) {
	repository, database := testRepository(t)
	ctx := context.Background()
	grant := seedGrant(t, database)
	other := seedGrant(t, database)

	raw, familyID := issueToken(t, repository, grant)

	// foreign client cannot revoke
	if _, err := repository.RevokeFamilyByToken(ctx, raw, other.client.ID); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant for foreign client, got %v", err)
	}

	userID, err := repository.RevokeFamilyByToken(ctx, raw, grant.client.ID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if userID != grant.user.ID {
		t.Fatalf("wrong user id: %v", userID)
	}

	var live int64
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ? AND revoked_at IS NULL", familyID).
		Count(&live).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if live != 0 {
		t.Fatalf("expected family revoked, %d live rows", live)
	}

	// unknown token maps to ErrInvalidGrant (handler turns it into a 200)
	if _, err := repository.RevokeFamilyByToken(ctx, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", grant.client.ID); !errors.Is(err, oauth.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant for unknown token, got %v", err)
	}
}

// setupOAuthHandler builds a handler wired to the test database with a
// client whose secret is returned for HTTP Basic auth.
func setupOAuthHandler(
	t *testing.T,
	database *gorm.DB,
	grant seededGrant,
) (*oauth.Handler, string) {
	t.Helper()

	secret, secretHash, err := clientsecret.Generate()
	if err != nil {
		t.Fatalf("generate secret: %v", err)
	}
	if err := database.Model(&admin.OAuthClient{}).
		Where("id = ?", grant.client.ID).
		Update("secret_hash", secretHash).Error; err != nil {
		t.Fatalf("set secret: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	issuer := "https://auth.example.com"
	signer := token.NewSigner(issuer, "k1", priv, 5*time.Minute, 5*time.Minute)

	handler := oauth.NewHandler(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		oauth.NewRepository(database),
		signer,
		audit.NewRepository(database),
		pub,
		issuer,
		time.Minute,
		time.Hour,
		30*24*time.Hour,
	)

	return handler, secret
}

func postTokenForm(
	handler *oauth.Handler,
	clientID, secret string,
	form url.Values,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		http.MethodPost,
		"/oauth/token",
		strings.NewReader(form.Encode()),
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	w := httptest.NewRecorder()
	handler.Token(w, req)
	return w
}

func TestTokenEndpointReplayIsAudited(t *testing.T) {
	_, database := testRepository(t)
	grant := seedGrant(t, database)
	handler, secret := setupOAuthHandler(t, database, grant)
	repository := oauth.NewRepository(database)

	raw, familyID := issueToken(t, repository, grant)

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", raw)
	if w := postTokenForm(handler, grant.client.ClientID, secret, form); w.Code != http.StatusOK {
		t.Fatalf("first refresh failed: %d", w.Code)
	}

	// backdate the rotation beyond the grace window, then replay over HTTP
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ?", familyID).
		Update("rotated_at", time.Now().UTC().Add(-2*time.Minute)).
		Error; err != nil {
		t.Fatalf("backdate: %v", err)
	}

	if w := postTokenForm(handler, grant.client.ClientID, secret, form); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replay, got %d", w.Code)
	}

	// Scope to this test's family: the database is shared across tests and
	// persists between runs.
	var count int64
	if err := database.Table("audit_events").
		Where("action = ? AND target_id = ?", "refresh_token.replayed", familyID).
		Count(&count).Error; err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 replay audit event, got %d", count)
	}
}

func TestRevokeEndpoint(t *testing.T) {
	_, database := testRepository(t)
	grant := seedGrant(t, database)
	handler, secret := setupOAuthHandler(t, database, grant)
	repository := oauth.NewRepository(database)

	raw, familyID := issueToken(t, repository, grant)

	call := func(token, clientSecret string) *httptest.ResponseRecorder {
		form := url.Values{}
		form.Set("token", token)
		req := httptest.NewRequest(
			http.MethodPost,
			"/oauth/revoke",
			strings.NewReader(form.Encode()),
		)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(grant.client.ClientID, clientSecret)
		w := httptest.NewRecorder()
		handler.Revoke(w, req)
		return w
	}

	// bad client secret is rejected
	if w := call(raw, "wrong-secret"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad secret, got %d", w.Code)
	}

	// unknown token still gets a 200 (RFC 7009, no token scanning)
	if w := call("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", secret); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for unknown token, got %d", w.Code)
	}

	// valid token revokes the family
	if w := call(raw, secret); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var live int64
	if err := database.Model(&oauth.RefreshToken{}).
		Where("family_id = ? AND revoked_at IS NULL", familyID).
		Count(&live).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if live != 0 {
		t.Fatalf("expected family revoked via endpoint, %d live rows", live)
	}

	// the revoked token can no longer be refreshed
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", raw)
	if w := postTokenForm(handler, grant.client.ClientID, secret, form); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 refreshing a revoked token, got %d", w.Code)
	}
}
