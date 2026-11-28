// Example Gin backend that authenticates against Tapu using
// tapu-gin-auth and exposes a protected /api/todos endpoint.
//
// Two auth paths:
//  1. Bearer token — the SPA sends the Tapu access token in the
//     Authorization header; verified by tapu-gin-auth middleware.
//  2. Session cookie — the SPA POSTs its Tapu token to /auth/login;
//     the backend verifies it via VerifyToken and issues an opaque
//     HttpOnly cookie for subsequent browser requests.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tapugin "github.com/timsgarage/tapu/sdk/go/gin"
)

type session struct {
	ID        string
	Subject   string
	Username  string
	Scope     string
	CSRFToken string
	ExpiresAt time.Time
}

var (
	sessions   = make(map[string]*session)
	sessionsMu sync.RWMutex
)

type todo struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Completed bool   `json:"completed"`
}

var (
	todos   = make(map[string][]todo)
	todosMu sync.RWMutex
)

func main() {
	tapuIssuer := getEnv("TAPU_ISSUER_URL", "http://127.0.0.1:8080")
	tapuAudience := getEnv("TAPU_AUDIENCE", "gin-example-api")
	frontendURL := getEnv("FRONTEND_URL", "http://127.0.0.1:5173")

	// DEV_MODE=true skips real Tapu verification (local dev only).
	// Refuses to start if APP_ENV=production.
	devMode := strings.EqualFold(getEnv("DEV_MODE", "false"), "true")

	mw, err := tapugin.NewMiddleware(tapugin.Config{
		IssuerURL: tapuIssuer,
		Audience:  tapuAudience,
		DevMode:   devMode,
	})
	if err != nil {
		log.Fatalf("init tapu middleware: %v", err)
	}

	if devMode {
		log.Println("WARNING: running in DEV MODE — Tapu token verification is disabled!")
	}

	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{frontendURL},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Content-Type", "X-CSRF-Token", "Authorization"},
		AllowCredentials: true,
	}))

	// --- Browser-facing auth endpoints (cookie session) ---

	r.GET("/auth/me", func(c *gin.Context) {
		s := getSessionFromCookie(c)
		if s == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
			return
		}
		writeSessionJSON(c, s)
	})

	// POST /auth/login — SPA sends Tapu access token; we verify and
	// create an opaque session cookie.
	r.POST("/auth/login", func(c *gin.Context) {
		token := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
		if token == "" || token == c.GetHeader("Authorization") {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing bearer token"})
			return
		}

		claims, err := mw.VerifyToken(context.Background(), token)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}

		sess := createSession(claims.Subject, claims.Username, claims.Scope)
		setSessionCookie(c, sess.ID, sess.ExpiresAt)
		writeSessionJSON(c, sess)
	})

	r.POST("/auth/logout", requireSession, requireCSRF, func(c *gin.Context) {
		s := getSessionFromCookie(c)
		if s != nil {
			sessionsMu.Lock()
			delete(sessions, s.ID)
			sessionsMu.Unlock()
		}
		clearSessionCookie(c)
		c.Status(http.StatusNoContent)
	})

	// --- Protected API: session cookie OR Tapu bearer token ---

	api := r.Group("/api")
	api.Use(hybridAuth(mw))
	api.Use(requireCSRF)
	{
		api.GET("/todos", listTodos)
		api.POST("/todos", createTodo)
		api.PUT("/todos/:id", updateTodo)
		api.DELETE("/todos/:id", deleteTodo)
	}

	log.Printf("Gin backend on :3000 (Tapu: %s, audience: %s, frontend: %s)",
		tapuIssuer, tapuAudience, frontendURL)
	_ = r.Run(":3000")
}

// --- Auth helpers ---

func writeSessionJSON(c *gin.Context, s *session) {
	c.JSON(http.StatusOK, gin.H{
		"authenticated": true,
		"user": gin.H{
			"sub":                s.Subject,
			"preferred_username": s.Username,
			"scope":              s.Scope,
			"sessionExpiresAt":   s.ExpiresAt.Format(time.RFC3339),
		},
		"csrfToken": s.CSRFToken,
	})
}

func hybridAuth(mw *tapugin.Middleware) gin.HandlerFunc {
	return func(c *gin.Context) {
		if s := getSessionFromCookie(c); s != nil {
			c.Set("subject", s.Subject)
			c.Next()
			return
		}
		// Fall back to bearer token
		bearer := mw.AuthRequired()
		bearer(c)
		if claims, ok := tapugin.ClaimsFromContext(c); ok && claims != nil {
			c.Set("subject", claims.Subject)
		}
	}
}

func createSession(subject, username, scope string) *session {
	csrf := make([]byte, 32)
	rand.Read(csrf)
	s := &session{
		ID:        uuid.NewString(),
		Subject:   subject,
		Username:  username,
		Scope:     scope,
		CSRFToken: base64.RawURLEncoding.EncodeToString(csrf),
		ExpiresAt: time.Now().Add(8 * time.Hour),
	}
	sessionsMu.Lock()
	sessions[s.ID] = s
	sessionsMu.Unlock()
	return s
}

func getSessionFromCookie(c *gin.Context) *session {
	cookie, err := c.Cookie("gin_session")
	if err != nil || cookie == "" {
		return nil
	}
	sessionsMu.RLock()
	s, ok := sessions[cookie]
	sessionsMu.RUnlock()
	if !ok || time.Now().After(s.ExpiresAt) {
		return nil
	}
	return s
}

func setSessionCookie(c *gin.Context, id string, expires time.Time) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("gin_session", id, int(time.Until(expires).Seconds()), "/", "", false, true)
}

func clearSessionCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("gin_session", "", -1, "/", "", false, true)
}

// --- Middleware ---

func requireSession(c *gin.Context) {
	if getSessionFromCookie(c) == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
		return
	}
	c.Next()
}

func requireCSRF(c *gin.Context) {
	switch c.Request.Method {
	case "GET", "HEAD", "OPTIONS":
		c.Next()
		return
	}
	s := getSessionFromCookie(c)
	if s == nil {
		c.Next() // bearer-only request, no CSRF needed
		return
	}
	if c.GetHeader("X-CSRF-Token") != s.CSRFToken {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "invalid_csrf_token"})
		return
	}
	c.Next()
}

// --- Todo handlers ---

func currentSubject(c *gin.Context) string {
	if v, ok := c.Get("subject"); ok {
		return v.(string)
	}
	return "anonymous"
}

func listTodos(c *gin.Context) {
	todosMu.RLock()
	items := todos[currentSubject(c)]
	todosMu.RUnlock()
	if items == nil {
		items = []todo{}
	}
	c.JSON(http.StatusOK, items)
}

func createTodo(c *gin.Context) {
	var input struct {
		Title string `json:"title" binding:"required"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title is required"})
		return
	}
	t := todo{ID: uuid.NewString(), Title: input.Title}
	sub := currentSubject(c)
	todosMu.Lock()
	todos[sub] = append(todos[sub], t)
	todosMu.Unlock()
	c.JSON(http.StatusCreated, t)
}

func updateTodo(c *gin.Context) {
	var input struct {
		Title     string `json:"title" binding:"required"`
		Completed bool   `json:"completed"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	sub := currentSubject(c)
	todosMu.Lock()
	defer todosMu.Unlock()
	for i, t := range todos[sub] {
		if t.ID == c.Param("id") {
			todos[sub][i] = todo{ID: t.ID, Title: input.Title, Completed: input.Completed}
			c.JSON(http.StatusOK, todos[sub][i])
			return
		}
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "todo not found"})
}

func deleteTodo(c *gin.Context) {
	sub := currentSubject(c)
	todosMu.Lock()
	defer todosMu.Unlock()
	items := todos[sub]
	for i, t := range items {
		if t.ID == c.Param("id") {
			todos[sub] = append(items[:i], items[i+1:]...)
			c.Status(http.StatusNoContent)
			return
		}
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "todo not found"})
}

func getEnv(name, fallback string) string {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return fallback
	}
	return v
}
