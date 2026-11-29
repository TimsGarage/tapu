package adminui

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var inlineScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

func TestShellCSPAllowsAppScripts(t *testing.T) {
	handler, err := NewHandler("https://auth.example.com")
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	recorder := httptest.NewRecorder()
	// Simulate the SecurityHeaders middleware having set the strict
	// server-wide CSP before the shell handler runs.
	recorder.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'; style-src 'self' 'unsafe-inline'",
	)

	handler.Shell(recorder, httptest.NewRequest(http.MethodGet, "/admin", nil))

	csp := recorder.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("expected Content-Security-Policy header on shell")
	}
	if strings.Contains(csp, "default-src 'none'") {
		t.Errorf("shell CSP must not inherit default-src 'none', blocks app scripts: %q", csp)
	}
	if !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("shell CSP must allow same-origin scripts: %q", csp)
	}
	if !strings.Contains(csp, "sha256-") {
		t.Errorf("shell CSP must include the inline bootstrap script hash: %q", csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("shell CSP must include frame-ancestors 'none': %q", csp)
	}
}

// TestShellCSPHashCoversInlineScript pins the reported bug: the CSP
// header must allow the exact inline bootstrap script in the served
// shell, otherwise the browser blocks it and /admin renders blank.
func TestShellCSPHashCoversInlineScript(t *testing.T) {
	handler, err := NewHandler("https://auth.example.com")
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	recorder := httptest.NewRecorder()
	recorder.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'",
	)
	handler.Shell(recorder, httptest.NewRequest(http.MethodGet, "/admin", nil))

	m := inlineScript.FindSubmatch(recorder.Body.Bytes())
	if m == nil {
		t.Fatal("served shell has no inline script")
	}
	sum := sha256.Sum256(m[1])
	hash := "sha256-" + base64.RawStdEncoding.EncodeToString(sum[:])

	csp := recorder.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, hash) {
		t.Errorf("CSP header %q does not allow inline script hash %q", csp, hash)
	}
}

func TestShellCSPMatchesEmbeddedMetaCSP(t *testing.T) {
	// Empty issuer: no form-action addition, csp must equal the meta CSP.
	handler, err := NewHandler("")
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	tag := metaCSPTag.Find(distributionReadFile(t, "dist/index.html"))
	if tag == nil {
		t.Fatal("embedded shell has no meta CSP tag")
	}
	m := metaCSPContent.FindSubmatch(tag)
	if m == nil {
		t.Fatal("could not extract meta CSP content")
	}
	if handler.csp != string(m[1]) {
		t.Errorf("handler csp %q does not match embedded meta csp %q", handler.csp, m[1])
	}
}

func TestShellCSPFormActionAllowsIssuerOrigin(t *testing.T) {
	handler, err := NewHandler("https://auth.timsalokat.dev")
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Security-Policy", "default-src 'none'")
	handler.Shell(recorder, httptest.NewRequest(http.MethodGet, "/login", nil))

	csp := recorder.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://auth.timsalokat.dev") {
		t.Errorf("shell CSP must allow posting the login form to the issuer origin: %q", csp)
	}
}

func distributionReadFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := distribution.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestShellStripsMetaCSP(t *testing.T) {
	handler, err := NewHandler("https://auth.example.com")
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	recorder := httptest.NewRecorder()
	handler.Shell(recorder, httptest.NewRequest(http.MethodGet, "/login", nil))
	if metaCSPTag.Find(recorder.Body.Bytes()) != nil {
		t.Error("served shell must not contain a meta CSP tag (HTTP header is authoritative)")
	}
}
