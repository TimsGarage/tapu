package adminui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestShellCSPAllowsAppScripts(t *testing.T) {
	handler, err := NewHandler()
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

func TestShellCSPMatchesEmbeddedMetaCSP(t *testing.T) {
	handler, err := NewHandler()
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	tag := metaCSPTag.Find(handler.shell)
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
