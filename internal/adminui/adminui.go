package adminui

import (
	"embed"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

//go:embed dist/*
var distribution embed.FS

var metaCSPTag = regexp.MustCompile(
	`<meta[^>]*http-equiv="content-security-policy"[^>]*>`,
)
var metaCSPContent = regexp.MustCompile(
	`content="([^"]*)"`,
)

type Handler struct {
	shell  []byte
	csp    string
	assets http.Handler
}

// NewHandler takes the public issuer URL. When the UI is reached through a
// reverse proxy under a different origin, the login form's CSP must still
// allow posting to the issuer origin, so it is added to form-action.
func NewHandler(issuerURL string) (*Handler, error) {
	shell, err := distribution.ReadFile(
		"dist/index.html",
	)
	if err != nil {
		return nil, err
	}

	// The SvelteKit static shell carries a build-specific CSP in a
	// meta tag (script-src includes the hash of its inline bootstrap
	// script). HTTP-header and meta CSPs intersect, so the header
	// must mirror the meta policy — otherwise the server's strict
	// default-src 'none' blocks the app's scripts. Reading it from
	// the embedded shell keeps the hash correct across rebuilds.
	csp := ""
	if tag := metaCSPTag.Find(shell); tag != nil {
		if m := metaCSPContent.FindSubmatch(tag); m != nil {
			csp = string(m[1])
		}
	}

	// The header below is authoritative (it mirrors this meta policy and
	// adds the issuer origin to form-action). Strip the meta tag from the
	// served HTML so the two policies cannot intersect and the stale
	// build-time form-action 'self' cannot block proxied logins.
	shell = metaCSPTag.ReplaceAll(shell, nil)

	// Allow the login form to post to the issuer origin as well, so the
	// UI works when fronted by a reverse proxy on a different host.
	if origin := originOf(issuerURL); origin != "" {
		csp = strings.ReplaceAll(
			csp,
			"form-action 'self'",
			"form-action 'self' "+origin,
		)
	}

	distFS, err := fs.Sub(
		distribution,
		"dist",
	)
	if err != nil {
		return nil, err
	}

	return &Handler{
		shell: shell,
		csp:   csp,
		assets: http.StripPrefix(
			"/_app/",
			http.FileServer(
				http.FS(
					mustSubFS(distFS, "_app"),
				),
			),
		),
	}, nil
}

func originOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func mustSubFS(
	root fs.FS,
	directory string,
) fs.FS {
	subdirectory, err := fs.Sub(
		root,
		directory,
	)
	if err != nil {
		panic(err)
	}

	return subdirectory
}

func (h *Handler) Shell(
	writer http.ResponseWriter,
	_ *http.Request,
) {
	// Replace the strict server-wide CSP (default-src 'none', set by
	// SecurityHeaders middleware) with the SvelteKit shell's own
	// build-specific policy, which allows the app's scripts
	// ('self' + the inline bootstrap hash). Multiple CSPs intersect,
	// so keeping the strict header would block every script. Fall
	// back to frame-ancestors only if the shell has no meta CSP.
	csp := h.csp
	if csp == "" {
		csp = "frame-ancestors 'none'"
	} else if !strings.Contains(csp, "frame-ancestors") {
		csp += "; frame-ancestors 'none'"
	}

	writer.Header().Set(
		"Content-Security-Policy",
		csp,
	)
	writer.Header().Set(
		"X-Frame-Options",
		"DENY",
	)
	writer.Header().Set(
		"Content-Type",
		"text/html; charset=utf-8",
	)
	writer.Header().Set(
		"Cache-Control",
		"no-store",
	)
	writer.Header().Set(
		"X-Content-Type-Options",
		"nosniff",
	)

	_, _ = writer.Write(h.shell)
}

func (h *Handler) Asset(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if !strings.HasPrefix(
		request.URL.Path,
		"/_app/",
	) {
		http.NotFound(writer, request)
		return
	}

	h.assets.ServeHTTP(writer, request)
}
