package adminui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed dist/*
var distribution embed.FS

type Handler struct {
	shell  []byte
	assets http.Handler
}

func NewHandler() (*Handler, error) {
	shell, err := distribution.ReadFile(
		"dist/index.html",
	)
	if err != nil {
		return nil, err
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
	// Merge the server's security CSP (set by SecurityHeaders
	// middleware) with frame-ancestors. The SvelteKit static shell
	// also contains its own hash-based CSP in a meta element for
	// its inline bootstrap script, but the HTTP header is the
	// authoritative policy — do not strip it.
	existing := writer.Header().Get(
		"Content-Security-Policy",
	)

	if existing != "" &&
		!strings.Contains(
			existing,
			"frame-ancestors",
		) {
		existing += "; frame-ancestors 'none'"
	} else if existing == "" {
		existing = "frame-ancestors 'none'"
	}

	writer.Header().Set(
		"Content-Security-Policy",
		existing,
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
