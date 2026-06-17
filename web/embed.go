package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed templates/*
var TemplatesFS embed.FS

//go:embed static/*
var StaticFS embed.FS

//go:embed migrations/*
var MigrationsFS embed.FS

// StaticHandler returns an http.Handler that serves files from the embedded
// static directory under the /static/ URL prefix.
//
// fs.Sub is required because embed.FS preserves the "static/" prefix in all
// paths, but after http.StripPrefix strips "/static/" from the URL the file
// server would look for "css/app.css" at the FS root — not at "static/css/app.css".
func StaticHandler() http.Handler {
	sub, err := fs.Sub(StaticFS, "static")
	if err != nil {
		panic("web: failed to sub static FS: " + err.Error())
	}
	return http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
}
