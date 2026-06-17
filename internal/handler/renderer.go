package handler

import "io"

// TemplateRenderer defines the interface for executing HTML templates.
type TemplateRenderer interface {
	ExecuteTemplate(w io.Writer, name string, data interface{}) error
}
