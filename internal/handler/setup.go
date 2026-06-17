package handler

import (
	"net/http"

	"fs290/internal/auth"
	"fs290/internal/database"
)

// SetupHandler handles the first-run setup flow.
type SetupHandler struct {
	db      *database.DB
	sm      *auth.SessionManager
	tmpls   TemplateRenderer
}

// NewSetupHandler constructs a SetupHandler.
func NewSetupHandler(db *database.DB, sm *auth.SessionManager, tmpls TemplateRenderer) *SetupHandler {
	return &SetupHandler{db: db, sm: sm, tmpls: tmpls}
}

// SetupPage renders the admin account creation form.
func (h *SetupHandler) SetupPage(w http.ResponseWriter, r *http.Request) {
	if err := h.tmpls.ExecuteTemplate(w, "setup.html", nil); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// SetupSubmit handles the POST form submission for initial admin setup.
func (h *SetupHandler) SetupSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	confirm := r.FormValue("confirm_password")

	if username == "" || password == "" {
		renderSetupError(w, h.tmpls, "Username and password are required.")
		return
	}
	if password != confirm {
		renderSetupError(w, h.tmpls, "Passwords do not match.")
		return
	}
	if len(password) < 8 {
		renderSetupError(w, h.tmpls, "Password must be at least 8 characters.")
		return
	}

	if err := h.db.CreateUser(username, password, "admin"); err != nil {
		renderSetupError(w, h.tmpls, "Failed to create admin user: "+err.Error())
		return
	}

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// RequireSetupComplete returns a middleware that redirects to /setup when no
// users exist in the database.
func RequireSetupComplete(db *database.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow /setup itself and /static/ to pass through.
		if r.URL.Path == "/setup" || len(r.URL.Path) >= 8 && r.URL.Path[:8] == "/static/" {
			next.ServeHTTP(w, r)
			return
		}

		done, err := db.IsSetupComplete()
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		if !done {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func renderSetupError(w http.ResponseWriter, tmpls TemplateRenderer, msg string) {
	_ = tmpls.ExecuteTemplate(w, "setup.html", map[string]string{"Error": msg})
}
