package handler

import (
	"net/http"

	"fs290/internal/auth"
	"fs290/internal/config"
	"fs290/internal/database"
	"fs290/internal/model"
	"fs290/internal/util"
)

// AuthHandler handles login and logout.
type AuthHandler struct {
	db    *database.DB
	sm    *auth.SessionManager
	ldap  *auth.LDAPClient
	cfg   *config.Config
	tmpls TemplateRenderer
}

// NewAuthHandler constructs an AuthHandler.
func NewAuthHandler(
	db *database.DB,
	sm *auth.SessionManager,
	ldap *auth.LDAPClient,
	cfg *config.Config,
	tmpls TemplateRenderer,
) *AuthHandler {
	return &AuthHandler{db: db, sm: sm, ldap: ldap, cfg: cfg, tmpls: tmpls}
}

// LoginPage renders the login form.
func (h *AuthHandler) LoginPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"OIDCEnabled":   h.cfg.OIDC.Enabled,
		"OIDCProviders": h.cfg.OIDC.Providers,
	}
	if err := h.tmpls.ExecuteTemplate(w, "login.html", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// LoginSubmit handles the POST login form.
func (h *AuthHandler) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	if username == "" || password == "" {
		h.renderLoginError(w, "Username and password are required.")
		return
	}

	var user *model.User

	// Try local authentication first.
	u, err := h.db.AuthenticateUser(username, password)
	if err != nil {
		h.renderLoginError(w, "Authentication error. Please try again.")
		return
	}
	user = u

	// Try LDAP if local auth failed and LDAP is enabled.
	if user == nil && h.cfg.LDAP.Enabled && h.ldap != nil {
		role, err := h.ldap.Authenticate(username, password)
		if err != nil {
			h.renderLoginError(w, "Authentication error. Please try again.")
			return
		}
		if role != "" {
			// Upsert the LDAP user in the database.
			if err := h.db.CreateLDAPUser(username, role); err != nil {
				h.renderLoginError(w, "Failed to create LDAP user.")
				return
			}
			user, _ = h.db.GetUser(username)
		}
	}

	if user == nil || !user.Active {
		h.renderLoginError(w, "Invalid username or password.")
		return
	}

	// Create session.
	if _, err := h.sm.CreateSession(w, r, user.Username); err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}

	// Log audit entry.
	_ = h.db.LogAudit(model.AuditEntry{
		Username:  user.Username,
		Action:    "login",
		IPAddress: util.GetClientIP(r),
	})

	http.Redirect(w, r, "/buckets", http.StatusSeeOther)
}

// Logout destroys the current session and redirects to /login.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	username := h.sm.CurrentUser(r)

	if err := h.sm.DeleteSession(w, r); err != nil {
		http.Error(w, "logout error", http.StatusInternalServerError)
		return
	}

	if username != "" {
		_ = h.db.LogAudit(model.AuditEntry{
			Username:  username,
			Action:    "logout",
			IPAddress: util.GetClientIP(r),
		})
	}

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *AuthHandler) renderLoginError(w http.ResponseWriter, msg string) {
	data := map[string]interface{}{
		"Error":         msg,
		"OIDCEnabled":   h.cfg.OIDC.Enabled,
		"OIDCProviders": h.cfg.OIDC.Providers,
	}
	_ = h.tmpls.ExecuteTemplate(w, "login.html", data)
}
