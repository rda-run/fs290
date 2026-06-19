package handler

import (
	"fmt"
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
		"LDAPEnabled":   h.ldap != nil,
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
	var authMethod string

	// Try LDAP first (if enabled).
	if h.ldap != nil {
		result, err := h.ldap.Authenticate(username, password)
		if err == nil && result != nil {
			// LDAP auth succeeded — check group membership.
			role, allowed := h.ldap.ResolveRole(result.Groups)
			if !allowed {
				// User authenticated but is not in any mapped group.
				h.renderLoginError(w, "Access denied: you are not in an authorized group.")
				return
			}

			// Auto-provision or update user.
			_ = h.db.CreateLDAPUser(result.Username, role)
			user, _ = h.db.GetUser(result.Username)
			authMethod = "ldap"
		}
	}

	// Local fallback — only for admin when LDAP is enabled.
	if user == nil {
		u, err := h.db.AuthenticateUser(username, password)
		if err == nil && u != nil {
			if h.ldap != nil && u.Role != "admin" {
				// LDAP is enabled: block non-admin local users.
				h.renderLoginError(w, "Local login is disabled. Use LDAP credentials.")
				return
			}
			user = u
			authMethod = "local"
		}
	}

	// Both failed.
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
		Detail:    fmt.Sprintf("auth=%s", authMethod),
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
		"LDAPEnabled":   h.ldap != nil,
		"OIDCEnabled":   h.cfg.OIDC.Enabled,
		"OIDCProviders": h.cfg.OIDC.Providers,
	}
	_ = h.tmpls.ExecuteTemplate(w, "login.html", data)
}
