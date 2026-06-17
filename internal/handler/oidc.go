package handler

import (
	"net/http"

	"fs290/internal/auth"
	"fs290/internal/auth/oidc"
	"fs290/internal/database"
	"fs290/internal/model"
	"fs290/internal/util"
)

// OIDCHandler handles OIDC authentication start and callback.
type OIDCHandler struct {
	svc *oidc.Service
	db  *database.DB
	sm  *auth.SessionManager
}

// NewOIDCHandler constructs an OIDCHandler.
func NewOIDCHandler(svc *oidc.Service, db *database.DB, sm *auth.SessionManager) *OIDCHandler {
	return &OIDCHandler{svc: svc, db: db, sm: sm}
}

// Start initiates the OIDC authorization code flow for the named provider.
// The provider name is extracted from the URL path parameter {provider}.
func (h *OIDCHandler) Start(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if provider == "" {
		http.Error(w, "missing provider", http.StatusBadRequest)
		return
	}

	if err := h.svc.StartAuth(w, r, provider); err != nil {
		http.Error(w, "OIDC error: "+err.Error(), http.StatusInternalServerError)
	}
}

// Callback processes the OIDC authorization server response.
func (h *OIDCHandler) Callback(w http.ResponseWriter, r *http.Request) {
	result, err := h.svc.HandleCallback(w, r)
	if err != nil {
		http.Error(w, "OIDC callback error: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Upsert user in the database.
	if err := h.db.CreateOIDCUser(result.Username, result.Role); err != nil {
		http.Error(w, "Failed to create OIDC user", http.StatusInternalServerError)
		return
	}

	// Create session.
	if _, err := h.sm.CreateSession(w, r, result.Username); err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}

	// Log audit.
	_ = h.db.LogAudit(model.AuditEntry{
		Username:  result.Username,
		Action:    "login",
		Detail:    "oidc",
		IPAddress: util.GetClientIP(r),
	})

	http.Redirect(w, r, "/buckets", http.StatusSeeOther)
}
