package handler

import (
	"net/http"
	"strconv"

	"fs290/internal/auth"
	"fs290/internal/database"
	"fs290/internal/model"
	"fs290/internal/util"
)

// AdminHandler handles admin-only user management and audit log pages.
type AdminHandler struct {
	db    *database.DB
	sm    *auth.SessionManager
	tmpls TemplateRenderer
}

// NewAdminHandler constructs an AdminHandler.
func NewAdminHandler(db *database.DB, sm *auth.SessionManager, tmpls TemplateRenderer) *AdminHandler {
	return &AdminHandler{db: db, sm: sm, tmpls: tmpls}
}

// ListUsers renders the admin users management page.
func (h *AdminHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.db.ListUsers()
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	data := map[string]interface{}{
		"Users":       users,
		"CurrentUser": h.sm.CurrentUser(r),
		"CSRFToken":   h.sm.CSRFToken(r),
		"Role":        h.sm.CurrentUserRole(r),
	}
	if err := h.tmpls.ExecuteTemplate(w, "admin_users.html", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// CreateUser handles the POST form for creating a new user.
func (h *AdminHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	role := r.FormValue("role")

	if username == "" || password == "" {
		http.Error(w, "username and password are required", http.StatusBadRequest)
		return
	}
	if role != "admin" && role != "editor" {
		role = "editor"
	}

	if err := h.db.CreateUser(username, password, role); err != nil {
		http.Error(w, "failed to create user: "+err.Error(), http.StatusInternalServerError)
		return
	}

	_ = h.db.LogAudit(model.AuditEntry{
		Username:  h.sm.CurrentUser(r),
		Action:    "create_user",
		Detail:    "created user: " + username + " role: " + role,
		IPAddress: util.GetClientIP(r),
	})

	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// DeleteUser handles the POST form for deleting a user.
func (h *AdminHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	if username == "" {
		http.Error(w, "username required", http.StatusBadRequest)
		return
	}

	// Prevent self-deletion.
	if username == h.sm.CurrentUser(r) {
		http.Error(w, "cannot delete your own account", http.StatusBadRequest)
		return
	}

	if err := h.db.DeleteUser(username); err != nil {
		http.Error(w, "failed to delete user: "+err.Error(), http.StatusInternalServerError)
		return
	}

	_ = h.db.LogAudit(model.AuditEntry{
		Username:  h.sm.CurrentUser(r),
		Action:    "delete_user",
		Detail:    "deleted user: " + username,
		IPAddress: util.GetClientIP(r),
	})

	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// AuditLog renders the paginated audit log page.
func (h *AdminHandler) AuditLog(w http.ResponseWriter, r *http.Request) {
	const pageSize = 50

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	offset := (page - 1) * pageSize

	entries, total, err := h.db.ListAuditLog(pageSize, offset)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	totalPages := (total + pageSize - 1) / pageSize

	data := map[string]interface{}{
		"Entries":     entries,
		"Total":       total,
		"Page":        page,
		"TotalPages":  totalPages,
		"CurrentUser": h.sm.CurrentUser(r),
		"CSRFToken":   h.sm.CSRFToken(r),
		"Role":        h.sm.CurrentUserRole(r),
	}
	if err := h.tmpls.ExecuteTemplate(w, "admin_audit.html", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}
