package handler

import (
	"log"
	"net/http"
	"strings"

	"fs290/internal/auth"
	"fs290/internal/database"
	"fs290/internal/model"
	"fs290/internal/service"
	"fs290/internal/util"
)

// BucketHandler lists S3 buckets.
type BucketHandler struct {
	s3    *service.S3Service
	db    *database.DB
	sm    *auth.SessionManager
	tmpls TemplateRenderer
}

// NewBucketHandler constructs a BucketHandler.
func NewBucketHandler(
	s3 *service.S3Service,
	db *database.DB,
	sm *auth.SessionManager,
	tmpls TemplateRenderer,
) *BucketHandler {
	return &BucketHandler{s3: s3, db: db, sm: sm, tmpls: tmpls}
}

// List fetches all accessible buckets and renders buckets.html.
// On error the page is still rendered with a user-friendly alert; the
// technical detail is written to the server log only.
func (h *BucketHandler) List(w http.ResponseWriter, r *http.Request) {
	buckets, err := h.s3.ListBuckets(r.Context())

	data := map[string]interface{}{
		"Buckets":     buckets,
		"CurrentUser": h.sm.CurrentUser(r),
		"CSRFToken":   h.sm.CSRFToken(r),
		"Role":        h.sm.CurrentUserRole(r),
	}

	if err != nil {
		log.Printf("ERROR list buckets (user=%s): %v", h.sm.CurrentUser(r), err)
		data["Error"] = friendlyS3Error(err)
	}

	if tmplErr := h.tmpls.ExecuteTemplate(w, "buckets.html", data); tmplErr != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// Refresh invalidates the bucket cache and redirects to the bucket list.
func (h *BucketHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	if err := h.s3.InvalidateBucketCache(r.Context()); err != nil {
		log.Printf("ERROR invalidate bucket cache (user=%s): %v", h.sm.CurrentUser(r), err)
		http.Error(w, "Failed to invalidate cache. Check server logs.", http.StatusInternalServerError)
		return
	}

	_ = h.db.LogAudit(model.AuditEntry{
		Username:  h.sm.CurrentUser(r),
		Action:    "refresh_cache",
		Detail:    "bucket cache invalidated",
		IPAddress: util.GetClientIP(r),
	})

	http.Redirect(w, r, "/buckets", http.StatusSeeOther)
}

// friendlyS3Error converts a raw AWS/S3 error into a short, readable message
// suitable for display in the UI. The full error is always available in logs.
func friendlyS3Error(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case containsAny(msg, "InvalidAccessKeyId", "InvalidClientTokenId"):
		return "AWS credentials are invalid. Please check your Access Key ID in the configuration."
	case containsAny(msg, "SignatureDoesNotMatch", "AuthFailure"):
		return "AWS signature mismatch. Please verify your Secret Access Key in the configuration."
	case containsAny(msg, "AccessDenied", "403"):
		return "Access denied. The AWS credentials do not have permission to list buckets."
	case containsAny(msg, "NoCredentialProviders"):
		return "No AWS credentials configured. Please set access_key_id and secret_access_key."
	case containsAny(msg, "RequestTimeout", "context deadline exceeded", "i/o timeout"):
		return "Connection to AWS timed out. Check your network and the configured region."
	case containsAny(msg, "NoSuchBucket"):
		return "One or more configured buckets do not exist."
	default:
		return "Could not connect to AWS S3. Check the server logs for details."
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
