package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"

	"fs290/internal/auth"
	"fs290/internal/database"
	"fs290/internal/model"
	"fs290/internal/service"
	"fs290/internal/util"
)

// ObjectHandler manages S3 object operations for a specific bucket.
type ObjectHandler struct {
	s3    *service.S3Service
	db    *database.DB
	sm    *auth.SessionManager
	tmpls TemplateRenderer
}

// NewObjectHandler constructs an ObjectHandler.
func NewObjectHandler(
	s3 *service.S3Service,
	db *database.DB,
	sm *auth.SessionManager,
	tmpls TemplateRenderer,
) *ObjectHandler {
	return &ObjectHandler{s3: s3, db: db, sm: sm, tmpls: tmpls}
}

// List renders the objects page for a given bucket and prefix.
func (h *ObjectHandler) List(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")
	prefix := r.URL.Query().Get("prefix")

	breadcrumb := buildBreadcrumb(bucket, prefix)

	data := map[string]interface{}{
		"Bucket":      bucket,
		"Prefix":      prefix,
		"Breadcrumb":  breadcrumb,
		"CurrentUser": h.sm.CurrentUser(r),
		"CSRFToken":   h.sm.CSRFToken(r),
		"Role":        h.sm.CurrentUserRole(r),
	}
	if err := h.tmpls.ExecuteTemplate(w, "objects.html", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// Data returns a paginated JSON response of objects in a bucket under the
// given prefix. Accepts optional query parameters:
//   - page_size: number of items per page (default 100, max 1000)
//   - continuation_token: token from a previous response for the next page
func (h *ObjectHandler) Data(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")
	prefix := r.URL.Query().Get("prefix")
	continuationToken := r.URL.Query().Get("continuation_token")

	var maxKeys int32 = 100
	if ps := r.URL.Query().Get("page_size"); ps != "" {
		if v, err := strconv.ParseInt(ps, 10, 32); err == nil && v > 0 {
			maxKeys = int32(v)
		}
	}

	page, err := h.s3.ListObjects(r.Context(), bucket, prefix, continuationToken, maxKeys)
	if err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

// Upload handles multipart file upload to S3.
func (h *ObjectHandler) Upload(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")
	prefix := r.URL.Query().Get("prefix")

	// Limit request body size.
	r.Body = http.MaxBytesReader(w, r.Body, h.s3.MaxUploadSize())

	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "request too large or malformed: "+err.Error(), http.StatusBadRequest)
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing file field: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer file.Close()

	// Build the S3 key.
	filename := path.Base(header.Filename)
	key := prefix + filename

	ct := header.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}

	if err := h.s3.UploadObject(r.Context(), bucket, key, file, header.Size, ct); err != nil {
		http.Error(w, "upload failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	_ = h.db.LogAudit(model.AuditEntry{
		Username:   h.sm.CurrentUser(r),
		Action:     "upload",
		BucketName: bucket,
		ObjectKey:  key,
		Detail:     fmt.Sprintf("size=%d content-type=%s", header.Size, ct),
		IPAddress:  util.GetClientIP(r),
	})

	http.Redirect(w, r, "/buckets/"+bucket+"/objects?prefix="+prefix, http.StatusSeeOther)
}

// Download streams an S3 object to the client with Content-Disposition:attachment.
func (h *ObjectHandler) Download(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")
	key := r.URL.Query().Get("key")
	prefix := r.URL.Query().Get("prefix")

	if key == "" {
		http.Error(w, "key is required", http.StatusBadRequest)
		return
	}

	body, ct, size, err := h.s3.DownloadObject(r.Context(), bucket, key)
	if err != nil {
		http.Error(w, "download failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer body.Close()

	filename := path.Base(key)
	if ct == "" {
		ct = "application/octet-stream"
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if size > 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	}

	_ = h.db.LogAudit(model.AuditEntry{
		Username:   h.sm.CurrentUser(r),
		Action:     "download",
		BucketName: bucket,
		ObjectKey:  key,
		IPAddress:  util.GetClientIP(r),
	})

	if _, err := io.Copy(w, body); err != nil {
		// Client disconnected — not a server error.
		_ = prefix
	}
}

// Delete removes an object from S3.
func (h *ObjectHandler) Delete(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	key := r.FormValue("key")
	prefix := r.FormValue("prefix")

	if key == "" {
		http.Error(w, "key is required", http.StatusBadRequest)
		return
	}

	if err := h.s3.DeleteObject(r.Context(), bucket, key); err != nil {
		http.Error(w, "delete failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	_ = h.db.LogAudit(model.AuditEntry{
		Username:   h.sm.CurrentUser(r),
		Action:     "delete_object",
		BucketName: bucket,
		ObjectKey:  key,
		IPAddress:  util.GetClientIP(r),
	})

	http.Redirect(w, r, "/buckets/"+bucket+"/objects?prefix="+prefix, http.StatusSeeOther)
}

// CreateFolder creates an empty S3 object (key ending in "/") to simulate a
// directory.
func (h *ObjectHandler) CreateFolder(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	prefix := r.FormValue("prefix")
	name := strings.TrimSpace(r.FormValue("name"))

	if name == "" {
		http.Error(w, "folder name is required", http.StatusBadRequest)
		return
	}

	if err := h.s3.CreateFolder(r.Context(), bucket, prefix, name); err != nil {
		http.Error(w, "create folder failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	key := prefix + strings.TrimSuffix(name, "/") + "/"

	_ = h.db.LogAudit(model.AuditEntry{
		Username:   h.sm.CurrentUser(r),
		Action:     "create_folder",
		BucketName: bucket,
		ObjectKey:  key,
		IPAddress:  util.GetClientIP(r),
	})

	http.Redirect(w, r, "/buckets/"+bucket+"/objects?prefix="+prefix, http.StatusSeeOther)
}

// breadcrumbItem represents a single segment in the bucket navigation path.
type breadcrumbItem struct {
	Label  string
	Prefix string
}

// buildBreadcrumb constructs the navigation breadcrumb for a given prefix.
func buildBreadcrumb(bucket, prefix string) []breadcrumbItem {
	crumbs := []breadcrumbItem{
		{Label: bucket, Prefix: ""},
	}
	if prefix == "" {
		return crumbs
	}

	parts := strings.Split(strings.TrimSuffix(prefix, "/"), "/")
	current := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		current += p + "/"
		crumbs = append(crumbs, breadcrumbItem{Label: p, Prefix: current})
	}
	return crumbs
}
