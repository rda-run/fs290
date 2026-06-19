package model

import "time"

// Bucket represents an S3 bucket visible to the application.
type Bucket struct {
	Name         string
	Label        string // friendly label from config
	CreationDate time.Time
	Region       string
}

// S3Object represents a single object (file or folder) inside an S3 bucket.
type S3Object struct {
	Key          string
	Size         int64
	LastModified time.Time
	StorageClass string
	ContentType  string
	IsFolder     bool // true when the key ends with "/"
}

// ObjectPage represents a paginated response of S3 objects.
type ObjectPage struct {
	Objects           []S3Object `json:"Objects"`
	ContinuationToken string     `json:"ContinuationToken,omitempty"`
	IsTruncated       bool       `json:"IsTruncated"`
}

// UploadRequest carries metadata for an incoming upload.
type UploadRequest struct {
	BucketName string
	Key        string
	// Content is supplied via the multipart form reader.
}

// User represents an application user stored in PostgreSQL.
type User struct {
	ID         int64
	Username   string
	PassHash   string
	Role       string    // "admin" or "editor"
	Active     bool
	AuthSource string    // "local", "ldap", or "oidc"
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Session represents an authenticated user session stored in PostgreSQL.
type Session struct {
	Token     string
	Username  string
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// AuditEntry represents a single audit log record.
type AuditEntry struct {
	ID         int64
	Username   string
	Action     string // "login","logout","upload","download","delete_object","create_folder","create_user","delete_user"
	BucketName string
	ObjectKey  string
	Detail     string
	IPAddress  string
	CreatedAt  time.Time
}
