package auth

import (
	"net/http"
	"time"

	"fs290/internal/database"
	"fs290/internal/model"
	"fs290/internal/util"
)

const (
	sessionCookieName = "fs290_session"
	csrfHeaderName    = "X-CSRF-Token"
	csrfFormField     = "csrf_token"
)

// SessionManager handles session creation, validation, and CSRF protection.
type SessionManager struct {
	db *database.DB
}

// NewSessionManager constructs a SessionManager backed by the given database.
func NewSessionManager(db *database.DB) *SessionManager {
	return &SessionManager{db: db}
}

// CreateSession creates a new session for the user and sets the session cookie.
func (sm *SessionManager) CreateSession(w http.ResponseWriter, r *http.Request, username string) (*model.Session, error) {
	s, err := sm.db.CreateSession(username)
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.Token,
		Path:     "/",
		Expires:  s.ExpiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return s, nil
}

// GetSession reads the session cookie and looks up the session in the database.
// Returns nil when the cookie is absent or the session has expired.
func (sm *SessionManager) GetSession(r *http.Request) (*model.Session, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, nil
	}
	return sm.db.GetSession(c.Value)
}

// DeleteSession deletes the session from the database and clears the cookie.
func (sm *SessionManager) DeleteSession(w http.ResponseWriter, r *http.Request) error {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil
	}
	http.SetCookie(w, &http.Cookie{
		Name:    sessionCookieName,
		Value:   "",
		Path:    "/",
		Expires: time.Unix(0, 0),
		MaxAge:  -1,
	})
	return sm.db.DeleteSession(c.Value)
}

// CSRFToken returns the CSRF token from the current session, or empty string.
func (sm *SessionManager) CSRFToken(r *http.Request) string {
	s, _ := sm.GetSession(r)
	if s == nil {
		return ""
	}
	return s.CSRFToken
}

// ValidateCSRF wraps a handler and returns 403 when the CSRF token is invalid.
func (sm *SessionManager) ValidateCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, _ := sm.GetSession(r)
		if s == nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		submitted := r.FormValue(csrfFormField)
		if submitted == "" {
			submitted = r.Header.Get(csrfHeaderName)
		}
		if submitted != s.CSRFToken {
			http.Error(w, "Invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// RequireAuth wraps a handler and redirects unauthenticated requests to /login.
func (sm *SessionManager) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, _ := sm.GetSession(r)
		if s == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

// RequireAdmin wraps a handler, ensuring the session user has the "admin" role.
func (sm *SessionManager) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, _ := sm.GetSession(r)
		if s == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u, err := sm.db.GetUser(s.Username)
		if err != nil || u == nil || u.Role != "admin" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// CurrentUser returns the username stored in the current session, or "".
func (sm *SessionManager) CurrentUser(r *http.Request) string {
	s, _ := sm.GetSession(r)
	if s == nil {
		return ""
	}
	return s.Username
}

// CurrentUserRole returns the role of the current session user, or "".
func (sm *SessionManager) CurrentUserRole(r *http.Request) string {
	s, _ := sm.GetSession(r)
	if s == nil {
		return ""
	}
	u, _ := sm.db.GetUser(s.Username)
	if u == nil {
		return ""
	}
	return u.Role
}

// GetClientIP delegates to the util package.
func GetClientIP(r *http.Request) string {
	return util.GetClientIP(r)
}
