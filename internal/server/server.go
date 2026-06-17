package server

import (
	"context"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"time"

	"fs290/internal/auth"
	authoidc "fs290/internal/auth/oidc"
	"fs290/internal/config"
	"fs290/internal/database"
	"fs290/internal/handler"
	"fs290/internal/service"
	"fs290/web"
)

// Start initialises all application dependencies and starts the HTTP server.
func Start(cfg *config.Config, version string) error {
	// Open database.
	db, err := database.Open(cfg.Database.DSN)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	// Ensure session HMAC secret exists.
	if _, err := db.EnsureSessionSecret(); err != nil {
		return fmt.Errorf("session secret: %w", err)
	}

	// Build template set.
	tmpls, err := buildTemplates(version)
	if err != nil {
		return fmt.Errorf("load templates: %w", err)
	}

	// Initialise auth components.
	sm := auth.NewSessionManager(db)

	var ldapClient *auth.LDAPClient
	if cfg.LDAP.Enabled {
		ldapClient = auth.NewLDAPClient(cfg.LDAP)
		log.Println("LDAP authentication enabled")
	}

	oidcSvc, err := authoidc.NewService(context.Background(), cfg.OIDC)
	if err != nil {
		return fmt.Errorf("init oidc: %w", err)
	}

	// Initialise S3 service.
	s3Svc, err := service.NewS3Service(cfg, db)
	if err != nil {
		return fmt.Errorf("init s3 service: %w", err)
	}

	// Construct handlers.
	setupH := handler.NewSetupHandler(db, sm, tmpls)
	authH := handler.NewAuthHandler(db, sm, ldapClient, cfg, tmpls)
	oidcH := handler.NewOIDCHandler(oidcSvc, db, sm)
	adminH := handler.NewAdminHandler(db, sm, tmpls)
	bucketH := handler.NewBucketHandler(s3Svc, db, sm, tmpls)
	objH := handler.NewObjectHandler(s3Svc, db, sm, tmpls)

	// ── Application router (protected routes) ──────────────────────────────
	appMux := http.NewServeMux()

	// Auth.
	appMux.HandleFunc("GET /login", authH.LoginPage)
	appMux.HandleFunc("POST /login", authH.LoginSubmit)
	appMux.HandleFunc("POST /logout", authH.Logout)

	// OIDC.
	appMux.HandleFunc("GET /login/oidc/{provider}", oidcH.Start)
	appMux.HandleFunc("GET /oidc/callback", oidcH.Callback)

	// Buckets.
	appMux.HandleFunc("GET /buckets", sm.RequireAuth(bucketH.List))
	appMux.HandleFunc("POST /buckets/refresh", sm.RequireAuth(sm.ValidateCSRF(bucketH.Refresh)))

	// Objects.
	appMux.HandleFunc("GET /buckets/{bucket}/objects", sm.RequireAuth(objH.List))
	appMux.HandleFunc("GET /buckets/{bucket}/objects/data", sm.RequireAuth(objH.Data))
	appMux.HandleFunc("GET /buckets/{bucket}/objects/download", sm.RequireAuth(objH.Download))
	appMux.HandleFunc("POST /buckets/{bucket}/objects/upload", sm.RequireAuth(sm.ValidateCSRF(objH.Upload)))
	appMux.HandleFunc("POST /buckets/{bucket}/objects/delete", sm.RequireAuth(sm.ValidateCSRF(objH.Delete)))
	appMux.HandleFunc("POST /buckets/{bucket}/objects/create-folder", sm.RequireAuth(sm.ValidateCSRF(objH.CreateFolder)))

	// Admin.
	appMux.HandleFunc("GET /admin/users", sm.RequireAdmin(adminH.ListUsers))
	appMux.HandleFunc("POST /admin/users/create", sm.RequireAdmin(sm.ValidateCSRF(adminH.CreateUser)))
	appMux.HandleFunc("POST /admin/users/delete", sm.RequireAdmin(sm.ValidateCSRF(adminH.DeleteUser)))
	appMux.HandleFunc("GET /admin/audit", sm.RequireAdmin(adminH.AuditLog))

	// Root redirect.
	appMux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/buckets", http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
	})

	// ── Root router ────────────────────────────────────────────────────────
	mux := http.NewServeMux()

	// Setup (bypasses RequireSetupComplete).
	mux.HandleFunc("GET /setup", setupH.SetupPage)
	mux.HandleFunc("POST /setup", setupH.SetupSubmit)

	// Static assets.
	mux.Handle("GET /static/", web.StaticHandler())

	// Everything else goes through setup guard then appMux.
	mux.Handle("/", handler.RequireSetupComplete(db, appMux))

	// Schedule periodic session purge.
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			if err := db.PurgeExpired(); err != nil {
				log.Printf("purge sessions: %v", err)
			}
		}
	}()

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	log.Printf("Listening on http://%s", addr)
	return http.ListenAndServe(addr, mux)
}

type templateMap struct {
	templates map[string]*template.Template
}

func (tm *templateMap) ExecuteTemplate(w io.Writer, name string, data interface{}) error {
	t, ok := tm.templates[name]
	if !ok {
		return fmt.Errorf("template %q not found", name)
	}
	return t.ExecuteTemplate(w, name, data)
}

// buildTemplates parses all embedded HTML templates and registers custom
// template functions.
func buildTemplates(version string) (handler.TemplateRenderer, error) {
	funcMap := template.FuncMap{
		"add":      func(a, b int) int { return a + b },
		"subtract": func(a, b int) int { return a - b },
		"seq": func(n int) []int {
			s := make([]int, n)
			for i := range s {
				s[i] = i + 1
			}
			return s
		},
		"version": func() string { return version },
		"formatDate": func(t time.Time) string {
			return t.Format("2006-01-02 15:04:05")
		},
		"formatSize": func(size int64) string {
			const unit = 1024
			if size < unit {
				return fmt.Sprintf("%d B", size)
			}
			div, exp := int64(unit), 0
			for n := size / unit; n >= unit; n /= unit {
				div *= unit
				exp++
			}
			return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
		},
	}

	tm := &templateMap{
		templates: make(map[string]*template.Template),
	}

	// List of templates that use layout.html
	layoutPages := []string{"admin_audit.html", "admin_users.html", "buckets.html", "objects.html"}
	for _, page := range layoutPages {
		t, err := template.New(page).Funcs(funcMap).ParseFS(web.TemplatesFS, "templates/layout.html", "templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("parse page %q: %w", page, err)
		}
		tm.templates[page] = t
	}

	// List of standalone templates (do not use layout.html)
	standalonePages := []string{"login.html", "setup.html"}
	for _, page := range standalonePages {
		t, err := template.New(page).Funcs(funcMap).ParseFS(web.TemplatesFS, "templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("parse page %q: %w", page, err)
		}
		tm.templates[page] = t
	}

	return tm, nil
}
