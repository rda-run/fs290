package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"fs290/internal/config"
)

const stateCookieName = "fs290_oidc_req"

type providerEntry struct {
	cfg      config.OIDCProviderConfig
	verifier *gooidc.IDTokenVerifier
	oauth2   oauth2.Config
}

// Service manages OIDC authentication for one or more configured providers.
type Service struct {
	providers map[string]*providerEntry
}

// NewService initialises OIDC providers from config. Only providers marked
// enabled in the parent OIDCConfig are initialised.
func NewService(ctx context.Context, cfg config.OIDCConfig) (*Service, error) {
	svc := &Service{providers: make(map[string]*providerEntry)}
	if !cfg.Enabled {
		return svc, nil
	}

	for name, pcfg := range cfg.Providers {
		provider, err := gooidc.NewProvider(ctx, pcfg.IssuerURL)
		if err != nil {
			return nil, fmt.Errorf("oidc provider %q: %w", name, err)
		}

		scopes := pcfg.Scopes
		if len(scopes) == 0 {
			scopes = []string{gooidc.ScopeOpenID, "profile", "email"}
		}

		entry := &providerEntry{
			cfg:      pcfg,
			verifier: provider.Verifier(&gooidc.Config{ClientID: pcfg.ClientID}),
			oauth2: oauth2.Config{
				ClientID:     pcfg.ClientID,
				ClientSecret: pcfg.ClientSecret,
				RedirectURL:  pcfg.RedirectURL,
				Endpoint:     provider.Endpoint(),
				Scopes:       scopes,
			},
		}
		svc.providers[name] = entry
	}
	return svc, nil
}

// Providers returns the map of configured provider names to their label.
func (s *Service) Providers() map[string]string {
	out := make(map[string]string, len(s.providers))
	for name, e := range s.providers {
		out[name] = e.cfg.Label
	}
	return out
}

// HasProviders reports whether any OIDC providers are configured.
func (s *Service) HasProviders() bool {
	return len(s.providers) > 0
}

// StartAuth initiates the OIDC authorization code flow with PKCE for the
// named provider. Writes the state/verifier cookie and redirects the browser.
func (s *Service) StartAuth(w http.ResponseWriter, r *http.Request, providerName string) error {
	e, ok := s.providers[providerName]
	if !ok {
		return fmt.Errorf("unknown oidc provider %q", providerName)
	}

	// Generate state and PKCE verifier.
	state, err := randomHex(16)
	if err != nil {
		return err
	}
	verifier, err := randomHex(32)
	if err != nil {
		return err
	}
	challenge := pkceChallenge(verifier)

	// Encode state cookie payload.
	payload, _ := json.Marshal(map[string]string{
		"state":    state,
		"verifier": verifier,
		"provider": providerName,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    base64.URLEncoding.EncodeToString(payload),
		Path:     "/",
		Expires:  time.Now().Add(10 * time.Minute),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	url := e.oauth2.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	http.Redirect(w, r, url, http.StatusFound)
	return nil
}

// CallbackResult contains the authenticated user information after a
// successful OIDC callback.
type CallbackResult struct {
	Username string
	Role     string
}

// HandleCallback processes the OIDC authorization code callback.
func (s *Service) HandleCallback(w http.ResponseWriter, r *http.Request) (*CallbackResult, error) {
	// Read and clear the state cookie.
	c, err := r.Cookie(stateCookieName)
	if err != nil {
		return nil, fmt.Errorf("missing oidc state cookie")
	}
	http.SetCookie(w, &http.Cookie{
		Name:    stateCookieName,
		Value:   "",
		Path:    "/",
		MaxAge:  -1,
		Expires: time.Unix(0, 0),
	})

	raw, err := base64.URLEncoding.DecodeString(c.Value)
	if err != nil {
		return nil, fmt.Errorf("decode oidc cookie: %w", err)
	}
	var cookieData map[string]string
	if err := json.Unmarshal(raw, &cookieData); err != nil {
		return nil, fmt.Errorf("unmarshal oidc cookie: %w", err)
	}

	if r.URL.Query().Get("state") != cookieData["state"] {
		return nil, fmt.Errorf("oidc state mismatch")
	}

	providerName := cookieData["provider"]
	e, ok := s.providers[providerName]
	if !ok {
		return nil, fmt.Errorf("unknown oidc provider %q", providerName)
	}

	// Exchange code for token.
	token, err := e.oauth2.Exchange(r.Context(), r.URL.Query().Get("code"),
		oauth2.SetAuthURLParam("code_verifier", cookieData["verifier"]),
	)
	if err != nil {
		return nil, fmt.Errorf("oidc token exchange: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, fmt.Errorf("missing id_token in oidc response")
	}
	idToken, err := e.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("verify id_token: %w", err)
	}

	var claims map[string]interface{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("parse id_token claims: %w", err)
	}

	// Extract username.
	usernameClaim := e.cfg.UsernameClaim
	if usernameClaim == "" {
		usernameClaim = "preferred_username"
	}
	username, _ := claims[usernameClaim].(string)
	if username == "" {
		return nil, fmt.Errorf("missing username claim %q in id_token", usernameClaim)
	}

	// Resolve role from groups claim.
	role := resolveRole(claims, e.cfg)

	return &CallbackResult{Username: username, Role: role}, nil
}

// resolveRole maps OIDC group claims to an application role.
func resolveRole(claims map[string]interface{}, cfg config.OIDCProviderConfig) string {
	if cfg.GroupsClaim == "" || len(cfg.GroupMapping) == 0 {
		return "editor"
	}

	raw, ok := claims[cfg.GroupsClaim]
	if !ok {
		return "editor"
	}

	var groups []string
	switch v := raw.(type) {
	case []interface{}:
		for _, g := range v {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	case string:
		groups = []string{v}
	}

	groupSet := make(map[string]bool, len(groups))
	for _, g := range groups {
		groupSet[g] = true
	}

	for _, role := range []string{"admin", "editor"} {
		for _, mappedGroup := range cfg.GroupMapping[role] {
			if groupSet[mappedGroup] {
				return role
			}
		}
	}
	return "editor"
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// contextKey is used to avoid collisions in context values.
type contextKey string

const providerKey contextKey = "oidc_provider"

// WithProvider adds the provider name to the context.
func WithProvider(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, providerKey, name)
}
