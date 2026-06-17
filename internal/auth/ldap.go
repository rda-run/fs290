package auth

import (
	"crypto/tls"
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"fs290/internal/config"
)

// LDAPClient authenticates users against an LDAP/AD server.
type LDAPClient struct {
	cfg config.LDAPConfig
}

// NewLDAPClient creates an LDAPClient from config.
func NewLDAPClient(cfg config.LDAPConfig) *LDAPClient {
	return &LDAPClient{cfg: cfg}
}

// Authenticate verifies username/password against LDAP and returns the
// mapped role ("admin" or "editor"). Returns ("", nil) for invalid credentials.
func (c *LDAPClient) Authenticate(username, password string) (string, error) {
	l, err := c.connect()
	if err != nil {
		return "", err
	}
	defer l.Close()

	// Bind with service account.
	if err := l.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return "", fmt.Errorf("ldap service bind: %w", err)
	}

	// Search for the user entry.
	filter := fmt.Sprintf(c.cfg.UserFilter, ldap.EscapeFilter(username))
	sr, err := l.Search(ldap.NewSearchRequest(
		c.cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		[]string{"dn", c.cfg.UsernameAttr, c.cfg.EmailAttr},
		nil,
	))
	if err != nil {
		return "", fmt.Errorf("ldap search: %w", err)
	}
	if len(sr.Entries) != 1 {
		return "", nil // user not found or ambiguous
	}
	userDN := sr.Entries[0].DN

	// Attempt bind with user credentials.
	if err := l.Bind(userDN, password); err != nil {
		return "", nil // wrong password
	}

	// Resolve role via group membership.
	role, err := c.resolveRole(l, username, userDN)
	if err != nil {
		return "", err
	}
	if role == "" {
		role = "editor" // default role
	}
	return role, nil
}

// resolveRole determines the application role for a user based on group
// membership. Checks each role mapping (admin first, then editor).
func (c *LDAPClient) resolveRole(l *ldap.Conn, username, userDN string) (string, error) {
	for _, role := range []string{"admin", "editor"} {
		groupDN, ok := c.cfg.GroupMapping[role]
		if !ok || groupDN == "" {
			continue
		}

		filter := fmt.Sprintf("(&(objectClass=group)(distinguishedName=%s)(member=%s))",
			ldap.EscapeFilter(groupDN), ldap.EscapeFilter(userDN))
		sr, err := l.Search(ldap.NewSearchRequest(
			c.cfg.BaseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0, 0, false,
			filter,
			[]string{"dn"},
			nil,
		))
		if err != nil {
			return "", fmt.Errorf("ldap group search: %w", err)
		}
		if len(sr.Entries) > 0 {
			return role, nil
		}
	}
	return "", nil
}

// connect dials the LDAP server, upgrading to TLS when ldaps:// is used.
func (c *LDAPClient) connect() (*ldap.Conn, error) {
	var l *ldap.Conn
	var err error

	if len(c.cfg.URL) >= 8 && c.cfg.URL[:8] == "ldaps://" {
		l, err = ldap.DialURL(c.cfg.URL, ldap.DialWithTLSConfig(&tls.Config{
			InsecureSkipVerify: false,
		}))
	} else {
		l, err = ldap.DialURL(c.cfg.URL)
	}
	if err != nil {
		return nil, fmt.Errorf("ldap dial %q: %w", c.cfg.URL, err)
	}
	return l, nil
}
