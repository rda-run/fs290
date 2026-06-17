package database

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"fs290/internal/model"
)

const bcryptCost = 12

// GetUser retrieves a user by username. Returns nil when not found.
func (db *DB) GetUser(username string) (*model.User, error) {
	u := &model.User{}
	// The active column is INTEGER in PostgreSQL. pgx v5 uses strict OID-based
	// type matching so scanning INTEGER directly into bool fails. Scan into int
	// and convert explicitly.
	var activeInt int
	err := db.conn.QueryRow(
		context.Background(),
		`SELECT id, username, pass_hash, role, active, auth_source, created_at, updated_at
		 FROM users WHERE username = $1`,
		username,
	).Scan(&u.ID, &u.Username, &u.PassHash, &u.Role, &activeInt,
		&u.AuthSource, &u.CreatedAt, &u.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user %q: %w", username, err)
	}
	u.Active = activeInt != 0
	return u, nil
}

// ListUsers returns all users ordered by username.
func (db *DB) ListUsers() ([]model.User, error) {
	rows, err := db.conn.Query(
		context.Background(),
		`SELECT id, username, pass_hash, role, active, auth_source, created_at, updated_at
		 FROM users ORDER BY username`,
	)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	var users []model.User
	for rows.Next() {
		var u model.User
		var activeInt int
		if err := rows.Scan(&u.ID, &u.Username, &u.PassHash, &u.Role, &activeInt,
			&u.AuthSource, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		u.Active = activeInt != 0
		users = append(users, u)
	}
	return users, rows.Err()
}

// CreateUser inserts a new local user with a bcrypt-hashed password.
func (db *DB) CreateUser(username, password, role string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	_, err = db.conn.Exec(
		context.Background(),
		`INSERT INTO users (username, pass_hash, role, auth_source)
		 VALUES ($1, $2, $3, 'local')`,
		username, string(hash), role,
	)
	if err != nil {
		return fmt.Errorf("create user %q: %w", username, err)
	}
	return nil
}

// DeleteUser removes a user by username.
func (db *DB) DeleteUser(username string) error {
	_, err := db.conn.Exec(
		context.Background(),
		`DELETE FROM users WHERE username = $1`,
		username,
	)
	if err != nil {
		return fmt.Errorf("delete user %q: %w", username, err)
	}
	return nil
}

// AuthenticateUser verifies the supplied password against the stored hash.
// Returns the user on success, nil when credentials are invalid.
func (db *DB) AuthenticateUser(username, password string) (*model.User, error) {
	u, err := db.GetUser(username)
	if err != nil {
		return nil, err
	}
	if u == nil || u.AuthSource != "local" || !u.Active {
		return nil, nil
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PassHash), []byte(password)); err != nil {
		return nil, nil
	}
	return u, nil
}

// CreateLDAPUser inserts or updates an LDAP-sourced user.
func (db *DB) CreateLDAPUser(username, role string) error {
	_, err := db.conn.Exec(
		context.Background(),
		`INSERT INTO users (username, pass_hash, role, auth_source)
		 VALUES ($1, '', $2, 'ldap')
		 ON CONFLICT (username) DO UPDATE
		   SET role = EXCLUDED.role,
		       auth_source = 'ldap',
		       updated_at = $3`,
		username, role, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("upsert ldap user %q: %w", username, err)
	}
	return nil
}

// CreateOIDCUser inserts or updates an OIDC-sourced user.
func (db *DB) CreateOIDCUser(username, role string) error {
	_, err := db.conn.Exec(
		context.Background(),
		`INSERT INTO users (username, pass_hash, role, auth_source)
		 VALUES ($1, '', $2, 'oidc')
		 ON CONFLICT (username) DO UPDATE
		   SET role = EXCLUDED.role,
		       auth_source = 'oidc',
		       updated_at = $3`,
		username, role, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("upsert oidc user %q: %w", username, err)
	}
	return nil
}
