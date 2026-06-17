package database

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"

	"fs290/web"
)

// DB wraps a pgx connection and exposes application-level data access methods.
type DB struct {
	conn *pgx.Conn
}

// Open establishes a connection to PostgreSQL and runs all pending migrations.
func Open(dsn string) (*DB, error) {
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		return nil, fmt.Errorf("connect to database: %w", err)
	}

	db := &DB{conn: conn}

	if err := db.runMigrations(dsn); err != nil {
		conn.Close(context.Background())
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	return db, nil
}

// Close releases the database connection.
func (db *DB) Close() {
	db.conn.Close(context.Background())
}

// runMigrations applies any pending schema migrations embedded in the binary.
func (db *DB) runMigrations(dsn string) error {
	src, err := iofs.New(web.MigrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("load migration source: %w", err)
	}

	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		return fmt.Errorf("create migrator: %w", err)
	}
	defer m.Close()

	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		return fmt.Errorf("apply migrations: %w", err)
	}

	return nil
}

// GetSetting retrieves a value from the settings table.
// Returns ("", nil) when the key does not exist.
func (db *DB) GetSetting(key string) (string, error) {
	var value string
	err := db.conn.QueryRow(
		context.Background(),
		`SELECT value FROM settings WHERE key = $1`,
		key,
	).Scan(&value)
	if err == pgx.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get setting %q: %w", key, err)
	}
	return value, nil
}

// SetSetting inserts or updates a value in the settings table.
func (db *DB) SetSetting(key, value string) error {
	_, err := db.conn.Exec(
		context.Background(),
		`INSERT INTO settings (key, value) VALUES ($1, $2)
		 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		key, value,
	)
	if err != nil {
		return fmt.Errorf("set setting %q: %w", key, err)
	}
	return nil
}

// EnsureSessionSecret returns the HMAC session secret, generating and
// persisting a new one if it does not yet exist.
func (db *DB) EnsureSessionSecret() (string, error) {
	secret, err := db.GetSetting("session_secret")
	if err != nil {
		return "", err
	}
	if secret != "" {
		return secret, nil
	}

	// Generate a new 32-byte (64 hex chars) random secret.
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate session secret: %w", err)
	}
	secret = hex.EncodeToString(buf)

	if err := db.SetSetting("session_secret", secret); err != nil {
		return "", err
	}
	return secret, nil
}

// IsSetupComplete reports whether at least one user exists.
func (db *DB) IsSetupComplete() (bool, error) {
	var count int
	err := db.conn.QueryRow(
		context.Background(),
		`SELECT COUNT(*) FROM users`,
	).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("check setup: %w", err)
	}
	return count > 0, nil
}
