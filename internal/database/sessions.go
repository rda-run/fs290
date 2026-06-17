package database

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"fs290/internal/model"
)

const sessionDuration = 24 * time.Hour

// CreateSession generates a new session for the given user.
func (db *DB) CreateSession(username string) (*model.Session, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}
	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(csrfBytes); err != nil {
		return nil, fmt.Errorf("generate csrf token: %w", err)
	}

	now := time.Now()
	s := &model.Session{
		Token:     hex.EncodeToString(tokenBytes),
		Username:  username,
		CSRFToken: hex.EncodeToString(csrfBytes),
		CreatedAt: now,
		ExpiresAt: now.Add(sessionDuration),
	}

	_, err := db.conn.Exec(
		context.Background(),
		`INSERT INTO sessions (token, username, csrf_token, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		s.Token, s.Username, s.CSRFToken, s.CreatedAt, s.ExpiresAt,
	)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	return s, nil
}

// GetSession retrieves a valid (non-expired) session by token.
// Returns nil when the session does not exist or has expired.
func (db *DB) GetSession(token string) (*model.Session, error) {
	s := &model.Session{}
	err := db.conn.QueryRow(
		context.Background(),
		`SELECT token, username, csrf_token, created_at, expires_at
		 FROM sessions WHERE token = $1 AND expires_at > $2`,
		token, time.Now(),
	).Scan(&s.Token, &s.Username, &s.CSRFToken, &s.CreatedAt, &s.ExpiresAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}
	return s, nil
}

// DeleteSession removes a session by token.
func (db *DB) DeleteSession(token string) error {
	_, err := db.conn.Exec(
		context.Background(),
		`DELETE FROM sessions WHERE token = $1`,
		token,
	)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// PurgeExpired removes all sessions whose expiry has passed.
func (db *DB) PurgeExpired() error {
	_, err := db.conn.Exec(
		context.Background(),
		`DELETE FROM sessions WHERE expires_at <= $1`,
		time.Now(),
	)
	if err != nil {
		return fmt.Errorf("purge expired sessions: %w", err)
	}
	return nil
}
