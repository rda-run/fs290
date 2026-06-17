CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id          SERIAL PRIMARY KEY,
    username    TEXT    NOT NULL UNIQUE,
    pass_hash   TEXT    NOT NULL,
    role        TEXT    NOT NULL DEFAULT 'editor',
    active      INTEGER NOT NULL DEFAULT 1,
    auth_source TEXT    NOT NULL DEFAULT 'local',
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    username   TEXT    NOT NULL,
    csrf_token TEXT    NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          SERIAL PRIMARY KEY,
    username    TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    bucket_name TEXT,
    object_key  TEXT,
    detail      TEXT,
    ip_address  TEXT,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_user    ON audit_log(username);

CREATE TABLE IF NOT EXISTS buckets_cache (
    bucket_name   TEXT PRIMARY KEY,
    label         TEXT,
    region        TEXT,
    creation_date TIMESTAMP,
    cached_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
