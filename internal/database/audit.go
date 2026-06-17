package database

import (
	"context"
	"fmt"

	"fs290/internal/model"
)

// LogAudit inserts a new audit log entry.
func (db *DB) LogAudit(entry model.AuditEntry) error {
	_, err := db.conn.Exec(
		context.Background(),
		`INSERT INTO audit_log (username, action, bucket_name, object_key, detail, ip_address)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		entry.Username, entry.Action, entry.BucketName,
		entry.ObjectKey, entry.Detail, entry.IPAddress,
	)
	if err != nil {
		return fmt.Errorf("log audit: %w", err)
	}
	return nil
}

// ListAuditLog returns a paginated slice of audit entries ordered by
// creation date descending, along with the total count.
func (db *DB) ListAuditLog(limit, offset int) ([]model.AuditEntry, int, error) {
	var total int
	if err := db.conn.QueryRow(
		context.Background(),
		`SELECT COUNT(*) FROM audit_log`,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit log: %w", err)
	}

	rows, err := db.conn.Query(
		context.Background(),
		`SELECT id, username, action, COALESCE(bucket_name,''), COALESCE(object_key,''),
		        COALESCE(detail,''), COALESCE(ip_address,''), created_at
		 FROM audit_log
		 ORDER BY created_at DESC
		 LIMIT $1 OFFSET $2`,
		limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list audit log: %w", err)
	}
	defer rows.Close()

	var entries []model.AuditEntry
	for rows.Next() {
		var e model.AuditEntry
		if err := rows.Scan(&e.ID, &e.Username, &e.Action, &e.BucketName,
			&e.ObjectKey, &e.Detail, &e.IPAddress, &e.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan audit entry: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, total, rows.Err()
}
