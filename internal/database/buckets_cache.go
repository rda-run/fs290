package database

import (
	"context"
	"fmt"
	"time"

	"fs290/internal/model"
)

// UpsertBucketCache inserts or refreshes a bucket entry in the cache.
func (db *DB) UpsertBucketCache(ctx context.Context, b model.Bucket) error {
	_, err := db.conn.Exec(ctx,
		`INSERT INTO buckets_cache (bucket_name, label, region, creation_date, cached_at)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (bucket_name) DO UPDATE
		   SET label = EXCLUDED.label,
		       region = EXCLUDED.region,
		       creation_date = EXCLUDED.creation_date,
		       cached_at = EXCLUDED.cached_at`,
		b.Name, b.Label, b.Region, b.CreationDate, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("upsert bucket cache %q: %w", b.Name, err)
	}
	return nil
}

// ListBucketCache returns cached buckets that are younger than ttl.
// Returns an empty slice (not an error) when the cache is cold or stale.
func (db *DB) ListBucketCache(ctx context.Context, ttl time.Duration) ([]model.Bucket, error) {
	cutoff := time.Now().Add(-ttl)
	rows, err := db.conn.Query(ctx,
		`SELECT bucket_name, COALESCE(label,''), COALESCE(region,''), COALESCE(creation_date, '1970-01-01')
		 FROM buckets_cache
		 WHERE cached_at > $1
		 ORDER BY bucket_name`,
		cutoff,
	)
	if err != nil {
		return nil, fmt.Errorf("list bucket cache: %w", err)
	}
	defer rows.Close()

	var buckets []model.Bucket
	for rows.Next() {
		var b model.Bucket
		if err := rows.Scan(&b.Name, &b.Label, &b.Region, &b.CreationDate); err != nil {
			return nil, fmt.Errorf("scan bucket cache: %w", err)
		}
		buckets = append(buckets, b)
	}
	return buckets, rows.Err()
}

// ClearBucketCache removes all entries from the buckets_cache table.
func (db *DB) ClearBucketCache(ctx context.Context) error {
	_, err := db.conn.Exec(ctx, `DELETE FROM buckets_cache`)
	if err != nil {
		return fmt.Errorf("clear bucket cache: %w", err)
	}
	return nil
}
