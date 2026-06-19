package service

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"fs290/internal/config"
	"fs290/internal/database"
	"fs290/internal/model"
)

const bucketCacheTTL = 5 * time.Minute

// S3Service provides high-level S3 operations with caching and access control.
type S3Service struct {
	client         *s3.Client
	presignClient  *s3.PresignClient
	allowedBuckets map[string]string // bucket name -> label
	db             *database.DB
	maxUploadSize  int64
}

// NewS3Service constructs an S3Service from the application config.
func NewS3Service(cfg *config.Config, db *database.DB) (*S3Service, error) {
	awsCfg, err := awscfg.LoadDefaultConfig(context.Background(),
		awscfg.WithRegion(cfg.AWS.Region),
		awscfg.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			cfg.AWS.AccessKeyID,
			cfg.AWS.SecretAccessKey,
			"",
		)),
	)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.AWS.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.AWS.Endpoint)
		}
		o.UsePathStyle = cfg.AWS.UsePathStyle
	})

	allowed := make(map[string]string)
	for _, b := range cfg.Buckets {
		label := b.Label
		if label == "" {
			label = b.Name
		}
		allowed[b.Name] = label
	}

	return &S3Service{
		client:        client,
		presignClient: s3.NewPresignClient(client),
		allowedBuckets: allowed,
		db:            db,
		maxUploadSize: cfg.MaxUploadSize,
	}, nil
}

// MaxUploadSize returns the configured maximum upload size in bytes.
func (s *S3Service) MaxUploadSize() int64 {
	return s.maxUploadSize
}

// ListBuckets returns the list of accessible buckets, using the DB cache when
// available and fresh (< 5 minutes old).
func (s *S3Service) ListBuckets(ctx context.Context) ([]model.Bucket, error) {
	// Try cache first.
	cached, err := s.listBucketsFromCache(ctx)
	if err == nil && len(cached) > 0 {
		var filtered []model.Bucket
		for _, b := range cached {
			if s.isAllowed(b.Name) {
				filtered = append(filtered, b)
			}
		}
		return filtered, nil
	}

	// Fetch from AWS.
	out, err := s.client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, fmt.Errorf("list buckets from aws: %w", err)
	}

	var buckets []model.Bucket
	for _, b := range out.Buckets {
		name := aws.ToString(b.Name)
		if !s.isAllowed(name) {
			continue
		}
		label := s.allowedBuckets[name]
		if label == "" {
			label = name
		}

		region := ""
		loc, err := s.client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{
			Bucket: aws.String(name),
		})
		if err == nil {
			region = string(loc.LocationConstraint)
			if region == "" {
				region = "us-east-1"
			}
		}

		bucket := model.Bucket{
			Name:   name,
			Label:  label,
			Region: region,
		}
		if b.CreationDate != nil {
			bucket.CreationDate = aws.ToTime(b.CreationDate)
		}
		buckets = append(buckets, bucket)

		// Write to cache.
		_ = s.writeBucketCache(ctx, bucket)
	}
	return buckets, nil
}

// listBucketsFromCache reads buckets from the DB cache if still fresh.
func (s *S3Service) listBucketsFromCache(ctx context.Context) ([]model.Bucket, error) {
	return s.db.ListBucketCache(ctx, bucketCacheTTL)
}

// writeBucketCache stores a single bucket entry in the cache.
func (s *S3Service) writeBucketCache(ctx context.Context, b model.Bucket) error {
	return s.db.UpsertBucketCache(ctx, b)
}

// InvalidateBucketCache removes all entries from the buckets_cache table.
func (s *S3Service) InvalidateBucketCache(ctx context.Context) error {
	return s.db.ClearBucketCache(ctx)
}

// ListObjects lists a single page of objects in the given bucket under the
// specified prefix, simulating folder navigation using S3 common prefixes
// (delimiter "/"). Use continuationToken from a previous response to fetch the
// next page. maxKeys controls the page size (default 100, max 1000).
func (s *S3Service) ListObjects(ctx context.Context, bucket, prefix, continuationToken string, maxKeys int32) (model.ObjectPage, error) {
	if !s.isAllowed(bucket) {
		return model.ObjectPage{}, fmt.Errorf("bucket %q is not allowed", bucket)
	}

	if maxKeys <= 0 {
		maxKeys = 100
	}
	if maxKeys > 1000 {
		maxKeys = 1000
	}

	input := &s3.ListObjectsV2Input{
		Bucket:    aws.String(bucket),
		Prefix:    aws.String(prefix),
		Delimiter: aws.String("/"),
		MaxKeys:   aws.Int32(maxKeys),
	}
	if continuationToken != "" {
		input.ContinuationToken = aws.String(continuationToken)
	}

	page, err := s.client.ListObjectsV2(ctx, input)
	if err != nil {
		return model.ObjectPage{}, fmt.Errorf("list objects in %q: %w", bucket, err)
	}

	var objects []model.S3Object

	// Common prefixes = "folders".
	for _, cp := range page.CommonPrefixes {
		objects = append(objects, model.S3Object{
			Key:      aws.ToString(cp.Prefix),
			IsFolder: true,
		})
	}

	// Objects = files.
	for _, obj := range page.Contents {
		key := aws.ToString(obj.Key)
		if key == prefix {
			continue // skip the prefix itself
		}
		o := model.S3Object{
			Key:          key,
			Size:         aws.ToInt64(obj.Size),
			StorageClass: string(obj.StorageClass),
		}
		if obj.LastModified != nil {
			o.LastModified = aws.ToTime(obj.LastModified)
		}
		objects = append(objects, o)
	}

	result := model.ObjectPage{
		Objects:     objects,
		IsTruncated: aws.ToBool(page.IsTruncated),
	}
	if page.NextContinuationToken != nil {
		result.ContinuationToken = aws.ToString(page.NextContinuationToken)
	}

	return result, nil
}

// UploadObject streams an object to S3.
func (s *S3Service) UploadObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string) error {
	if !s.isAllowed(bucket) {
		return fmt.Errorf("bucket %q is not allowed", bucket)
	}
	if err := validateKey(key); err != nil {
		return err
	}

	input := &s3.PutObjectInput{
		Bucket:        aws.String(bucket),
		Key:           aws.String(key),
		Body:          body,
		ContentLength: aws.Int64(size),
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}

	_, err := s.client.PutObject(ctx, input)
	if err != nil {
		return fmt.Errorf("upload %q to %q: %w", key, bucket, err)
	}
	return nil
}

// DownloadObject retrieves an S3 object and returns the body reader, content
// type, content length, and any error.
func (s *S3Service) DownloadObject(ctx context.Context, bucket, key string) (io.ReadCloser, string, int64, error) {
	if !s.isAllowed(bucket) {
		return nil, "", 0, fmt.Errorf("bucket %q is not allowed", bucket)
	}
	if err := validateKey(key); err != nil {
		return nil, "", 0, err
	}

	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, "", 0, fmt.Errorf("download %q from %q: %w", key, bucket, err)
	}

	ct := aws.ToString(out.ContentType)
	size := aws.ToInt64(out.ContentLength)
	return out.Body, ct, size, nil
}

// DeleteObject removes an object from S3. If the key is a directory (ends with "/"),
// it recursively deletes all objects under that prefix.
func (s *S3Service) DeleteObject(ctx context.Context, bucket, key string) error {
	if !s.isAllowed(bucket) {
		return fmt.Errorf("bucket %q is not allowed", bucket)
	}
	if err := validateKey(key); err != nil {
		return err
	}

	if strings.HasSuffix(key, "/") {
		paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
			Bucket: aws.String(bucket),
			Prefix: aws.String(key),
		})

		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return fmt.Errorf("list objects for recursive delete of %q: %w", key, err)
			}

			if len(page.Contents) == 0 {
				continue
			}

			var objectsToDelete []types.ObjectIdentifier
			for _, obj := range page.Contents {
				objectsToDelete = append(objectsToDelete, types.ObjectIdentifier{
					Key: obj.Key,
				})
			}

			_, err = s.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(bucket),
				Delete: &types.Delete{
					Objects: objectsToDelete,
					Quiet:   aws.Bool(true),
				},
			})
			if err != nil {
				return fmt.Errorf("delete contents of %q: %w", key, err)
			}
		}
		return nil
	}

	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("delete %q from %q: %w", key, bucket, err)
	}
	return nil
}

// PresignDownload generates a pre-signed download URL valid for the given duration.
func (s *S3Service) PresignDownload(ctx context.Context, bucket, key string, expiry time.Duration) (string, error) {
	if !s.isAllowed(bucket) {
		return "", fmt.Errorf("bucket %q is not allowed", bucket)
	}

	req, err := s.presignClient.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(expiry))
	if err != nil {
		return "", fmt.Errorf("presign %q: %w", key, err)
	}
	return req.URL, nil
}

// CreateFolder creates an empty S3 object whose key ends with "/" to simulate
// a directory.
func (s *S3Service) CreateFolder(ctx context.Context, bucket, prefix, name string) error {
	if !s.isAllowed(bucket) {
		return fmt.Errorf("bucket %q is not allowed", bucket)
	}
	key := prefix + strings.TrimSuffix(name, "/") + "/"
	if err := validateKey(key); err != nil {
		return err
	}

	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(bucket),
		Key:           aws.String(key),
		Body:          strings.NewReader(""),
		ContentLength: aws.Int64(0),
		ContentType:   aws.String("application/x-directory"),
	})
	if err != nil {
		return fmt.Errorf("create folder %q in %q: %w", key, bucket, err)
	}
	return nil
}

// isAllowed returns true when the bucket is accessible.
// When no allowlist is configured, all buckets are allowed.
func (s *S3Service) isAllowed(bucket string) bool {
	if len(s.allowedBuckets) == 0 {
		return true
	}
	_, ok := s.allowedBuckets[bucket]
	return ok
}

// validateKey rejects keys that could be used for path traversal.
func validateKey(key string) error {
	if strings.Contains(key, "..") {
		return fmt.Errorf("invalid key %q: must not contain '..'", key)
	}
	return nil
}

// storageClassLabel converts an S3 storage class to a display string.
func storageClassLabel(sc types.StorageClass) string {
	switch sc {
	case types.StorageClassStandard:
		return "STANDARD"
	case types.StorageClassReducedRedundancy:
		return "RRS"
	case types.StorageClassGlacier:
		return "GLACIER"
	case types.StorageClassStandardIa:
		return "STANDARD_IA"
	case types.StorageClassOnezoneIa:
		return "ONEZONE_IA"
	case types.StorageClassIntelligentTiering:
		return "INTELLIGENT_TIERING"
	default:
		return string(sc)
	}
}

// storageClassLabelExported is exported for use in templates.
var StorageClassLabel = storageClassLabel
