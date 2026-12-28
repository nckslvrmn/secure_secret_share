package aws

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	tmtypes "github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/nckslvrmn/whisper/internal/storage"
)

type S3API interface {
	transfermanager.S3APIClient
	DeleteObject(ctx context.Context, params *s3.DeleteObjectInput, optFns ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
}

type S3Store struct {
	bucket string
	client S3API
}

func NewS3Store(cfg aws.Config, bucket string) storage.FileStore {
	return &S3Store{
		bucket: bucket,
		client: s3.NewFromConfig(cfg),
	}
}

func objectKey(id string) *string {
	return aws.String(id + ".enc")
}

func (s *S3Store) StoreEncryptedFile(ctx context.Context, id string, r io.Reader) error {
	// The transfer manager streams in parts, so the body length does not need
	// to be known up front and the whole file never lands in memory.
	_, err := transfermanager.New(s.client).UploadObject(ctx, &transfermanager.UploadObjectInput{
		Bucket:               aws.String(s.bucket),
		Key:                  objectKey(id),
		Body:                 r,
		ACL:                  tmtypes.ObjectCannedACLPrivate,
		ServerSideEncryption: tmtypes.ServerSideEncryptionAwsKms,
	})
	if err != nil {
		return fmt.Errorf("failed to upload secret file to S3: %w", err)
	}

	return nil
}

func (s *S3Store) GetEncryptedFile(ctx context.Context, id string) (io.ReadCloser, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    objectKey(id),
	})
	if err != nil {
		if isS3NotFound(err) {
			return nil, storage.ErrNotFound
		}
		return nil, fmt.Errorf("failed to download secret file from S3: %w", err)
	}

	return storage.DecodeStoredFile(out.Body)
}

func (s *S3Store) DeleteEncryptedFile(ctx context.Context, id string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    objectKey(id),
	})
	if err != nil {
		if isS3NotFound(err) {
			return nil
		}
		return fmt.Errorf("failed to delete secret file from S3: %w", err)
	}

	return nil
}

func isS3NotFound(err error) bool {
	var noSuchKey *types.NoSuchKey
	if errors.As(err, &noSuchKey) {
		return true
	}
	var notFound *types.NotFound
	return errors.As(err, &notFound)
}
