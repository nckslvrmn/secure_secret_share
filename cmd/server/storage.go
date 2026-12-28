package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/nckslvrmn/whisper/internal/config"
	"github.com/nckslvrmn/whisper/internal/storage"
	"github.com/nckslvrmn/whisper/internal/storage/provider/aws"
	"github.com/nckslvrmn/whisper/internal/storage/provider/gcp"
	"github.com/nckslvrmn/whisper/internal/storage/provider/local"
)

func openStores(cfg config.Storage) (storage.Stores, error) {
	var stores storage.Stores
	switch {
	case cfg.UsesAWS:
		slog.Info("initializing storage", "provider", "aws")
		sdk, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion(cfg.AWSRegion))
		if err != nil {
			return stores, fmt.Errorf("load AWS config: %w", err)
		}
		stores.Secrets = aws.NewDynamoStore(sdk, cfg.DynamoTable)
		stores.Files = aws.NewS3Store(sdk, cfg.S3Bucket)
	case cfg.UsesGCP:
		slog.Info("initializing storage", "provider", "gcp")
		var err error
		stores.Secrets, err = gcp.NewFirestoreStore(cfg.GCPProjectID, cfg.FirestoreDatabase)
		if err != nil {
			return stores, err
		}
		stores.Files, err = gcp.NewGCSStore(cfg.GCSBucket)
		if err != nil {
			return storage.Stores{}, errors.Join(err, stores.Close())
		}
	default:
		slog.Info("initializing storage", "provider", "local")
		stores.Files = local.NewLocalFileStore(cfg.DataDir)
		var err error
		stores.Secrets, err = local.NewSQLiteStore(cfg.DataDir, stores.Files)
		if err != nil {
			return storage.Stores{}, fmt.Errorf("initialize SQLite: %w", err)
		}
	}
	return stores, nil
}
