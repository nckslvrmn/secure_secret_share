package config_test

import (
	"os"
	"testing"

	"github.com/nckslvrmn/whisper/internal/config"
)

func clearStorageEnv(t *testing.T) {
	for _, k := range []string{
		"DYNAMO_TABLE", "S3_BUCKET",
		"FIRESTORE_DATABASE", "GCP_PROJECT_ID", "GCS_BUCKET",
		"AWS_REGION", "DATA_DIR",
	} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestLoadStorageConfig_Defaults(t *testing.T) {
	clearStorageEnv(t)

	cfg := config.Load().Storage

	if cfg.UsesAWS {
		t.Error("UsesAWS should be false with no env vars")
	}
	if cfg.UsesGCP {
		t.Error("UsesGCP should be false with no env vars")
	}
	if cfg.AWSRegion != "us-east-1" {
		t.Errorf("AWSRegion = %q, want us-east-1", cfg.AWSRegion)
	}
	if cfg.DataDir != "/data" {
		t.Errorf("DataDir = %q, want /data", cfg.DataDir)
	}
}

func TestLoadStorageConfig_AWSEnabled(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("DYNAMO_TABLE", "my-table")
	t.Setenv("S3_BUCKET", "my-bucket")

	cfg := config.Load().Storage

	if !cfg.UsesAWS {
		t.Error("UsesAWS should be true when DYNAMO_TABLE and S3_BUCKET are set")
	}
	if cfg.DynamoTable != "my-table" {
		t.Errorf("DynamoTable = %q, want my-table", cfg.DynamoTable)
	}
	if cfg.S3Bucket != "my-bucket" {
		t.Errorf("S3Bucket = %q, want my-bucket", cfg.S3Bucket)
	}
}

func TestLoadStorageConfig_AWSPartial_OnlyDynamo(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("DYNAMO_TABLE", "my-table")

	cfg := config.Load().Storage

	if cfg.UsesAWS {
		t.Error("UsesAWS should be false when only DYNAMO_TABLE is set")
	}
}

func TestLoadStorageConfig_AWSPartial_OnlyS3(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("S3_BUCKET", "my-bucket")

	cfg := config.Load().Storage

	if cfg.UsesAWS {
		t.Error("UsesAWS should be false when only S3_BUCKET is set")
	}
}

func TestLoadStorageConfig_GCPEnabled(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("GCP_PROJECT_ID", "my-project")
	t.Setenv("FIRESTORE_DATABASE", "my-db")
	t.Setenv("GCS_BUCKET", "my-gcs")

	cfg := config.Load().Storage

	if !cfg.UsesGCP {
		t.Error("UsesGCP should be true when all GCP vars are set")
	}
	if cfg.GCPProjectID != "my-project" {
		t.Errorf("GCPProjectID = %q, want my-project", cfg.GCPProjectID)
	}
	if cfg.FirestoreDatabase != "my-db" {
		t.Errorf("FirestoreDatabase = %q, want my-db", cfg.FirestoreDatabase)
	}
	if cfg.GCSBucket != "my-gcs" {
		t.Errorf("GCSBucket = %q, want my-gcs", cfg.GCSBucket)
	}
}

func TestLoadStorageConfig_GCPPartial_MissingBucket(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("GCP_PROJECT_ID", "my-project")
	t.Setenv("FIRESTORE_DATABASE", "my-db")

	cfg := config.Load().Storage

	if cfg.UsesGCP {
		t.Error("UsesGCP should be false when GCS_BUCKET is missing")
	}
}

func TestLoadStorageConfig_DataDirOverride(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("DATA_DIR", "/tmp/testdata")

	cfg := config.Load().Storage

	if cfg.DataDir != "/tmp/testdata" {
		t.Errorf("DataDir = %q, want /tmp/testdata", cfg.DataDir)
	}
}

func TestLoadStorageConfig_AWSRegionOverride(t *testing.T) {
	clearStorageEnv(t)
	t.Setenv("AWS_REGION", "eu-west-1")

	cfg := config.Load().Storage

	if cfg.AWSRegion != "eu-west-1" {
		t.Errorf("AWSRegion = %q, want eu-west-1", cfg.AWSRegion)
	}
}
