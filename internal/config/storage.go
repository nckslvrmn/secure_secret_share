package config

import "os"

type Storage struct {
	AWSRegion         string
	DataDir           string
	DynamoTable       string
	FirestoreDatabase string
	GCPProjectID      string
	GCSBucket         string
	S3Bucket          string
	UsesAWS           bool
	UsesGCP           bool
}

func loadStorage() Storage {
	var cfg Storage
	cfg.DynamoTable = os.Getenv("DYNAMO_TABLE")
	cfg.S3Bucket = os.Getenv("S3_BUCKET")
	cfg.UsesAWS = cfg.S3Bucket != "" && cfg.DynamoTable != ""

	cfg.FirestoreDatabase = os.Getenv("FIRESTORE_DATABASE")
	cfg.GCPProjectID = os.Getenv("GCP_PROJECT_ID")
	cfg.GCSBucket = os.Getenv("GCS_BUCKET")
	cfg.UsesGCP = cfg.GCPProjectID != "" && cfg.FirestoreDatabase != "" && cfg.GCSBucket != ""

	cfg.AWSRegion = "us-east-1"
	if regionValue, regionExists := os.LookupEnv("AWS_REGION"); regionExists {
		cfg.AWSRegion = regionValue
	}

	cfg.DataDir = "/data"
	if dataDirValue, dataDirExists := os.LookupEnv("DATA_DIR"); dataDirExists {
		cfg.DataDir = dataDirValue
	}

	return cfg
}
